"""Reconcile App UUIDs and CLI aliases under App-store then registry locks."""
from contextlib import contextmanager
import json
import os
import os
from pathlib import Path
import time
import uuid

from . import AtlasError, local_json, write_json
from .app_store import APPLE_EPOCH, FILENAME, MODEL, PROFILE, checked_directory, same_directory, uuid_key
from .client import is_uuid
from .registry import Registry, alias


def _new(name, profile, *, sync):
    model = profile.split("@", 1)[0]
    if not PROFILE.fullmatch(profile) or len(profile) > 128 or ".." in profile or not MODEL.fullmatch(model):
        raise AtlasError("invalid_profile", "Use an exact firmware profile ID: model@version[@hash]", exit_code=2)
    return {"alias": name, "uuid": str(uuid.uuid4()), "profile": profile, "model": model,
            "display_name": name, "created_at": time.time() - APPLE_EPOCH,
            "app_sync": "pending" if sync else "local"}


def _fields(row):
    return {"name": row.get("display_name", row["alias"]), "model": row.get("model") or row["profile"].split("@", 1)[0],
            "selectedProfileID": row["profile"], "createdAt": row.get("created_at", time.time() - APPLE_EPOCH)}


def app_alias(data, identifier, display_name):
    sessions = [row for row in data["sessions"].values() if row.get("instance_id") == identifier]
    if len(sessions) == 1:
        return sessions[0]["alias"]

    def available(name):
        return not Registry._matches(data, {name, uuid_key(name)})

    try:
        if available(alias(display_name)):
            return display_name
    except AtlasError:
        pass
    base = "app-" + identifier
    name = base
    suffix = 1
    while not available(name):
        name = f"{base}-{suffix}"
        suffix += 1
    return name


def _metadata(row, record=None):
    profile = record.get("selectedProfileID") or None if record else row["profile"]
    return {**row, "profile": profile, "selected_profile": profile,
            "display_name": record["name"] if record else row.get("display_name", row["alias"]),
            "bluetooth_mode": (record.get("bluetoothMode") or "virtual") if record else "virtual",
            **({"model": record["model"], "app_record": record} if record else {})}


def matches_target(target, *values):
    return target is not None and (target in values or uuid_key(target) in values)


class Instances:
    def __init__(self, store, registry, library, *, guard_removals, implicit_binding=False):
        self.store, self.registry = store, registry
        self.guard_removals = guard_removals
        self.implicit_binding = implicit_binding
        self.library = str(library.resolve())
        self.app_file = str(store.root.resolve() / FILENAME) if store else None
        self.scope = json.dumps([self.app_file, self.library], ensure_ascii=False, separators=(",", ":"))

    @contextmanager
    def locked(self, *, create=False):
        if self.store is None:
            if create:
                raise AtlasError("app_store_disabled",
                                 "Pair this firmware library with ATLAS_SIM_APP_INSTANCES before syncing")
            yield None
        else:
            with self.store.locked(create=create, library=self.library, implicit_binding=self.implicit_binding,
                                   adopt=self._adopt_app_binding) as app:
                yield app

    def _adopt_app_binding(self, records):
        # Called with the App lock held, before publishing the shared binding.
        data = self.registry.read()
        scope = self.state(data)
        # Development App bundles derive both locations from the same data root.
        root = self.store.root
        if root.name == "Instances":
            sibling = root.parent / "FirmwareLibrary"
            if str(sibling) == self.library:
                return True
            if os.path.lexists(sibling):
                return False
        if not records:
            return True
        # An old registry's pairing alone was never shared. Require evidence
        # that one of its previously synced instances actually used this library.
        return any(self._runtime_instance(identifier, data) for identifier in records
                   if identifier in scope["synced_app_ids"])

    def require_library(self, library):
        if not same_directory(library, Path(self.library)):
            raise AtlasError("app_scope_mismatch", "Use the firmware library paired with this App instance store")

    def state(self, data, *, write=False):
        scopes = data["app_scopes"]
        if self.app_file is not None:
            for entry in scopes.values():
                filename = entry["app_instances_path"]
                if (filename and not same_directory(Path(entry["library_root"]), Path(self.library))
                        and same_directory(Path(filename).parent, Path(self.app_file).parent)):
                    raise AtlasError("app_scope_mismatch", "This App instance store is paired with a different firmware library",
                                     library_root=entry["library_root"])
        empty = {"app_instances_path": self.app_file, "library_root": self.library,
                 "synced_app_ids": [], "detached_app_ids": [], "deleted_app_ids": {}}
        return scopes.setdefault(self.scope, empty) if write else scopes.get(self.scope, empty)

    def _runtime_instance(self, identifier, data, *, retiring=False):
        if not is_uuid(identifier):
            return False
        paths = {item.get("environment", {}).get("library") for item in data["sessions"].values()
                 if item.get("instance_id") == identifier and not item.get("borrowed")}
        paths.discard(None)
        if paths:
            return paths == {self.library}
        root = Path(self.library) / "instances"
        if retiring:
            try:
                with checked_directory(root / (".atlas-delete-" + identifier)):
                    return True
            except (AtlasError, OSError):
                pass
        try:
            metadata = local_json(root / identifier / "storage", "instance.json", private=True)
        except (AtlasError, OSError, ValueError):
            return False
        model, storage_id = metadata.get("model"), metadata.get("id")
        return (type(metadata.get("schema")) is int and metadata["schema"] == 1
                and isinstance(model, str) and MODEL.fullmatch(model) is not None
                and isinstance(storage_id, str) and len(storage_id) == 32
                and all(char in "0123456789abcdef" for char in storage_id))

    def legacy_library(self, row, records, data, *, retiring=False):
        if row.get("library_root") is not None:
            return row["library_root"] == self.library
        identifier = row["uuid"]
        known = {item["library_root"] for item in data["instances"].values()
                 if item["uuid"] == identifier and item.get("library_root")}
        known.update(scope["library_root"] for scope in data["app_scopes"].values()
                     if identifier in scope["synced_app_ids"] or identifier in scope["deleted_app_ids"])
        if known:
            return known == {self.library}
        return identifier in records or self._runtime_instance(identifier, data, retiring=retiring)

    def in_scope(self, row, records, data):
        if "app_scope" in row:
            return row["app_scope"] == self.scope
        if not self.legacy_library(row, records, data):
            return False
        # Legacy synchronized rows have no recorded origin. Rebind them only
        # when the chosen App table actually contains that UUID.
        return row.get("app_sync") not in ("synced", "pending") or row["uuid"] in records

    def view(self, data, records, *, include_missing=False):
        scope = self.state(data)
        deleted = scope["deleted_app_ids"].keys() | data["deleted_app_ids"].keys()
        mapped = {}
        for row in data["instances"].values():
            key = row["uuid"]
            if key in deleted or not self.in_scope(row, records, data):
                continue
            record = records.get(key)
            if record is None and key in scope["synced_app_ids"] and not include_missing:
                continue
            mapped[key] = {**_metadata(row, record), "source": "synced" if record else "cli"}
        occupied = {**data, "instances": dict(data["instances"])}
        for key, record in records.items():
            if key in mapped or key in deleted:
                continue
            name = app_alias(occupied, key, record["name"])
            row = {"alias": name, "uuid": key}
            occupied["instances"][name] = row
            mapped[key] = {**_metadata(row, record), "source": "app"}
        return list(mapped.values())

    def list(self):
        with self.locked() as app:
            return self.view(self.registry.read(), app.records if app else {})

    def resolve(self, target):
        with self.locked() as app, self.registry.lock():
            data = self.registry._read()
            result = self.resolve_locked(data, app.records if app else {}, target)
            if result["source"] != "app":
                row = data["instances"][result["alias"]]
                if "library_root" not in row:
                    row["library_root"] = self.library
                    write_json(self.registry.file, data)
                    result["library_root"] = self.library
            return result

    def resolve_locked(self, data, records, target, *, include_missing=False):
        rows = [item for item in self.view(data, records, include_missing=include_missing)
                if matches_target(target, item["alias"], item["uuid"], item["display_name"])]
        if len(rows) > 1:
            raise AtlasError("ambiguous_identity", f"Select an instance by UUID; multiple instances match {target!r}",
                             candidates=rows)
        if not rows:
            raise AtlasError("instance_not_found", f"No instance matches {target!r}")
        item = rows[0]
        if item["source"] != "app":
            self.registry._resolve(data, "instances", item["alias"])
        return item

    def create(self, name, profile, *, sync=True):
        name = alias(name)
        if not sync or self.store is None:
            with self.registry.edit() as data:
                row = _new(name, profile, sync=False)
                row["library_root"] = self.library
                self.registry._check(self.registry._matches(data, self.registry._tokens(name, row)))
                data["instances"][name] = row
            return {**_metadata(row), "source": "cli"}
        with self.locked(create=True) as app, self.registry.lock():
            data = self.registry._read()
            scope = self.state(data, write=True)
            row = data["instances"].get(name)
            if (not row or not self.in_scope(row, app.records, data)
                    or row.get("app_sync") != "pending" or row["profile"] != profile):
                row = _new(name, profile, sync=True)
                self.registry._check(self.registry._matches(data, self.registry._tokens(name, row)))
                if any(record["name"] == name for record in app.records.values()):
                    raise AtlasError("alias_exists", f"App instance already uses the name {name}")
                row.update(app_scope=self.scope, library_root=self.library)
                data["instances"][name] = row
                # Persist the UUID before publishing it to the other store.
                write_json(self.registry.file, data)
            key = row["uuid"]
            if key not in app.records:
                app.apply({key: _fields(row)})
            self._remember(scope, row, app.records[key])
            write_json(self.registry.file, data)
            return {**_metadata(row, app.records[key]), "source": "synced"}

    def _remember(self, scope, row, record):
        row.update(display_name=record["name"], profile=record.get("selectedProfileID") or None,
                   model=record["model"], created_at=record["createdAt"], app_sync="synced",
                   app_scope=self.scope, library_root=self.library)
        if row["uuid"] not in scope["synced_app_ids"]:
            scope["synced_app_ids"].append(row["uuid"])

    def sync(self):
        with self.locked(create=True) as app, self.registry.lock():
            data = self.registry._read()
            scope = self.state(data, write=True)
            synced = set(scope["synced_app_ids"])
            detached = set(scope["detached_app_ids"])
            deleted = set(scope["deleted_app_ids"])
            removals = sorted(deleted & app.records.keys())
            changes = dict.fromkeys(removals)
            for name, row in list(data["instances"].items()):
                key = row["uuid"]
                if not self.in_scope(row, app.records, data):
                    continue
                if key in detached | deleted or (key in synced and key not in app.records):
                    del data["instances"][name]
                elif key not in app.records and key not in data["synced_app_ids"]:
                    # Preserve the creation timestamp even when upgrading a legacy registry.
                    row.setdefault("created_at", time.time() - APPLE_EPOCH)
                    changes[key] = _fields(row)
            if removals:
                with self.guard_removals(removals, data, app.records):
                    app.apply(changes)
            elif changes:
                app.apply(changes)
            mapped = {row["uuid"]: row for row in data["instances"].values() if self.in_scope(row, app.records, data)}
            foreign = {row["uuid"] for row in data["instances"].values()} - mapped.keys()
            scope["synced_app_ids"] = []
            for key, record in app.records.items():
                if key in detached or key in foreign or key in data["detached_app_ids"] or key in data["deleted_app_ids"]:
                    continue
                if key not in mapped:
                    name = app_alias(data, key, record["name"])
                    row = {"alias": name, "uuid": key}
                    data["instances"][name] = mapped[key] = row
                self._remember(scope, mapped[key], record)
            write_json(self.registry.file, data)
            return {"instances": self.view(data, app.records)}
