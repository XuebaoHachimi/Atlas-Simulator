"""Reconcile App UUIDs and CLI aliases under App-store then registry locks."""
import time
import uuid

from . import AtlasError, write_json
from .app_store import APPLE_EPOCH, MODEL, PROFILE, uuid_key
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


def visible_instances(data, records, *, include_missing=False):
    mapped = {}
    for row in data["instances"].values():
        key = row["uuid"]
        if key in data["deleted_app_ids"]:
            continue
        record = records.get(key)
        if record is None and key in data["synced_app_ids"] and not include_missing:
            continue
        mapped[key] = {**_metadata(row, record), "source": "synced" if record else "cli"}
    occupied = {**data, "instances": dict(data["instances"])}
    for key, record in records.items():
        if key in mapped or key in data["deleted_app_ids"]:
            continue
        name = app_alias(occupied, key, record["name"])
        row = {"alias": name, "uuid": key}
        occupied["instances"][name] = row
        mapped[key] = {**_metadata(row, record), "source": "app"}
    return list(mapped.values())


def matches_target(target, *values):
    return target is not None and (target in values or uuid_key(target) in values)


class Instances:
    def __init__(self, store, registry):
        self.store, self.registry = store, registry

    def list(self):
        with self.store.locked() as app:
            return visible_instances(self.registry.read(), app.records if app else {})

    def resolve(self, target):
        with self.store.locked() as app:
            return self.resolve_locked(self.registry.read(), app.records if app else {}, target)

    def resolve_locked(self, data, records, target, *, include_missing=False):
        rows = [item for item in visible_instances(data, records, include_missing=include_missing)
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
        if not sync:
            with self.registry.edit() as data:
                row = _new(name, profile, sync=False)
                self.registry._check(self.registry._matches(data, self.registry._tokens(name, row)))
                data["instances"][name] = row
            return {**_metadata(row), "source": "cli"}
        with self.store.locked(create=True) as app, self.registry.lock():
            data = self.registry._read()
            row = data["instances"].get(name)
            if not row or row.get("app_sync") != "pending" or row["profile"] != profile:
                row = _new(name, profile, sync=True)
                self.registry._check(self.registry._matches(data, self.registry._tokens(name, row)))
                if any(record["name"] == name for record in app.records.values()):
                    raise AtlasError("alias_exists", f"App instance already uses the name {name}")
                data["instances"][name] = row
                # Persist the UUID before publishing it to the other store.
                write_json(self.registry.file, data)
            key = row["uuid"]
            if key not in app.records:
                app.apply({key: _fields(row)})
            self._remember(data, row, app.records[key])
            write_json(self.registry.file, data)
            return {**_metadata(row, app.records[key]), "source": "synced"}

    @staticmethod
    def _remember(data, row, record):
        row.update(display_name=record["name"], profile=record.get("selectedProfileID") or None,
                   model=record["model"], created_at=record["createdAt"], app_sync="synced")
        if row["uuid"] not in data["synced_app_ids"]:
            data["synced_app_ids"].append(row["uuid"])

    def sync(self):
        with self.store.locked(create=True) as app, self.registry.lock():
            data = self.registry._read()
            synced = set(data["synced_app_ids"])
            detached = set(data["detached_app_ids"])
            deleted = set(data["deleted_app_ids"])
            changes = {key: None for key in app.records if key in deleted}
            for name, row in list(data["instances"].items()):
                key = row["uuid"]
                if key in detached | deleted or (key in synced and key not in app.records):
                    del data["instances"][name]
                elif key not in app.records:
                    # Preserve the creation timestamp even when upgrading a legacy registry.
                    row.setdefault("created_at", time.time() - APPLE_EPOCH)
                    changes[key] = _fields(row)
            if changes:
                app.apply(changes)
            mapped = {row["uuid"]: row for row in data["instances"].values()}
            data["synced_app_ids"] = []
            for key, record in app.records.items():
                if key in detached:
                    continue
                if key not in mapped:
                    name = app_alias(data, key, record["name"])
                    row = {"alias": name, "uuid": key}
                    data["instances"][name] = mapped[key] = row
                self._remember(data, mapped[key], record)
            write_json(self.registry.file, data)
            return {"instances": visible_instances(data, app.records)}
