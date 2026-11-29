"""Atomic, same-user instance and transaction registry."""
from contextlib import contextmanager
import fcntl
import hashlib
import os
from pathlib import Path
import re
import stat
import uuid

from . import AtlasError, local_json, private_dir, write_json
from .app_store import uuid_key

_ALIAS = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")


def alias(value):
    if not isinstance(value, str) or _ALIAS.fullmatch(value) is None:
        raise AtlasError("invalid_alias", "Alias must be 1–64 letters, digits, dots, underscores or hyphens", exit_code=2)
    return value


class Registry:
    def __init__(self, home, *, library=None):
        self.home = home
        self.file = home / "registry.json"
        self.library = library

    @contextmanager
    def lock(self, name="registry"):
        self.home.mkdir(mode=0o700, parents=True, exist_ok=True)
        with private_dir(self.home) as root, self._lock_file(root, name):
            yield

    @contextmanager
    def library_lock(self, name):
        library = Path(self.library)
        library.mkdir(mode=0o700, parents=True, exist_ok=True)
        with private_dir(library) as library_fd:
            try:
                os.mkdir(".storage", mode=0o700, dir_fd=library_fd)
            except FileExistsError:
                pass
            with private_dir(library / ".storage") as root, self._lock_file(root, name):
                yield

    @staticmethod
    @contextmanager
    def _lock_file(root, name):
        filename = ".lock-" + hashlib.sha256(name.encode()).hexdigest()
        flags = os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC
        # Exclusive first creation avoids Darwin's concurrent O_CREAT openat race.
        for attempt in range(5):
            try:
                fd = os.open(filename, flags, dir_fd=root)
                break
            except FileNotFoundError:
                try:
                    fd = os.open(filename, flags | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=root)
                    break
                except (FileExistsError, FileNotFoundError):
                    if attempt == 4:
                        raise
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1
                    or stat.S_IMODE(info.st_mode) != 0o600):
                raise AtlasError("unsafe_registry", "Registry lock is not a private regular file")
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    def _read(self):
        try:
            value = local_json(self.home, self.file.name, 16 << 20)
        except FileNotFoundError:
            value = {"version": 1, "instances": {}, "sessions": {}, "transactions": {}, "records": {}}
        if value.get("version") != 1 or any(not isinstance(value.get(key), dict)
                for key in ("instances", "sessions", "transactions", "records")):
            raise AtlasError("invalid_registry", "Registry schema is invalid")
        for key in ("synced_app_ids", "detached_app_ids"):
            if not isinstance(value.setdefault(key, []), list):
                raise AtlasError("invalid_registry", "Registry synchronization baseline is invalid")
        if not isinstance(value.setdefault("deleted_app_ids", {}), dict):
            raise AtlasError("invalid_registry", "Registry deletion history is invalid")
        if not isinstance(value.setdefault("app_scopes", {}), dict):
            raise AtlasError("invalid_registry", "Registry App scope mapping is invalid")
        for row in value["instances"].values():
            if row["uuid"] in value["synced_app_ids"]:
                row.setdefault("app_sync", "synced")
        return value

    @contextmanager
    def edit(self):
        with self.lock():
            data = self._read()
            yield data
            write_json(self.file, data)

    def read(self):
        with self.lock():
            return self._read()

    @staticmethod
    def _matches(data, tokens):
        return [(table, key, row) for table in ("instances", "sessions")
                for key, row in data[table].items()
                if tokens.intersection(Registry._tokens(key, row))]

    @staticmethod
    def _tokens(key, row):
        return {value for value in (key, row.get("alias"), row.get("uuid"), row.get("id"), row.get("instance_id"))
                if isinstance(value, str) and value}

    @staticmethod
    def _check(candidates, *, ambiguous=False):
        if candidates:
            identities = [{"kind": table, "key": key, "alias": row.get("alias"),
                           "session_id": row.get("id"), "instance_id": row.get("uuid") or row.get("instance_id")}
                          for table, key, row in candidates]
            raise AtlasError("ambiguous_identity" if ambiguous else "alias_exists",
                             "Registry identifiers conflict", candidates=identities)

    def _resolve(self, data, table, target):
        if target is None and table == "sessions" and len(data[table]) == 1:
            target = next(iter(data[table]))
        matches = self._matches(data, {target, uuid_key(target)}) if target is not None else []
        chosen = [(key, row) for kind, key, row in matches if kind == table]
        if not chosen and table == "sessions":
            instances = [entry for entry in matches if entry[0] == "instances"]
            chosen = [(key, item) for key, item in data["sessions"].items()
                      if any(self._instance_owner(entry, item) for entry in instances)]
        if not chosen:
            code = "session_not_found" if table == "sessions" else "instance_not_found"
            raise AtlasError(code, f"Select an unambiguous target; target={target!r}")
        if len(chosen) != 1:
            self._check(matches, ambiguous=True)
        key, row = chosen[0]
        allowed = {(table, key)}
        tokens = self._tokens(key, row)
        candidates = self._matches(data, tokens)
        for kind, name, other in candidates:
            if kind == table:
                continue
            instance, item = (other, row) if kind == "instances" else (row, other)
            if self._instance_owner(("instances", instance["alias"], instance), item):
                allowed.add((kind, name))
                tokens |= self._tokens(name, other)
        candidates = self._matches(data, tokens)
        if any((kind, name) not in allowed for kind, name, _ in candidates):
            self._check(candidates, ambiguous=True)
        return row

    def create(self, name, profile):
        name = alias(name)
        instance = {"alias": name, "uuid": str(uuid.uuid4()), "profile": profile}
        if self.library is not None:
            instance["library_root"] = str(self.library.resolve())
        with self.edit() as data:
            self._check(self._matches(data, self._tokens(name, instance)))
            data["instances"][name] = instance
        return instance

    def instance(self, target):
        return self._resolve(self.read(), "instances", target)

    def session(self, target=None):
        return self._resolve(self.read(), "sessions", target)

    def attach(self, item, *, replacing=None):
        name = item["alias"]
        with self.edit() as data:
            if replacing is not None:
                old = data["sessions"].get(name)
                if old and (old.get("id"), old.get("session")) == replacing and old.get("borrowed"):
                    del data["sessions"][name]
            candidates = self._matches(data, self._tokens(name, item))
            previous = data["sessions"].get(name)
            same = (previous and previous.get("borrowed") and item.get("borrowed")
                    and previous.get("id") == item.get("id") and previous.get("session") == item.get("session"))
            self._check([entry for entry in candidates if not self._instance_owner(entry, item)
                         and not (same and entry[:2] == ("sessions", name))])
            data["sessions"][name] = item
        return item

    def claim_session(self, item):
        """Reserve an alias before preparing resources, under the registry lock."""
        name = item["alias"]
        with self.edit() as data:
            candidates = self._matches(data, self._tokens(name, item))
            self._check([entry for entry in candidates if not self._instance_owner(entry, item)])
            data["sessions"][name] = item

    @staticmethod
    def _instance_owner(entry, item):
        table, key, row = entry
        if table != "instances" or not isinstance(item.get("instance_id"), str) or item["instance_id"] != row.get("uuid"):
            return False
        name, identifier = item["alias"], item["instance_id"]
        allowed = {identifier}
        if key == name == row.get("alias"):
            allowed.add(key)
        return ((item.get("borrowed") or key == name == row.get("alias"))
                and item.get("id") not in Registry._tokens(key, row)
                and (Registry._tokens(key, row) & Registry._tokens(name, item)) <= allowed)

    def save_session(self, item):
        name = item["alias"]
        with self.edit() as data:
            previous = data["sessions"].get(name)
            if previous is not None:
                self._resolve(data, "sessions", name)
                if previous.get("session") != item.get("session") or previous.get("id") not in (None, item.get("id")):
                    raise AtlasError("session_replaced", "Cannot overwrite a different session")
            candidates = self._matches(data, self._tokens(name, item))
            self._check([entry for entry in candidates if not self._instance_owner(entry, item)
                         and entry[:2] != ("sessions", name)])
            data["sessions"][name] = item
            if item.get("transaction_id"):
                data["transactions"][item["transaction_id"]] = {
                    "phase": item["phase"], "instance_id": item["instance_id"],
                    "session": item["session"], "receipt": item.get("commit_receipt") or item.get("rollback_receipt")}

    def remove_session(self, item, *, phase=None):
        with self.edit() as data:
            current = self._resolve(data, "sessions", item["alias"])
            if (current.get("id"), current.get("session")) != (item.get("id"), item.get("session")):
                raise AtlasError("session_replaced", "Cannot remove a different session")
            del data["sessions"][item["alias"]]
            if phase and item.get("transaction_id"):
                data["transactions"][item["transaction_id"]].update(phase=phase)
