"""Atomic, same-user instance and transaction registry."""
from contextlib import contextmanager
import fcntl
import hashlib
import os
import re
import stat
import uuid

from . import AtlasError, local_json, private_dir, write_json

_ALIAS = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")


def alias(value):
    if not isinstance(value, str) or _ALIAS.fullmatch(value) is None:
        raise AtlasError("invalid_alias", "Alias must be 1–64 letters, digits, dots, underscores or hyphens", exit_code=2)
    return value


class Registry:
    def __init__(self, home):
        self.home = home
        self.file = home / "registry.json"

    @contextmanager
    def lock(self, name="registry"):
        self.home.mkdir(mode=0o700, parents=True, exist_ok=True)
        filename = ".lock-" + hashlib.sha256(name.encode()).hexdigest()
        with private_dir(self.home) as root:
            flags = os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC
            # Exclusive first creation avoids Darwin's concurrent O_CREAT
            # openat race when a new registry starts several workers at once.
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
            return {"version": 1, "instances": {}, "sessions": {}, "transactions": {}, "records": {}}
        if value.get("version") != 1 or any(not isinstance(value.get(key), dict)
                for key in ("instances", "sessions", "transactions", "records")):
            raise AtlasError("invalid_registry", "Registry schema is invalid")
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
        matches = self._matches(data, {target}) if target is not None else []
        chosen = [(key, row) for kind, key, row in matches if kind == table]
        if not chosen:
            code = "session_not_found" if table == "sessions" else "instance_not_found"
            raise AtlasError(code, f"Select an unambiguous target; target={target!r}")
        if len(chosen) != 1:
            self._check(matches, ambiguous=True)
        key, row = chosen[0]
        instance = data["instances"].get(key)
        session = data["sessions"].get(key)
        allowed = {(table, key)}
        tokens = self._tokens(key, row)
        if (instance and session and isinstance(instance.get("uuid"), str)
                and instance["uuid"] == session.get("instance_id")
                and instance.get("alias") == session.get("alias") == key):
            allowed = {("instances", key), ("sessions", key)}
            tokens = self._tokens(key, instance) | self._tokens(key, session)
        candidates = self._matches(data, tokens)
        if any((kind, name) not in allowed for kind, name, _ in candidates):
            self._check(candidates, ambiguous=True)
        return row

    def create(self, name, profile):
        name = alias(name)
        instance = {"alias": name, "uuid": str(uuid.uuid4()), "profile": profile}
        with self.edit() as data:
            self._check(self._matches(data, self._tokens(name, instance)))
            data["instances"][name] = instance
        return instance

    def instance(self, target):
        return self._resolve(self.read(), "instances", target)

    def session(self, target=None):
        return self._resolve(self.read(), "sessions", target)

    def attach(self, item):
        name = item["alias"]
        with self.edit() as data:
            self._check(self._matches(data, self._tokens(name, item)))
            data["sessions"][name] = item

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
        return (table == "instances" and key == item["alias"] == row.get("alias")
                and isinstance(item.get("instance_id"), str) and item["instance_id"] == row.get("uuid"))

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
