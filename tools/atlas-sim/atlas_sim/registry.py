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

    def create(self, name, profile):
        name = alias(name)
        instance = {"alias": name, "uuid": str(uuid.uuid4()), "profile": profile}
        with self.edit() as data:
            if name in data["instances"] or name in data["sessions"]:
                raise AtlasError("alias_exists", f"Alias is already in use: {name}")
            data["instances"][name] = instance
        return instance

    def instance(self, target):
        for item in self.read()["instances"].values():
            if target in (item["alias"], item["uuid"]):
                return item
        raise AtlasError("instance_not_found", f"Instance not found: {target}")

    def session(self, target=None):
        sessions = self.read()["sessions"]
        if target is None and len(sessions) == 1:
            return next(iter(sessions.values()))
        for item in sessions.values():
            if target is not None and target in (item["alias"], item.get("id"), item.get("instance_id")):
                return item
        raise AtlasError("session_not_found", f"Select a session with --session; target={target!r}")

    def save_session(self, item):
        with self.edit() as data:
            data["sessions"][item["alias"]] = item
            if item.get("transaction_id"):
                data["transactions"][item["transaction_id"]] = {
                    "phase": item["phase"], "instance_id": item["instance_id"],
                    "session": item["session"], "receipt": item.get("commit_receipt")}
