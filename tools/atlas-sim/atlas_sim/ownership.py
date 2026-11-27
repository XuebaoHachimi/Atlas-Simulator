"""CLI ownership checkpoints protected by the Runtime's storage lock."""
from contextlib import ExitStack, contextmanager
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import socket
import sys
import time
import uuid

from . import AtlasError, open_regular, private_dir
from .app_store import _stat, check_lock, checked_directory, open_lock
from .client import is_uuid, peer_identity, socket_info, unix_path

OWNER = ".owner.json"


def _busy(instance_id, reason):
    return AtlasError("instance_busy", f"Instance {instance_id} is occupied: {reason}", instance_id=instance_id)


def _identity(token):
    if token is None:
        return None
    return hashlib.sha256(json.dumps(token, sort_keys=True).encode()).hexdigest()


def _owner_processes(record):
    processes = []
    for pid_key, identity_key in (("appPID", "appIdentity"), ("ownerPID", "ownerIdentity"),
                                  ("helperPID", "helperIdentity"), ("pid", "pidIdentity")):
        pid, token = record.get(pid_key), record.get(identity_key)
        if pid is None and token is None:
            continue
        if (type(pid) is not int or not 2 <= pid <= 2**31 - 1
                or (token is not None and (not isinstance(token, str) or not re.fullmatch(r"[a-f0-9]{64}", token)))):
            raise ValueError(f"Invalid owner process identity: {pid_key}")
        processes.append((pid, token))
    # An older key with no token must not bypass the token for the same PID.
    identified = {pid for pid, token in processes if token is not None}
    return tuple((pid, token) for pid, token in dict.fromkeys(processes) if token is not None or pid not in identified)


def _owner_process_live(pid, token, updated_at, process_identity):
    try:
        observed = process_identity(pid)
        if observed is None or observed["uid"] != os.geteuid():
            return False
        if token is not None and _identity(observed) != token:
            return False
        started = time.mktime(time.strptime(observed["launch"][:24], "%a %b %d %H:%M:%S %Y"))
        return started <= updated_at
    except (AtlasError, OSError, TypeError, ValueError, KeyError, OverflowError):
        # An unavailable probe does not prove the reservation is vacant.
        return True


def _listening(session):
    try:
        with private_dir(session) as fd, socket.socket(socket.AF_UNIX) as connection:
            expected = socket_info(fd)
            connection.settimeout(.25)
            connection.connect(str(unix_path(Path(session) / "control.sock")))
            if peer_identity(connection)[1] != os.getuid() or expected != socket_info(fd):
                raise AtlasError("unsafe_owner", "Instance owner control socket changed identity")
            return True
    except (FileNotFoundError, ConnectionRefusedError):
        return False
    except TimeoutError:
        return True


class InstanceOccupancy:
    def __init__(self, library, instance_id):
        if not is_uuid(instance_id):
            raise AtlasError("invalid_instance", "Runtime instance ID must be a canonical lowercase UUID")
        self.library = Path(library)
        self.identifier = instance_id
        self.root = self.library / "instances" / instance_id
        self.storage = self.root / "storage"

    @contextmanager
    def lock(self, *, create=False):
        with ExitStack() as stack:
            try:
                storage = stack.enter_context(checked_directory(self.storage, create=create))
                root = stack.enter_context(checked_directory(self.root, private=False))
            except FileNotFoundError:
                if create:
                    raise
                yield None
                return
            fd = open_lock(storage, ".lock")
            stack.callback(os.close, fd)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise _busy(self.identifier, "Runtime storage lock is held") from error
            with checked_directory(self.storage) as current, checked_directory(self.root, private=False) as current_root:
                if (not os.path.samestat(os.fstat(storage), os.fstat(current))
                        or not os.path.samestat(os.fstat(root), os.fstat(current_root))
                        or os.fstat(root).st_uid != os.geteuid()
                        or not os.path.samestat(os.fstat(storage), os.stat("storage", dir_fd=root, follow_symlinks=False))):
                    raise AtlasError("unsafe_owner", "Runtime instance directory changed identity")
            check_lock(storage, fd, ".lock")
            yield _Locked(self, root, storage)

    @contextmanager
    def lease(self, *, create=False):
        """Keep a launch or teardown reservation while Runtime calls take storage/.lock."""
        with self.lock(create=create) as held:
            if held is not None:
                fd = os.dup(held.root)
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BaseException as error:
                    os.close(fd)
                    if isinstance(error, BlockingIOError):
                        raise _busy(self.identifier, "another CLI process is preparing or releasing it") from error
                    raise
            else:
                fd = None
        try:
            yield
        finally:
            if fd is not None:
                os.close(fd)

    def claim(self, item, process_identity):
        with self.lock(create=True) as held:
            held.require_idle(process_identity)
            held.write(item)

    def update(self, item):
        with self.lock() as held:
            if held is None or not held.belongs(held.read(), item):
                raise AtlasError("unsafe_owner", "The instance reservation was replaced during launch")
            held.write(item)

    def clear(self, item):
        with self.lock() as held:
            if held is not None and held.belongs(held.read(), item):
                os.unlink(OWNER, dir_fd=held.root)
                os.fsync(held.root)

    def retiring(self, item):
        with self.lock() as held:
            if held is not None:
                owner = held.read()
                if owner is not None and not held.belongs(owner, item):
                    raise _busy(self.identifier, "the instance reservation belongs to another session")
                if owner is not None:
                    # Keep the App-facing reservation valid through helper exit.
                    held.write({**item, "helper_pid": None, "helper_identity": None})


class _Locked:
    def __init__(self, occupancy, root, storage):
        self.occupancy, self.root, self.storage = occupancy, root, storage

    def read(self):
        try:
            with os.fdopen(open_regular(OWNER, self.root, private=True), "rb") as stream:
                content = stream.read(8193)
        except FileNotFoundError:
            return None
        try:
            if len(content) > 8192:
                raise ValueError("Owner record is too large")
            record = json.loads(content)
            if not isinstance(record, dict):
                raise ValueError("Owner record must be an object")
            session, sid, updated = record.get("session"), record.get("sessionID"), record.get("updatedAt")
            if (type(record["version"]) is not int or record["version"] != 1 or record["owner"] not in ("cli", "app")
                    or record["library"] != str(self.occupancy.library)
                    or record["instanceID"] != self.occupancy.identifier
                    or (sid is not None and not is_uuid(sid))
                    or (session is None and record["owner"] == "cli")
                    or (session is not None and (not isinstance(session, str) or not Path(session).is_absolute()
                        or "\0" in session or ".." in Path(session).parts or str(Path(session)) != session))
                    or (updated is not None and (type(updated) not in (int, float) or not 0 < updated < math.inf))):
                raise ValueError("Invalid owner record identity")
            _owner_processes(record)
            return record
        except (TypeError, ValueError, KeyError, RecursionError) as error:
            raise _busy(self.occupancy.identifier, f"unverified owner record: {error}") from error

    def require_idle(self, process_identity):
        if _stat(self.storage, "pending.json") is not None:
            raise _busy(self.occupancy.identifier, "storage/pending.json is present. Finish the original session first")
        owner = self.read()
        if owner is None:
            return
        updated = owner.get("updatedAt")
        for pid, token in _owner_processes(owner):
            if _owner_process_live(pid, token, math.inf if updated is None else updated, process_identity):
                raise _busy(self.occupancy.identifier, f"a live {owner['owner']} process owns it")
        if owner.get("session") and _listening(Path(owner["session"])):
            raise _busy(self.occupancy.identifier, f"the {owner['owner']} control socket is still listening")

    @staticmethod
    def belongs(owner, item):
        return bool(owner and owner["owner"] == "cli" and owner["session"] == item["session"]
                    and owner.get("sessionID") in (None, item.get("id")))

    def write(self, item):
        value = {"version": 1, "owner": "cli", "instanceID": self.occupancy.identifier,
                 "library": str(self.occupancy.library), "session": item["session"], "sessionID": item.get("id"),
                 "helperPID": item.get("helper_pid"), "helperIdentity": _identity(item.get("helper_identity")),
                 "updatedAt": time.time()}
        temporary = ".owner-" + uuid.uuid4().hex + ".tmp"
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=self.root)
        try:
            with os.fdopen(fd, "w") as stream:
                json.dump(value, stream, allow_nan=False)
                stream.flush()
                os.fsync(fd)
            os.replace(temporary, OWNER, src_dir_fd=self.root, dst_dir_fd=self.root)
            os.fsync(self.root)
        finally:
            try:
                os.unlink(temporary, dir_fd=self.root)
            except FileNotFoundError:
                pass

    def remove(self):
        """Retire the entire instance without touching any other library or session."""
        if not shutil.rmtree.avoids_symlink_attacks:
            raise AtlasError("unsafe_delete", "Safe instance deletion requires descriptor-relative rmtree")
        root = self.occupancy.root
        with checked_directory(root.parent, private=False) as parent:
            if os.fstat(parent).st_uid != os.geteuid():
                raise AtlasError("unsafe_delete", "Instance library has the wrong owner")
            visible = _stat(parent, root.name)
            if visible is None or not os.path.samestat(os.fstat(self.root), visible):
                raise AtlasError("unsafe_delete", "Instance directory was replaced")
            staging = root.with_name(".atlas-delete-" + root.name)
            def purge_stage():
                with checked_directory(staging, private=False) as fd:
                    if os.fstat(fd).st_uid != os.geteuid():
                        raise AtlasError("unsafe_delete", "Retired instance directory has the wrong owner")
                    if sys.version_info >= (3, 11):
                        shutil.rmtree(staging.name, dir_fd=parent)
                    else:
                        shutil.rmtree(staging)

            if _stat(parent, staging.name) is not None:
                purge_stage()
            os.rename(root.name, staging.name, src_dir_fd=parent, dst_dir_fd=parent)
            os.fsync(parent)
            purge_stage()
            os.fsync(parent)
