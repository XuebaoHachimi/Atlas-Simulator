"""Atlas Simulator instance records, with descriptor-relative, locked updates."""
from contextlib import ExitStack, contextmanager
import ctypes
import fcntl
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
import time
import unicodedata
import uuid

from . import AtlasError, DIR_FLAGS, READ_FLAGS

DEFAULT_ROOT = Path.home() / "Library/Application Support/AtlasSimulator/Instances"
FILENAME = "instances.json"
LOCKNAME = ".instances.lock"
BINDING = ".atlas-library-binding.json"
MAX_BYTES = 128 * 1024
MAX_RECORDS = 128
APPLE_EPOCH = 978307200.0
MODEL = re.compile(r"[a-z0-9][a-z0-9._-]{0,95}")
PROFILE = re.compile(r"[a-z0-9][a-z0-9._-]*@[0-9]+(?:\.[0-9]+)*(?:@[a-f0-9]{12})?")
_UPPER_UUID = re.compile(r"[0-9A-F]{8}(?:-[0-9A-F]{4}){3}-[0-9A-F]{12}")
_REQUIRED = {"id", "name", "model", "createdAt"}
_OPTIONAL = {"selectedProfileID", "virtualIdentity", "skipOOBE", "bluetoothMode", "esp32Port"}


def uuid_key(value):
    if isinstance(value, str):
        try:
            canonical = str(uuid.UUID(value))
        except ValueError:
            return value
        if value.lower() == canonical:
            return canonical
    return value


def stamp(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mode, info.st_uid,
            info.st_nlink, info.st_mtime_ns, info.st_ctime_ns)


def same_directory(first, second):
    if first.resolve() == second.resolve():
        return True
    try:
        return first.samefile(second)
    except FileNotFoundError:
        return False


def _stat(fd, name):
    try:
        return os.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return None


def _unsafe(message):
    return AtlasError("unsafe_app_store", message)


def _invalid(message):
    return AtlasError("invalid_app_store", message)


def _file(info, name):
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
            or not 0 <= info.st_size <= MAX_BYTES):
        raise _unsafe(f"{name} must be a current-user 0600 regular file with one link and at most 128 KiB")
    return stamp(info)


@contextmanager
def checked_directory(directory, *, create=False, private=True):
    """Walk from / and validate ancestors before opening or creating children."""
    if directory.anchor != "/" or ".." in directory.parts or len(os.fsencode(directory)) >= 4096:
        raise _unsafe(f"Invalid directory path: {directory}")
    fd = os.open("/", DIR_FLAGS)
    try:
        for name in directory.parts[1:]:
            try:
                child = os.open(name, DIR_FLAGS, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(name, mode=0o700, dir_fd=fd)
                except FileExistsError:
                    pass
                child = os.open(name, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            if (info.st_uid not in (0, os.geteuid())
                    or (info.st_mode & 0o022 and not (info.st_uid == 0 and info.st_mode & stat.S_ISVTX))):
                raise _unsafe(f"Untrusted ancestor of {directory}: {name}")
        info = os.fstat(fd)
        if private and (info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700):
            raise _unsafe(f"Directory must belong to the current user and have mode 0700: {directory}")
        yield fd
    finally:
        os.close(fd)


def open_lock(fd, name):
    flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    for _ in range(5):
        try:
            return os.open(name, flags, dir_fd=fd)
        except FileNotFoundError:
            try:
                return os.open(name, flags | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=fd)
            except FileExistsError:
                continue
    raise _unsafe(f"Lock repeatedly replaced: {name}")


def check_lock(root, fd, name):
    held = os.fstat(fd)
    visible = _stat(root, name)
    if (visible is None or not os.path.samestat(held, visible) or held.st_size != 0
            or _file(visible, name) != _file(held, name)):
        raise _unsafe(f"Lock changed or has unexpected content: {name}")


def _validate(records):
    if not isinstance(records, list) or len(records) > MAX_RECORDS:
        raise _invalid("Expected at most 128 instance records")
    indexed = {}
    for row in records:
        if not isinstance(row, dict) or not _REQUIRED <= row.keys() <= _REQUIRED | _OPTIONAL:
            raise _invalid("Instance record has invalid fields")
        identifier, name, model, created = (row[key] for key in ("id", "name", "model", "createdAt"))
        if not isinstance(identifier, str) or not _UPPER_UUID.fullmatch(identifier):
            raise _invalid("Instance ID must be an uppercase canonical UUID")
        key = identifier.lower()
        if key in indexed:
            raise _invalid("Duplicate instance UUID")
        if (not isinstance(name, str) or name != name.strip() or name in (".", "..")
                or any(c in "/\\:" or unicodedata.category(c) in {"Cc", "Cf", "Cs"} for c in name)
                or not 1 <= len(name.encode()) <= 128):
            raise _invalid("Instance name must be 1–128 bytes of visible text without path separators")
        if not isinstance(model, str) or not MODEL.fullmatch(model) or ".." in model:
            raise _invalid("Invalid instance model")
        if (type(created) not in (int, float) or not -APPLE_EPOCH <= created <= 253402300799 - APPLE_EPOCH
                or not math.isfinite(created)):
            raise _invalid("Invalid Apple reference-date timestamp")
        profile = row.get("selectedProfileID")
        if profile is not None and (not isinstance(profile, str) or len(profile) > 128
                                    or not PROFILE.fullmatch(profile) or ".." in profile):
            raise _invalid("Invalid selected firmware profile ID")
        if row.get("skipOOBE") is not None and type(row["skipOOBE"]) is not bool:
            raise _invalid("skipOOBE must be boolean")
        if row.get("bluetoothMode") not in (None, "virtual", "esp32"):
            raise _invalid("Invalid Bluetooth mode")
        port = row.get("esp32Port")
        if port is not None and (not isinstance(port, str)
                or any(unicodedata.category(char) in {"Cc", "Cf", "Cs"} for char in port)
                or not 1 <= len(port.encode()) <= 512):
            raise _invalid("esp32Port must be 1–512 bytes without control characters")
        identity = row.get("virtualIdentity")
        if identity is not None:
            limit = 21 if model.startswith("miwear.watch.n67") else (
                24 if model.startswith(("miwear.watch.n66", "miwear.watch.o66")) else 31)
            if (not isinstance(identity, dict) or set(identity) != {"serial", "address"}
                    or not isinstance(identity["serial"], str)
                    or not 1 <= len(identity["serial"]) <= limit
                    or any(not 33 <= ord(c) <= 126 for c in identity["serial"])
                    or not isinstance(identity["address"], str)
                    or not re.fullmatch(r"[0-9A-F]{2}(?::[0-9A-F]{2}){5}", identity["address"])):
                raise _invalid("Invalid or noncanonical virtual identity")
        indexed[key] = row
    return indexed


def _unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise _invalid("Duplicate JSON field in instance records")
    return result


def _exclusive_publish(root, temporary, filename):
    if sys.platform == "darwin":
        rename = ctypes.CDLL(None, use_errno=True).renameatx_np
        rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
        rename.restype = ctypes.c_int
        if rename(root, os.fsencode(temporary), root, os.fsencode(filename), 0x4):  # RENAME_EXCL
            code = ctypes.get_errno()
            raise OSError(code, os.strerror(code), filename)
    else:
        os.link(temporary, filename, src_dir_fd=root, dst_dir_fd=root, follow_symlinks=False)
        os.unlink(temporary, dir_fd=root)


class AppStore:
    def __init__(self, location=None):
        root = Path(location if location is not None else
                    os.environ.get("ATLAS_SIM_APP_INSTANCES", DEFAULT_ROOT)).expanduser()
        if not root.is_absolute():
            root = Path.cwd() / root
        self.root = root.parent if root.name == FILENAME else root

    @contextmanager
    def locked(self, *, create=False, library=None, implicit_binding=False, adopt=None):
        with ExitStack() as stack:
            try:
                root = stack.enter_context(checked_directory(self.root, create=create))
            except FileNotFoundError:
                if create:
                    raise
                yield None
                return
            fd = open_lock(root, LOCKNAME)
            try:
                end = time.monotonic() + 1
                while True:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        remaining = end - time.monotonic()
                        if remaining <= 0:
                            raise AtlasError("app_store_busy", "Timed out waiting for .instances.lock")
                        time.sleep(min(.02, remaining))
                check_lock(root, fd, LOCKNAME)
                transaction = _Transaction(self.root, root, fd, library=library, implicit_binding=implicit_binding)
                if (library is not None and not transaction.binding_confirmed
                        and (create or transaction.records)):
                    can_bind = adopt(transaction.records) if adopt else not transaction.records
                    if not can_bind:
                        raise AtlasError("app_scope_unverified",
                                         "Cannot verify the firmware library for this existing App instance store")
                    transaction.bind(library)
                transaction.check()
                yield transaction
                transaction.check()
            finally:
                os.close(fd)

    def read(self):
        with self.locked() as transaction:
            return transaction.records if transaction else {}


class _Transaction:
    def __init__(self, directory, root, lock, *, library=None, implicit_binding=False):
        self.directory, self.root, self.lock = directory, root, lock
        self.scoped = library is not None
        self.binding_stamp = self.file_stamp(BINDING) if self.scoped else None
        self.binding_confirmed = implicit_binding or self.binding_stamp is not None
        if self.binding_stamp is not None:
            binding = self.read_existing(BINDING, self.binding_stamp, limit=8192)
            if (not isinstance(binding, dict) or set(binding) != {"version", "library_root"}
                    or type(binding["version"]) is not int or binding["version"] != 1
                    or not isinstance(binding["library_root"], str) or not Path(binding["library_root"]).is_absolute()
                    or str(Path(binding["library_root"])) != binding["library_root"]
                    or ".." in Path(binding["library_root"]).parts or "\0" in binding["library_root"]):
                raise AtlasError("app_scope_unverified", "Invalid App firmware library binding")
            if binding["library_root"] != library:
                raise AtlasError("app_scope_mismatch", "This App instance store is paired with a different firmware library",
                                 library_root=binding["library_root"])
        self.previous = self.file_stamp(FILENAME)
        if self.previous is None:
            self.records = {}
        else:
            document = self.read_existing(FILENAME, self.previous)
            if (not isinstance(document, dict) or set(document) != {"version", "records"}
                    or type(document["version"]) is not int or document["version"] != 1):
                raise _invalid("Expected instance record document version 1")
            self.records = _validate(document["records"])

    def check(self):
        with checked_directory(self.directory) as visible:
            if not os.path.samestat(os.fstat(self.root), os.fstat(visible)):
                raise _unsafe("Instance store directory was replaced")
        check_lock(self.root, self.lock, LOCKNAME)
        if self.scoped and self.file_stamp(BINDING) != self.binding_stamp:
            raise _unsafe("App firmware library binding changed while locked")

    def file_stamp(self, filename):
        info = _stat(self.root, filename)
        return _file(info, filename) if info is not None else None

    def read_existing(self, filename, previous, *, limit=MAX_BYTES):
        if previous[2] > limit:
            raise _unsafe(f"App store file exceeds its size limit: {filename}")
        with os.fdopen(os.open(filename, READ_FLAGS, dir_fd=self.root), "rb") as stream:
            if stamp(os.fstat(stream.fileno())) != previous:
                raise _unsafe(f"App store file changed while opening: {filename}")
            content = stream.read(limit + 1)
            if (len(content) != previous[2] or stamp(os.fstat(stream.fileno())) != previous
                    or self.file_stamp(filename) != previous):
                raise _unsafe(f"App store file changed while reading: {filename}")
        try:
            return json.loads(content.decode("utf-8"), object_pairs_hook=_unique_object)
        except (ValueError, RecursionError) as error:
            raise _invalid(f"App store file could not be decoded: {filename}") from error

    def bind(self, library):
        contents = (json.dumps({"version": 1, "library_root": library}) + "\n").encode()
        if self.file_stamp(FILENAME) != self.previous:
            raise _unsafe("Instance records changed before binding the firmware library")
        self.binding_stamp = self.publish(BINDING, contents, None, ".atlas-library-")
        self.binding_confirmed = True

    def apply(self, changes):
        """Apply field deltas by UUID; a None delta removes just that record."""
        records = dict(self.records)
        for key, fields in changes.items():
            key = uuid_key(key)
            if not isinstance(key, str) or not _UPPER_UUID.fullmatch(key.upper()):
                raise _invalid("Instance delta requires a canonical UUID")
            if fields is None:
                records.pop(key, None)
            else:
                records[key] = {**records.get(key, {}), **fields, "id": key.upper()}
        if records == self.records:
            return
        if self.scoped and not self.binding_confirmed:
            raise AtlasError("app_scope_unverified", "Cannot change records without a verified App firmware library binding")
        _validate(list(records.values()))
        try:
            contents = (json.dumps({"version": 1, "records": list(records.values())}, ensure_ascii=False,
                                   indent=2, sort_keys=True, allow_nan=False) + "\n").encode()
        except (ValueError, UnicodeError) as error:
            raise _invalid("Instance fields cannot be encoded") from error
        if len(contents) > MAX_BYTES:
            raise _invalid("Instance records exceed 128 KiB")
        self.previous = self.publish(FILENAME, contents, self.previous, ".instances-")
        self.records = records

    def publish(self, filename, contents, previous, prefix):
        name = f"{prefix}{uuid.uuid4()}.tmp"
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=self.root)
        with os.fdopen(fd, "wb") as stream:
            identity = os.fstat(fd)
            try:
                stream.write(contents)
                stream.flush()
                os.fsync(fd)
                self.check()
                if self.file_stamp(filename) != previous or self.file_stamp(FILENAME) != self.previous:
                    raise _unsafe(f"App store file changed before publication: {filename}")
                staged = _stat(self.root, name)
                if (staged is None or not os.path.samestat(identity, staged)
                        or _file(staged, name) != stamp(os.fstat(fd)) or staged.st_size != len(contents)):
                    raise _unsafe("Staged instance records changed before publication")
                if previous is None:
                    _exclusive_publish(self.root, name, filename)
                else:
                    os.replace(name, filename, src_dir_fd=self.root, dst_dir_fd=self.root)
                os.fsync(self.root)
                return self.file_stamp(filename)
            finally:
                current = _stat(self.root, name)
                if current is not None and os.path.samestat(identity, current):
                    os.unlink(name, dir_fd=self.root)
