"""Local Atlas Simulator automation SDK. Python 3.10+, standard library only."""
from contextlib import contextmanager
import json
import math
import os
from pathlib import Path
import secrets
import stat
import sys
from threading import Thread
import time
import unicodedata

__version__ = "0.1.0"
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


class AtlasError(Exception):
    def __init__(self, code, message, *, exit_code=1, **details):
        super().__init__(message)
        self.code = code
        self.exit_code = exit_code
        self.details = details

    def result(self):
        return {"ok": False, "error": {"code": self.code, "message": str(self)}, **self.details}


class Deadline:
    def __init__(self, seconds):
        if not isinstance(seconds, (int, float)) or isinstance(seconds, bool) or not math.isfinite(seconds) or seconds <= 0:
            raise AtlasError("invalid_timeout", "Timeout must be a finite positive number", exit_code=2)
        self.end = time.monotonic() + seconds

    def remaining(self):
        return max(0.0, self.end - time.monotonic())

    def check(self):
        remaining = self.remaining()
        if not remaining:
            raise AtlasError("timeout", "Deadline exceeded", exit_code=3)
        return remaining

    def pause(self, seconds=.1):
        time.sleep(min(seconds, self.check()))


def path(value):
    return Path(os.path.abspath(Path(value).expanduser()))


def _case_insensitive(location):
    if sys.platform != "darwin":
        return False
    try:
        # Darwin's <sys/unistd.h> defines _PC_CASE_SENSITIVE as 11.
        return os.pathconf(location, os.pathconf_names.get("PC_CASE_SENSITIVE", 11)) == 0
    except OSError:
        return False


def path_contains(directory, target):
    """Compare lexical and resolved paths using the filesystem's directory identities."""
    def ancestors(location):
        for ancestor in (location, *location.parents):
            try:
                info = ancestor.stat()
            except (FileNotFoundError, NotADirectoryError):
                continue
            yield ancestor, info, location.relative_to(ancestor).parts

    directory, target = path(directory), path(target)
    bases = tuple(dict.fromkeys((directory, directory.resolve())))
    targets = tuple(dict.fromkeys((target, target.resolve())))
    if any(candidate.is_relative_to(base) for base in bases for candidate in targets):
        return True
    target_ancestors = [entry for candidate in targets for entry in ancestors(candidate)]
    for base in bases:
        anchor, info, suffix = next(ancestors(base))
        for _, target_info, remainder in target_ancestors:
            if not os.path.samestat(info, target_info):
                continue
            prefix = remainder[:len(suffix)]
            insensitive = _case_insensitive(anchor)
            def _norm(part):
                text = unicodedata.normalize("NFD", part) if sys.platform == "darwin" else part
                return text.casefold() if insensitive else text
            if prefix == suffix or tuple(_norm(part) for part in prefix) == tuple(_norm(part) for part in suffix):
                return True
    return False


@contextmanager
def private_dir(directory):
    """Open a canonical directory using no-follow descriptors for every component."""
    directory = Path(directory)
    if not directory.is_absolute() or ".." in directory.parts or directory.anchor != "/":
        raise AtlasError("unsafe_directory", f"Expected an absolute private directory: {directory}")
    fd = os.open("/", DIR_FLAGS)
    try:
        for name in directory.parts[1:]:
            next_fd = os.open(name, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        info = os.fstat(fd)
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise AtlasError("unsafe_directory", f"Expected owned mode 0700 directory: {directory}")
        yield fd
    finally:
        os.close(fd)


def open_regular(name, dir_fd=None, *, owned=True, private=False):
    fd = os.open(name, READ_FLAGS, dir_fd=dir_fd)
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or
            (owned and (info.st_uid != os.getuid() or info.st_nlink != 1)) or
            (private and stat.S_IMODE(info.st_mode) != 0o600)):
        os.close(fd)
        raise AtlasError("unsafe_file", f"Invalid file type, owner, links or mode: {name}")
    return fd


def local_json(directory, name, limit=65536, *, private=False):
    with private_dir(directory) as fd:
        with os.fdopen(open_regular(name, fd, private=private), "rb") as stream:
            data = stream.read(limit + 1)
    if len(data) > limit:
        raise AtlasError("file_limit", f"JSON exceeds {limit} bytes: {name}")
    value = json.loads(data)
    if not isinstance(value, dict):
        raise AtlasError("invalid_json", f"Expected a JSON object: {name}")
    return value


@contextmanager
def atomic_output(destination, *, dir_fd=None):
    if dir_fd is None:
        destination = path(destination)
        destination.parent.mkdir(parents=True, exist_ok=True)
        parent = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            with atomic_output(destination, dir_fd=parent) as stream:
                yield stream
        finally:
            os.close(parent)
        return
    filename = Path(destination).name
    name = f".{filename}.{secrets.token_hex(16)}"
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600, dir_fd=dir_fd)
    try:
        with os.fdopen(fd, "wb") as stream:
            yield stream
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        os.fsync(dir_fd)
    finally:
        try:
            os.unlink(name, dir_fd=dir_fd)
        except FileNotFoundError:
            pass


def write_json(destination, value, *, dir_fd=None):
    with atomic_output(destination, dir_fd=dir_fd) as stream:
        stream.write((json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode())


def reap_in_background(process):
    """Reap a detached worker if this SDK process outlives it."""
    Thread(target=process.wait, name=f"atlas-reap-{process.pid}", daemon=True).start()
