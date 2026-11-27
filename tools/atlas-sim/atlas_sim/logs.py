"""Byte-zero log streams with pinned run directories and rotation handling."""
import base64
import codecs
import ctypes
import errno
import hashlib
from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import time

from . import AtlasError, Deadline, local_json, open_regular, path, path_contains, private_dir, write_json
from .client import is_uuid

NAMES = ("uart0.log", "uart1.log", "uart2.log", "qemu.log", "stderr.log", "virtual-peer.log", "adapter-runner.log")
CHUNK = 32768
_LEGACY_RUN = re.compile(r"m-[0-9a-f]{12}")


def _broker_run(client, status):
    directory = client.root / "native-broker"
    config = local_json(directory, "config.json", 4096, private=True)
    state = local_json(directory, "state.json", 4096, private=True)
    digest = client.descriptor.get("approvalDigest")
    run, broker_id = config.get("run"), config.get("id")
    if (not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None
            or config.get("approvalDigest") != digest or config.get("version") != 1
            or not is_uuid(broker_id) or not isinstance(run, str) or not _LEGACY_RUN.fullmatch(run)
            or state.get("id") != broker_id or state.get("run") != run or state.get("version") != 1
            or state.get("state") not in ("running", "exited", "failed")
            or (status.get("hostProcessRunning") is True and state["state"] != "running")
            or (status.get("cleanup") == "reaped" and state.get("cleanup") != "reaped")):
        return None
    return client.root / run


@contextmanager
def run_directory(client, status):
    root = status.get("runRoot")
    if root is not None:
        if not isinstance(root, str):
            raise AtlasError("unsafe_run_root", "runRoot must be an absolute path or null")
        directory = Path(root)
        if directory.parent != client.root or str(directory) != root or directory.name in ("", ".", ".."):
            raise AtlasError("unsafe_run_root", "runRoot must be a canonical direct child of SESSION")
        with ExitStack() as stack:
            try:
                fd = stack.enter_context(private_dir(directory))
            except FileNotFoundError:
                raise AtlasError("run_root_missing", f"Runtime run directory is missing: {directory}") from None
            yield directory, fd, "status"
        return
    if status.get("run_root_present", "runRoot" in status):
        yield None, None, "bridge_limited"
        return
    source = "broker_config"
    try:
        directory = _broker_run(client, status)
    except (AtlasError, OSError, ValueError):
        directory = None
        if client.expected_pid is not None and not os.path.lexists(client.root / "native-broker"):
            # The owned developer helper starts at most once per prepared session.
            candidates = [entry for entry in client.root.iterdir() if _LEGACY_RUN.fullmatch(entry.name)]
            if len(candidates) == 1:
                source, directory = "owned_single_run", candidates[0]
    with ExitStack() as stack:
        fd = None
        if directory is not None:
            try:
                fd = stack.enter_context(private_dir(directory))
            except (AtlasError, OSError):
                pass
        if fd is None:
            yield None, None, "bridge_limited"
        else:
            yield directory, fd, source


class Cursor:
    def __init__(self, client, name, fd):
        if name not in NAMES:
            raise AtlasError("invalid_log", f"Unknown log: {name}", exit_code=2)
        self.client, self.name, self.fd = client, name, fd
        self.stream = None
        self.offset = 0
        self.anchor = b""
        self.missing = True
        self.missing_verified = True
        self.complete = fd is not None
        self.skipped = 0
        self.legacy_window = None

    def read(self, timeout=None):
        if self.fd is None:
            return self._bridge(timeout)
        try:
            fd = open_regular(self.name, self.fd)
        except FileNotFoundError:
            changed = self.stream is not None
            self.stream, self.offset, self.anchor, self.missing = None, 0, b"", True
            return b"", changed, False
        with os.fdopen(fd, "rb", buffering=0):
            before = os.fstat(fd)
            identity = before.st_dev, before.st_ino
            changed = self.stream != identity or before.st_size < self.offset
            if not changed and self.anchor:
                changed = self.anchor != os.pread(fd, len(self.anchor), self.offset - len(self.anchor))
            if changed:
                self.offset, self.anchor = 0, b""
            data = os.pread(fd, CHUNK, self.offset)
            after = os.fstat(fd)
            self.stream, self.missing = identity, False
            if after.st_size < self.offset + len(data):
                self.stream, self.offset, self.anchor = None, 0, b""
                return b"", True, True
            self.offset += len(data)
            self.anchor = (self.anchor + data)[-64:]
            return data, changed, self.offset < after.st_size

    def _bridge(self, timeout):
        if self.name == "adapter-runner.log":
            self.missing_verified = False
            return b"", False, False
        args = {"name": self.name, "stream": True, "limit": CHUNK}
        if self.legacy_window is not None:
            args = {"name": self.name}
        elif self.stream is not None:
            args["cursor"] = {"streamID": self.stream, "offset": self.offset}
        response = self.client.request("logs", args, timeout=timeout)
        if response.get("version") != 2:
            return self._text_window(response)
        if type(response.get("missing")) is not bool or type(response.get("hasMore")) is not bool:
            raise AtlasError("invalid_log_response", "Invalid bridge log response")
        stream = response.get("streamID")
        # The first cursor-less response is a tail probe. Ask for offset zero
        # when a stream identity is available; legacy bridge caps still apply.
        if stream is not None and (stream != self.stream or response.get("reset")) and response.get("skippedBytes"):
            args["cursor"] = {"streamID": stream, "offset": 0}
            response = self.client.request("logs", args, timeout=timeout)
        try:
            data = base64.b64decode(response["dataBase64"], validate=True)
            next_offset, skipped = response["nextOffset"], response["skippedBytes"]
            if type(next_offset) is not int or next_offset < len(data) or type(skipped) is not int or skipped < 0:
                raise ValueError("invalid cursor offset")
        except (ValueError, KeyError, TypeError) as error:
            raise AtlasError("invalid_log_response", str(error)) from error
        changed = response.get("reset") is True or self.stream != response.get("streamID")
        self.missing = response["missing"]
        self.skipped += skipped
        self.stream, self.offset = response.get("streamID"), next_offset
        return data, changed, response["hasMore"]

    def _text_window(self, response):
        text = response.get("text")
        if not isinstance(text, str) or ("missing" in response and type(response["missing"]) is not bool):
            raise AtlasError("invalid_log_response", "Invalid legacy text response")
        data = text.encode()
        previous, was_missing = self.legacy_window, self.missing
        self.legacy_window = data
        self.missing_verified = False
        # Legacy Runtime supplies "truncated" for an existing file, even
        # when it contains zero bytes. Missing files only supply empty text.
        self.missing = response.get("missing", not data and "truncated" not in response)
        self.offset = len(data)
        if previous is not None and self.missing == was_missing and data.startswith(previous):
            return data[len(previous):], False, False
        return data, True, False

    def metadata(self):
        return {"missing": self.missing, "missing_verified": self.missing_verified,
                "complete": self.complete, "skipped_bytes": self.skipped}


def chunks(cursor, deadline=None):
    more = True
    while more:
        data, reset, more = cursor.read(timeout=deadline.check() if deadline else None)
        yield data, reset


def read(client, status, name="uart0.log"):
    with run_directory(client, status) as (_, fd, source):
        cursor = Cursor(client, name, fd)
        result = bytearray()
        for data, reset in chunks(cursor):
            if reset:
                result.clear()
            result.extend(data)
        return {"name": name, "text": result.decode("utf-8", errors="replace"), "bytes": len(result),
                "source": source, **cursor.metadata()}


def follow(client, status, name, *, timeout=None, poll=.15):
    deadline = Deadline(timeout) if timeout is not None else None
    with run_directory(client, status) as (_, fd, source):
        cursor = Cursor(client, name, fd)
        decoder = None
        while True:
            for data, reset in chunks(cursor, deadline):
                if decoder is None or reset:
                    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
                if data or reset:
                    yield {"name": name, "text": decoder.decode(data), "bytes": len(data), "reset": reset,
                           "source": source, **cursor.metadata()}
            if deadline:
                if deadline.remaining() <= poll:
                    return
                deadline.pause(poll)
            else:
                time.sleep(poll)


def wait_log(client, status, regex, name="uart0.log", *, timeout=30):
    try:
        pattern = re.compile(regex)
    except re.error as error:
        raise AtlasError("invalid_regex", str(error), exit_code=2) from error
    deadline = Deadline(timeout)
    with run_directory(client, status) as (_, fd, source):
        cursor = Cursor(client, name, fd)
        content = bytearray()
        while True:
            for data, reset in chunks(cursor, deadline):
                if reset:
                    content.clear()
                content.extend(data)
            match = None if cursor.missing else pattern.search(content.decode("utf-8", errors="replace"))
            if match:
                return {"status": "matched", "name": name, "match": match[0],
                        "groups": list(match.groups()), "source": source, **cursor.metadata()}
            deadline.pause(.1)


def _copy(client, fd, name, output, deadline=None, preview_bytes=0):
    cursor = Cursor(client, name, fd)
    preview = bytearray()
    digest, count = hashlib.sha256(), 0
    with output.open("xb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        for data, reset in chunks(cursor, deadline):
            if reset and count:
                stream.seek(0)
                stream.truncate()
                digest, count = hashlib.sha256(), 0
                preview.clear()
            stream.write(data)
            digest.update(data)
            count += len(data)
            if len(preview) < preview_bytes:
                preview.extend(data[:preview_bytes - len(preview)])
        stream.flush()
        os.fsync(stream.fileno())
    if cursor.missing:
        output.unlink()
    return {"bytes": count, "sha256": None if cursor.missing else digest.hexdigest(), **cursor.metadata()}, bytes(preview)


def destination_path(destination):
    destination = path(destination)
    return destination.parent.resolve() / destination.name


def verify_archive(destination, session_id, generation, *, final=False, expected=None, deadline=None):
    destination = destination_path(destination)
    try:
        report = local_json(destination, "logs.json", 65536, private=True)
        if (type(generation) is not int or report.get("archive_version") != 1 or report.get("session_id") != session_id
                or type(report.get("generation")) is not int or report["generation"] != generation
                or report.get("path") != str(destination) or (expected is not None and report != expected)
                or (final and (report.get("final") is not True or report.get("complete") is not True))
                or not isinstance(report.get("files"), dict) or set(report["files"]) != set(NAMES)):
            raise ValueError("archive receipt does not match this session and generation")
        with private_dir(destination) as root:
            for name, item in report["files"].items():
                if (not isinstance(item, dict) or type(item.get("missing")) is not bool
                        or type(item.get("bytes")) is not int or item["bytes"] < 0
                        or (final and (item.get("complete") is not True or item.get("missing_verified") is not True))):
                    raise ValueError(f"invalid archive receipt for {name}")
                try:
                    fd = open_regular(name, root, private=True)
                except FileNotFoundError:
                    if item["missing"] and item["bytes"] == 0 and item.get("sha256") is None:
                        continue
                    raise
                with os.fdopen(fd, "rb") as stream:
                    digest, size = hashlib.sha256(), 0
                    while data := stream.read(CHUNK):
                        if deadline:
                            deadline.check()
                        digest.update(data)
                        size += len(data)
                if item["missing"] or size != item["bytes"] or digest.hexdigest() != item.get("sha256"):
                    raise ValueError(f"archive bytes differ from receipt for {name}")
    except (OSError, ValueError) as error:
        raise AtlasError("archive_unverified", f"Cannot verify log archive {destination}: {error}") from error
    return report


def publish_directory(source, target):
    libc = ctypes.CDLL(None, use_errno=True)
    if sys.platform == "darwin":
        result = libc.renameatx_np(-2, os.fsencode(source), -2, os.fsencode(target), 4)
    elif sys.platform.startswith("linux") and hasattr(libc, "renameat2"):
        result = libc.renameat2(-100, os.fsencode(source), -100, os.fsencode(target), 1)
    else:
        raise AtlasError("archive_unavailable", "This platform has no exclusive directory rename")
    if result:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), str(target))
    parent = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)


def export(client, status, destination, *, deadline=None, expected=None):
    destination = destination_path(destination)
    protected = client.root.parent if client.expected_pid is not None else client.root
    if path_contains(protected, destination):
        raise AtlasError("invalid_output", "Export outside the session directory", exit_code=2)
    generation = status.get("generation")
    if type(generation) is not int:
        raise AtlasError("generation_unavailable", "Archive requires a verified session generation")
    final = status.get("hostProcessRunning") is False and status.get("cleanup") == "reaped"
    if os.path.lexists(destination):
        return verify_archive(destination, client.id, generation, final=final, expected=expected, deadline=deadline)
    destination.parent.mkdir(parents=True, exist_ok=True)
    report = {"archive_version": 1, "path": str(destination), "session_id": client.id,
              "generation": generation, "final": final, "files": {}}
    temporary = Path(tempfile.mkdtemp(prefix=".atlas-logs-", dir=destination.parent))
    try:
        with run_directory(client, status) as (_, fd, source):
            for name in NAMES:
                report["files"][name], _ = _copy(client, fd, name, temporary / name, deadline)
            report.update(source=source, complete=fd is not None, ok=fd is not None)
        if expected is not None:
            # The original receipt keeps its provenance label. Restoration
            # must re-establish the same identity, completeness and bytes.
            if {**report, "source": expected.get("source")} != expected:
                raise AtlasError("archive_unverified", f"Retained logs differ from the original archive receipt: {destination}")
            report = expected
        write_json(temporary / "logs.json", report)
        try:
            publish_directory(temporary, destination)
        except OSError as error:
            if error.errno in (errno.EEXIST, errno.ENOTEMPTY):
                return verify_archive(destination, client.id, generation, final=final, expected=expected, deadline=deadline)
            raise
        return report
    finally:
        if temporary.exists():
            shutil.rmtree(temporary)


def preview(client, status, home, name="uart0.log"):
    """Publish one log snapshot without embedding unbounded bytes in an RPC."""
    if name not in NAMES:
        raise AtlasError("invalid_log", f"Unknown log: {name}", exit_code=2)
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    with private_dir(home):
        folder = Path(tempfile.mkdtemp(prefix="log-", dir=home))
    try:
        with run_directory(client, status) as (_, fd, source):
            output = folder / name
            item, head = _copy(client, fd, name, output, Deadline(30), preview_bytes=4096)
        if item["missing"]:
            folder.rmdir()
        return {"name": name, "path": None if item["missing"] else str(output),
                "source": source, "preview": head.decode("utf-8", errors="replace"),
                "preview_truncated": item["bytes"] > len(head), **item}
    except BaseException:
        shutil.rmtree(folder)
        raise
