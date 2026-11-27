"""Byte-zero log streams with pinned run directories and rotation handling."""
import base64
import codecs
from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import re
import time

from . import AtlasError, Deadline, atomic_output, local_json, open_regular, path, private_dir, write_json

NAMES = ("uart0.log", "uart1.log", "uart2.log", "qemu.log", "stderr.log", "virtual-peer.log", "adapter-runner.log")
CHUNK = 32768
_LEGACY_RUN = re.compile(r"m-[0-9a-f]{12}")


@contextmanager
def run_directory(client, status):
    root = status.get("runRoot")
    source = "status"
    if root is None:
        source = "broker_config"
        try:
            config = local_json(client.root / "native-broker", "config.json", 4096)
        except FileNotFoundError:
            config = {}
        run = config.get("run")
        if config:
            if config.get("id") != client.id or not isinstance(run, str) or not _LEGACY_RUN.fullmatch(run):
                raise AtlasError("unsafe_run_root", "Native broker config does not match this session")
            root = str(client.root / run)
        elif client.expected_pid is not None:
            # The owned helper starts at most once per prepared session.
            candidates = [entry for entry in client.root.iterdir() if _LEGACY_RUN.fullmatch(entry.name)]
            if len(candidates) == 1:
                source, root = "owned_single_run", str(candidates[0])
    if root is None:
        yield None, None, "bridge_limited"
        return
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
        self.checked_legacy = False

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
        if self.stream is not None:
            args["cursor"] = {"streamID": self.stream, "offset": self.offset}
        response = self.client.request("logs", args, timeout=timeout)
        if response.get("version") != 2:
            self.missing_verified = False
            if self.checked_legacy:
                return b"", False, False
            self.checked_legacy = True
            data = str(response.get("text", "")).encode()
            self.missing = not bool(data)
            self.offset = len(data)
            return data, True, False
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
            match = pattern.search(content.decode("utf-8", errors="replace"))
            if match:
                return {"status": "matched", "name": name, "match": match[0],
                        "groups": list(match.groups()), "source": source, **cursor.metadata()}
            deadline.pause(.1)


def export(client, status, destination, *, deadline=None):
    destination = path(destination)
    protected = client.root.parent if client.expected_pid is not None else client.root
    if destination.resolve().is_relative_to(protected):
        raise AtlasError("invalid_output", "Export outside the session directory", exit_code=2)
    destination.mkdir(parents=True, exist_ok=True)
    if not destination.is_dir():
        raise AtlasError("invalid_output", "Log export requires a directory", exit_code=2)
    report = {"path": str(destination), "files": {}}
    with run_directory(client, status) as (_, fd, source):
        for name in NAMES:
            cursor = Cursor(client, name, fd)
            count = 0
            output = destination / name
            with atomic_output(output) as stream:
                for data, reset in chunks(cursor, deadline):
                    if reset and count:
                        stream.seek(0)
                        stream.truncate()
                        count = 0
                    stream.write(data)
                    count += len(data)
            if cursor.missing:
                output.unlink()
            report["files"][name] = {"bytes": count, **cursor.metadata()}
        report.update(source=source, complete=fd is not None, ok=fd is not None)
    write_json(destination / "logs.json", report)
    return report
