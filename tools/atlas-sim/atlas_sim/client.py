"""The Runtime v1 one-request-per-connection Unix socket protocol."""
import ctypes
import json
import os
from pathlib import Path
import socket
import stat
import struct
import sys
import uuid

from . import AtlasError, Deadline, local_json, private_dir

MAX_MESSAGE = 65536
GEOMETRIES = {(192, 490), (212, 520), (336, 480), (432, 514), (466, 466)}


def unix_path(value):
    if len(os.fsencode(value)) > 103:
        raise AtlasError("socket_path_limit", f"Unix socket path exceeds 103 bytes: {value}")
    return value


def is_uuid(value):
    try:
        return isinstance(value, str) and str(uuid.UUID(value)) == value
    except ValueError:
        return False


def peer_identity(connection):
    if hasattr(socket, "SO_PEERCRED"):
        pid, uid, _ = struct.unpack("3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        return pid, uid
    if sys.platform == "darwin":
        uid, gid = ctypes.c_uint(), ctypes.c_uint()
        getpeereid = ctypes.CDLL(None, use_errno=True).getpeereid
        if getpeereid(connection.fileno(), ctypes.byref(uid), ctypes.byref(gid)):
            raise OSError(ctypes.get_errno(), "getpeereid failed")
        pid, = struct.unpack("i", connection.getsockopt(0, 2, 4))  # SOL_LOCAL, LOCAL_PEERPID
        return pid, uid.value
    raise AtlasError("peer_unavailable", "This platform cannot authenticate local socket peers")


def socket_info(fd):
    info = os.stat("control.sock", dir_fd=fd, follow_symlinks=False)
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600:
        raise AtlasError("unsafe_socket", "Expected an owned control.sock with mode 0600")
    return info.st_dev, info.st_ino


class Client:
    def __init__(self, session, expected_id=None, expected_pid=None):
        self.root = Path(session)
        self.expected_pid = expected_pid
        self.descriptor = local_json(self.root, "session.json", MAX_MESSAGE)
        descriptor = self.descriptor
        self.id = descriptor.get("id")
        self.geometry = descriptor.get("width"), descriptor.get("height")
        if (type(descriptor.get("version")) is not int or descriptor["version"] != 1
                or not is_uuid(self.id) or (expected_id is not None and self.id != expected_id)
                or descriptor.get("directory") != str(self.root) or descriptor.get("socket") != "control.sock"
                or descriptor.get("framebuffer") != "frame.raw"
                or any(type(n) is not int for n in self.geometry) or self.geometry not in GEOMETRIES):
            raise AtlasError("invalid_session", f"Invalid or replaced session descriptor: {self.root}")

    def request(self, command, arguments=None, timeout=None):
        arguments = {} if arguments is None else arguments
        if not isinstance(arguments, dict):
            raise AtlasError("invalid_request", "Bridge arguments must be an object", exit_code=2)
        inner = arguments.get("connectionTimeoutSeconds")
        if timeout is None:
            timeout = 20 if command in ("start", "stop") else 10
            if type(inner) is int:
                timeout = max(timeout, inner + 15)
        elif type(inner) is int and timeout <= inner:
            raise AtlasError("invalid_timeout", "Socket timeout must exceed connectionTimeoutSeconds", exit_code=2)
        deadline = Deadline(timeout)
        payload = json.dumps({"version": 1, "id": self.id, "command": command,
                              "arguments": arguments}, allow_nan=False).encode() + b"\n"
        if len(payload) > MAX_MESSAGE:
            raise AtlasError("message_limit", "Bridge request exceeds 64 KiB", exit_code=2)
        node = unix_path(self.root / "control.sock")
        sent = False
        try:
            with private_dir(self.root) as root_fd, socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                before = socket_info(root_fd)
                connection.settimeout(deadline.check())
                connection.connect(str(node))
                pid, uid = peer_identity(connection)
                with private_dir(self.root) as current_fd:
                    original, current = os.fstat(root_fd), os.fstat(current_fd)
                    if (uid != os.getuid() or (self.expected_pid is not None and pid != self.expected_pid)
                            or (original.st_dev, original.st_ino) != (current.st_dev, current.st_ino)
                            or socket_info(current_fd) != before):
                        raise AtlasError("peer_identity", "Connected socket does not belong to the expected session")
                connection.settimeout(deadline.check())
                sent = True
                connection.sendall(payload)
                data = bytearray()
                while b"\n" not in data:
                    connection.settimeout(deadline.check())
                    chunk = connection.recv(MAX_MESSAGE + 1 - len(data))
                    if not chunk:
                        raise AtlasError("bridge_closed", "Bridge closed before returning a response")
                    data.extend(chunk)
                    if len(data) > MAX_MESSAGE:
                        raise AtlasError("message_limit", "Bridge response exceeds 64 KiB")
                response = json.loads(data)
                if data.count(b"\n") != 1 or not data.endswith(b"\n") or not isinstance(response, dict) or type(response.get("ok")) is not bool:
                    raise AtlasError("invalid_response", "Invalid bridge response envelope")
        except (TimeoutError, OSError, ValueError, AtlasError) as error:
            if isinstance(error, AtlasError):
                error.details["requestMayHaveBeenSent"] = sent
                raise
            code = "timeout" if isinstance(error, TimeoutError) else "bridge_io"
            raise AtlasError(code, str(error), exit_code=3 if code == "timeout" else 1,
                             requestMayHaveBeenSent=sent) from error
        if response["ok"] is False:
            failure = response.get("error")
            if not isinstance(failure, dict) or not isinstance(failure.get("code"), str):
                raise AtlasError("invalid_response", "Bridge error envelope is invalid", requestMayHaveBeenSent=True)
            raise AtlasError(failure["code"], str(failure.get("message", command)), bridgeRejected=True)
        result = response.get("result")
        if not isinstance(result, dict):
            raise AtlasError("invalid_response", "Bridge did not return a result object", requestMayHaveBeenSent=True)
        if command in ("status", "start", "stop") and result.get("id") != self.id:
            raise AtlasError("invalid_response", "Bridge status belongs to a different session", requestMayHaveBeenSent=True)
        return result
