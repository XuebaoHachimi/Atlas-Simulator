"""Own CLI helpers and storage transactions, or borrow a GUI session."""
from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import subprocess
import sys

from . import AtlasError, Deadline, local_json, path, private_dir, reap_in_background, write_json
from .client import Client, is_uuid, unix_path
from .env import Environment
from .registry import Registry, alias

TMP_ROOT = Path("/private/tmp")
_CONTAINER = re.compile(r"atl-[0-9a-f]{8}")
_DEEPEST_SOCKET = "session/m-000000000000/tmp/q66-qmp-12345678/input.sock"


def reserve():
    while True:
        root = TMP_ROOT / ("atl-" + secrets.token_hex(4))
        unix_path(root / _DEEPEST_SOCKET)
        try:
            root.mkdir(mode=0o700)
        except FileExistsError:
            continue
        with private_dir(root) as fd:
            info = os.fstat(fd)
        nonce = secrets.token_hex(16)
        write_json(root / ".reservation.json", {"version": 1, "nonce": nonce,
                                                "device": info.st_dev, "inode": info.st_ino})
        return root, nonce, [info.st_dev, info.st_ino]


def process_identity(pid):
    if type(pid) is not int or pid <= 1:
        return None
    try:
        result = subprocess.run(["/bin/ps", "-ww", "-p", str(pid), "-o", "uid=", "-o", "state=",
                                 "-o", "lstart=", "-o", "command="], capture_output=True, text=True, timeout=2)
    except subprocess.TimeoutExpired as error:
        raise AtlasError("process_identity", f"Timed out inspecting process {pid}", exit_code=3) from error
    if result.returncode:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return None
        raise AtlasError("process_identity", f"Cannot inspect live process {pid}")
    fields = result.stdout.strip().split(None, 2)
    if len(fields) != 3:
        raise AtlasError("process_identity", f"Invalid process metadata for {pid}")
    if fields[1].startswith("Z"):
        return None
    return {"uid": int(fields[0]), "launch": fields[2]}


def _start(client, deadline):
    state = client.request("start", timeout=deadline.check())
    generation = state.get("generation")
    while state.get("hostProcessRunning") is True and state.get("adapterState") == "starting":
        deadline.pause(.05)
        state = client.request("status", timeout=deadline.check())
    if (state.get("hostProcessRunning") is not True or state.get("generation") != generation
            or state.get("adapterState") not in (None, "running")):
        raise AtlasError("start_unconfirmed", "Runtime control endpoint did not become ready", receipt=state)
    return state


class Simulator:
    def __init__(self, env=None):
        self.env = env or Environment.discover()
        self.registry = Registry(self.env.home)

    def firmware(self, action="list", source=None, model=None):
        if action == "list":
            return self.env.call("library-catalog")
        if action == "inspect":
            return self.env.call("library-probe", "--input", path(source))
        if action == "import":
            args = ["--input", path(source)]
            if model:
                args += ["--model", model]
            return self.env.call("library-import", *args)
        raise AtlasError("invalid_action", f"Unknown firmware action: {action}", exit_code=2)

    def client(self, target=None):
        return self.client_for(self.registry.session(target))

    def client_for(self, item):
        if not item.get("id"):
            raise AtlasError("session_unready", "Session preparation did not finish", session=item)
        return Client(item["session"], item["id"], None if item["borrowed"] else item.get("helper_pid"))

    def status(self, target=None, timeout=None):
        item = self.registry.session(target)
        if item["phase"] in {"stopped", "committed", "archived", "retiring", "helper_exited"}:
            state = item["stopped"]
        else:
            state = self.client_for(item).request("status", timeout=timeout)
        return {**state, "session": item, "runRoot": state.get("runRoot")}

    def ps(self, discover=False):
        result = {"sessions": list(self.registry.read()["sessions"].values())}
        if discover:
            result["discoverable"] = self.env.call("discover", bundled=False).get("sessions", [])
        return result

    def attach(self, source, name=None):
        if not Path(source).expanduser().is_absolute():
            candidates = self.ps(discover=True)["discoverable"]
            matches = [row["directory"] for row in candidates if row.get("id") == source]
            if len(matches) != 1:
                raise AtlasError("session_not_found", f"Discoverable GUI session not found: {source}")
            source = matches[0]
        session = path(source).parent.resolve() / path(source).name
        client = Client(session)
        observed = client.request("status")
        name = alias(name or client.id)
        item = {"alias": name, "id": client.id, "session": str(session), "phase": "attached",
                "borrowed": True, "profile": observed.get("profileID"), "instance_id": None}
        with self.registry.lock("lifecycle:" + name), self.registry.edit() as data:
            if (name in data["sessions"] or name in data["instances"]
                    or any(row.get("id") == client.id for row in data["sessions"].values())):
                raise AtlasError("alias_exists", "Alias or session already registered")
            data["sessions"][name] = item
        return item

    def detach(self, target=None):
        item = self.registry.session(target)
        with self.registry.lock("lifecycle:" + item["alias"]), self.registry.edit() as data:
            current = data["sessions"].get(item["alias"])
            if current != item or not item["borrowed"]:
                raise AtlasError("detach_refused", "Only a currently borrowed session can be detached")
            del data["sessions"][item["alias"]]
        return {"status": "detached", "sessionID": item["id"], "borrowed": True}

    def up(self, target, *, profile=None, timeout=90, gdb=False, gdb_port=None, gdb_wait=False):
        instance = self.registry.instance(target) if profile is None else None
        name = instance["alias"] if instance else alias(target)
        with self.registry.lock("lifecycle:" + name):
            return self._up(name, instance, profile, timeout, gdb or gdb_wait or gdb_port is not None, gdb_port, gdb_wait)

    def _up(self, name, instance, profile, timeout, gdb, gdb_port, gdb_wait, *, env=None):
        deadline = Deadline(timeout)
        env = env or self.env
        profile = instance["profile"] if instance else profile
        if gdb_port is not None and (type(gdb_port) is not int or not 0 <= gdb_port <= 65535):
            raise AtlasError("invalid_port", "GDB port must be 0–65535", exit_code=2)
        data = self.registry.read()
        if name in data["sessions"] or (instance is None and name in data["instances"]):
            raise AtlasError("session_exists", f"Existing instance or session owns alias {name}")
        root, nonce, identity = reserve()
        session = root / "session"
        item = {"alias": name, "profile": profile, "instance_id": instance["uuid"] if instance else None,
                "session": str(session), "container": str(root), "container_identity": identity,
                "borrowed": False, "phase": "preparing", "environment": env.pins(),
                "gdb": {"enabled": gdb, "port": gdb_port, "wait": gdb_wait}}
        self.registry.save_session(item)
        args = ["--profile-id", profile, "--session-root", root, "--reservation-nonce", nonce]
        if instance:
            args += ["--instance-id", instance["uuid"]]
        if gdb:
            args += ["--gdb"]
            if gdb_port is not None:
                args += ["--gdb-port", gdb_port]
            if gdb_wait:
                args += ["--gdb-wait"]
        helper = None
        try:
            prepared = env.call("prepare-bundled", *args, timeout=deadline.check())
            client = Client(session)
            digest = prepared.get("identityDigest")
            if (prepared.get("id") != client.id or prepared.get("directory") != str(session)
                    or prepared.get("executionApproved") is not True or not isinstance(digest, str)
                    or re.fullmatch(r"[0-9a-f]{64}", digest) is None
                    or client.descriptor.get("approvalDigest") != digest):
                raise AtlasError("prepare_unverified", "Runtime preparation identity was not verified")
            item.update(id=client.id, phase="prepared")
            if instance:
                binding = local_json(session, "instance-storage.json")
                transaction = binding.get("transactionID")
                if isinstance(transaction, str):
                    item["transaction_id"] = transaction
                if (binding.get("available") is not True or binding.get("instanceID") != instance["uuid"]
                        or not isinstance(transaction, str) or re.fullmatch(r"r-[0-9a-f]{32}", transaction) is None):
                    raise AtlasError("storage_unavailable", "Runtime did not prepare a verified persistent transaction")
            self.registry.save_session(item)
            command = env.command("serve", session, "--no-discovery", "--approved-identity-sha256", digest)
            with (root / "helper.log").open("xb") as log:
                helper = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                          start_new_session=True)
            reap_in_background(helper)
            item.update(helper_pid=helper.pid, phase="serving")
            item["helper_identity"] = process_identity(helper.pid)
            self.registry.save_session(item)
            while not (session / "control.sock").exists():
                if helper.poll() is not None:
                    raise AtlasError("helper_exited", f"Runtime helper exited; see {root / 'helper.log'}")
                deadline.pause(.05)
            control = self.client_for(item)
            state = _start(control, deadline)
            item.update(phase="starting", generation=state.get("generation"))
            self.registry.save_session(item)
            first_sequence = None
            if not gdb_wait:
                from .vision import wait_stable_frame
                first_sequence = wait_stable_frame(env, control, state.get("generation"), deadline)
            item["phase"] = "running"
            self.registry.save_session(item)
            return {"status": "started", "session": item, "state": state, "first_frame_sequence": first_sequence}
        except (AtlasError, OSError, ValueError) as error:
            if not item.get("transaction_id") and instance:
                try:
                    binding = local_json(session, "instance-storage.json")
                    if binding.get("instanceID") == instance["uuid"] and isinstance(binding.get("transactionID"), str):
                        item["transaction_id"] = binding["transactionID"]
                except (AtlasError, OSError, ValueError):
                    pass
            item["failure"] = str(error)
            self.registry.save_session(item)
            if isinstance(error, AtlasError):
                error.details["session"] = item
                raise
            raise AtlasError("up_failed", str(error), session=item) from error

    @contextmanager
    def _locked_session(self, target):
        selected = self.registry.session(target)
        with self.registry.lock("lifecycle:" + selected["alias"]):
            current = self.registry.session(selected["alias"])
            if (current.get("id"), current["session"]) != (selected.get("id"), selected["session"]):
                raise AtlasError("session_replaced", "Selected session was replaced before acquiring its lifecycle lock")
            yield current

    def down(self, target=None, *, commit=False, tail_frame=None, export_logs=None, timeout=60):
        with self._locked_session(target) as item:
            return self._down(item, commit, tail_frame, export_logs, timeout)

    def _down(self, item, commit, tail_frame, export_logs, timeout):
        from . import logs, vision

        if item["borrowed"]:
            raise AtlasError("borrowed_session", "Borrowed GUI sessions can only be detached")
        deadline = Deadline(timeout)
        env = self.env.pinned(item["environment"])
        if tail_frame:
            item["tail_frame_requested"] = str(path(tail_frame))
        if export_logs:
            item["logs_requested"] = str(path(export_logs))
        phase = item["phase"]
        try:
            if phase not in {"stopped", "committed", "archived", "retiring", "helper_exited"}:
                client = self.client_for(item)
                if item.get("tail_frame_requested") and not item.get("tail_frame"):
                    item["tail_frame"] = vision.capture(env, client, item["tail_frame_requested"])
                    self.registry.save_session(item)
                state = client.request("stop", timeout=deadline.check())
                while state.get("hostProcessRunning") is not False or state.get("cleanup") != "reaped":
                    deadline.pause()
                    state = client.request("status", timeout=deadline.check())
                item.update(phase="stopped", stopped=state)
            self.registry.save_session(item)
            if commit and item["instance_id"] and not item.get("commit_receipt"):
                transaction = item.get("transaction_id")
                if not transaction:
                    raise AtlasError("commit_unverified", "Prepared transaction ID is missing")
                receipt = env.call("instance-storage-finish", "--instance-id", item["instance_id"],
                                   "--session", item["session"], timeout=deadline.check())
                if receipt.get("transactionID") != transaction or receipt.get("committed") is not True:
                    raise AtlasError("commit_unverified", "Runtime did not commit the original transaction",
                                     receipt=receipt)
                item.update(commit_receipt=receipt, phase="committed")
                self.registry.save_session(item)
            if item.get("logs_requested") and item.get("archived_to") != item["logs_requested"]:
                client = self.client_for(item)
                report = logs.export(client, item["stopped"], item["logs_requested"], deadline=deadline)
                if not report["complete"]:
                    raise AtlasError("archive_incomplete", "Runtime cannot prove a byte-zero log archive", receipt=report)
                item.update(archived_to=item["logs_requested"], log_archive=report, phase="archived")
                self.registry.save_session(item)
            if item["instance_id"] and not item.get("commit_receipt"):
                return {"status": "stopped_uncommitted", "committed": False, "hostProcessRunning": False,
                        "cleanup": "reaped", "transactionID": item.get("transaction_id"), "session": item}
            if item["phase"] != "helper_exited":
                item["phase"] = "retiring"
                self.registry.save_session(item)
                self._retire(item, deadline)
                item["phase"] = "helper_exited"
                self.registry.save_session(item)
            self._release(item)
            item["phase"] = "released"
            with self.registry.edit() as data:
                del data["sessions"][item["alias"]]
                if item.get("transaction_id"):
                    data["transactions"][item["transaction_id"]].update(phase="released")
            return {"status": "stopped", "hostProcessRunning": False, "cleanup": "reaped",
                    "transactionID": item.get("transaction_id"),
                    "committed": bool(item.get("commit_receipt")), "receipt": item.get("commit_receipt"),
                    "tail_frame": item.get("tail_frame"), "logs": item.get("log_archive")}
        except (AtlasError, OSError, ValueError) as error:
            self.registry.save_session(item)
            code = error.code if isinstance(error, AtlasError) else "down_failed"
            details = dict(error.details) if isinstance(error, AtlasError) else {}
            details.update(status="stopped_uncommitted" if item.get("stopped") and not item.get("commit_receipt")
                           and item["instance_id"] else "retained_for_recovery",
                           committed=bool(item.get("commit_receipt")), transactionID=item.get("transaction_id"), session=item)
            if item.get("stopped"):
                details.update(hostProcessRunning=False, cleanup="reaped")
            raise AtlasError(code, str(error), exit_code=getattr(error, "exit_code", 1), **details) from error

    def _retire(self, item, deadline):
        pid = item["helper_pid"]
        token = item.get("helper_identity")
        current = process_identity(pid)
        if current is None or current != token:
            if current is not None and token is None:
                raise AtlasError("helper_identity", "Helper process identity was never recorded")
            return
        if token["uid"] != os.getuid() or item["session"] not in token["launch"]:
            raise AtlasError("helper_identity", "Cannot verify ownership of the helper")
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            return
        while process_identity(pid) == token:
            deadline.pause(.05)

    def _release(self, item):
        root = Path(item["container"])
        if (root.parent != TMP_ROOT or not _CONTAINER.fullmatch(root.name)
                or Path(item["session"]) != root / "session" or not shutil.rmtree.avoids_symlink_attacks):
            raise AtlasError("unsafe_release", "Refusing to release a directory outside the Atlas session namespace")
        if not os.path.lexists(root):
            return  # Release succeeded before the registry update.
        with private_dir(root) as fd, private_dir(Path(item["session"])) as session_fd:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(session_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            info = os.fstat(fd)
            live = root.lstat()
            if [info.st_dev, info.st_ino] != item["container_identity"] or (live.st_dev, live.st_ino) != (info.st_dev, info.st_ino):
                raise AtlasError("unsafe_release", "Session container identity changed")
            if os.path.lexists(Path(item["session"]) / "control.sock"):
                raise AtlasError("unsafe_release", "Helper socket is still present; retaining the session")
            if sys.version_info >= (3, 11):
                parent = os.open(root.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    shutil.rmtree(root.name, dir_fd=parent)
                finally:
                    os.close(parent)
            else:
                shutil.rmtree(root)

    def reboot(self, target=None, *, timeout=150, tail_frame=None, export_logs=None):
        with self._locked_session(target) as item:
            if item["borrowed"] or not item["instance_id"]:
                raise AtlasError("persistent_required", "Reboot requires an owned persistent instance")
            instance = self.registry.instance(item["instance_id"])
            deadline = Deadline(timeout)
            stopped = self._down(item, True, tail_frame, export_logs, deadline.check())
            if stopped.get("committed") is not True:
                raise AtlasError("commit_unverified", "Reboot requires successful storage commit", receipt=stopped)
            gdb = item["gdb"]
            launched = self._up(instance["alias"], instance, None, deadline.check(), gdb["enabled"],
                                gdb["port"], gdb["wait"], env=self.env.pinned(item["environment"]))
            return {**launched, "status": "rebooted", "previous": stopped}
