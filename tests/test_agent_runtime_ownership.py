"""Runtime recovery respects App and CLI reservations through preparation and shutdown."""
from contextlib import closing
import fcntl
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
import uuid

RUNTIME = Path(__file__).resolve().parents[1] / "Sources/AzkiSimulator/Runtime"
sys.path.insert(0, str(RUNTIME))

from azki_simulator import instance_storage, maintenance
from azki_simulator.storage_maintenance import maintain


class RecoveryOwnershipTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="atlas-owner-", dir="/private/tmp")
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.library = self.base / "library"
        self.identifier = str(uuid.uuid4())
        self.instance = self.library / "instances" / self.identifier
        self.instance.mkdir(mode=0o700, parents=True)
        self.storage = self.instance / "storage"
        self.firmware = instance_storage.Firmware("miwear.watch.q66nfc", "q66@4.100.071", 0, 131072,
                                                  "yaffs2-inband-2048")
        instance_storage.InstanceStorage.create(self.storage, self.firmware.model).close()
        self.container = self.base / "azki-b-waiting"
        self.session = self.container / "session"
        self.session.mkdir(mode=0o700, parents=True)
        self.pending = self.storage / "pending.json"

    def owner(self, **fields):
        instance_storage._atomic_json(self.instance / ".owner.json", {
            "version": 1, "owner": "app", "instanceID": self.identifier, "library": str(self.library),
            "session": str(self.session), "sessionID": None, "helperPID": os.getpid(), "updatedAt": time.time(),
            **fields,
        })

    def prepare(self):
        with closing(instance_storage.InstanceStorage(self.storage)) as store:
            store.begin(self.firmware, session_root=self.session)
            working_revision = store.active
        instance_storage._atomic_json(self.session / "instance-storage.json", {
            "instanceID": self.identifier, "libraryRoot": str(self.library),
            "sessionRoot": str(self.session), "transactionID": working_revision.name,
        })
        return working_revision

    def assert_recovery_preserves_owner(self, revision, now):
        before = self.pending.read_bytes()
        marker = (self.instance / ".owner.json").read_bytes()
        with patch.object(maintenance.time, "time", return_value=now):
            cleaned = maintenance.cleanup_sessions(self.library, self.base)
            self.assertEqual(cleaned["reasons"][str(self.container)], "instance-owned")
            self.assertIn(str(self.container), cleaned["kept"])
            for dry_run in (False, True):
                report = maintain(self.library, tmp_root=self.base, dry_run=dry_run)
                self.assertEqual(report["skipped"], [{"instanceID": self.identifier, "reason": "running"}])
                self.assertEqual(report["errors"], [])
                self.assertNotIn(str(self.container), report["sessionsRemoved"])
            for finish in (False, True):
                reset = maintenance.reset_instance(self.library, self.identifier, finish_sessions=finish)
                self.assertTrue(reset["active"])
                self.assertFalse(reset["recovered"])
                self.assertEqual(reset["removed"], [])
        self.assertEqual(self.pending.read_bytes(), before)
        self.assertEqual((self.instance / ".owner.json").read_bytes(), marker)
        self.assertTrue(revision.is_dir())
        self.assertTrue((self.session / "instance-data/nand-data.bin").is_file())
        self.assertFalse((self.session / "instance-storage-result.json").exists())

    def test_expired_app_prepare_is_preserved_by_all_three_recovery_paths(self):
        self.owner()
        revision = self.prepare()
        self.assertEqual(maintenance.session_state(self.container)[0], "unknown")
        self.assertFalse((self.session / "control.sock").exists())
        self.assert_recovery_preserves_owner(revision, time.time() + maintenance.GRACE_SECONDS + 60)

    def test_gui_shutdown_preserves_pending_after_helper_and_socket_exit(self):
        revision = self.prepare()
        socket_path = self.session / "control.sock"
        with socket.socket(socket.AF_UNIX) as server, subprocess.Popen(["/usr/bin/true"]) as helper:
            server.bind(str(socket_path))
            server.listen()
            self.owner(appPID=os.getpid(), helperPID=helper.pid)
            self.assertEqual(helper.wait(timeout=5), 0)
        socket_path.unlink()
        instance_storage._atomic_json(self.session / "state.json", {
            "pid": helper.pid, "state": "exited", "cleanup": "reaped",
        })
        self.assertEqual(maintenance.session_state(self.container)[0], "stopped")
        self.assertFalse(socket_path.exists())
        self.assert_recovery_preserves_owner(revision, time.time())

    @staticmethod
    def process_token(pid):
        raw = subprocess.check_output(["/bin/ps", "-ww", "-p", str(pid), "-o", "uid=", "-o", "state=",
                                       "-o", "lstart=", "-o", "command="], text=True)
        uid, _, launch = raw.strip().split(None, 2)
        return hashlib.sha256(json.dumps({"uid": int(uid), "launch": launch}, sort_keys=True).encode()).hexdigest()

    def test_app_identity_matches_and_legacy_alias_cannot_override_mismatch(self):
        pid = os.getpid()
        self.prepare()
        self.owner(appPID=pid, appIdentity=self.process_token(pid), helperPID=None)
        self.assertTrue(maintenance.reset_instance(self.library, self.identifier, finish_sessions=False)["active"])
        self.owner(appPID=pid, appIdentity="0" * 64, helperPID=None, pid=pid)
        result = maintenance.reset_instance(self.library, self.identifier, finish_sessions=False)
        self.assertTrue(result["recovered"])
        self.assertFalse(self.pending.exists())

    def test_legacy_pid_remains_a_valid_claim(self):
        self.prepare()
        self.owner(pid=os.getpid(), helperPID=None)
        self.assertTrue(maintenance.reset_instance(self.library, self.identifier, finish_sessions=False)["active"])
        self.assertTrue(self.pending.is_file())

    def test_cli_process_token_matches_and_mismatch_allows_recovery(self):
        pid = os.getpid()
        token = self.process_token(pid)
        self.prepare()
        self.owner(owner="cli", helperPID=pid, helperIdentity=token)
        result = maintenance.reset_instance(self.library, self.identifier, finish_sessions=False)
        self.assertTrue(result["active"])
        self.owner(owner="cli", helperPID=None, ownerPID=pid, ownerIdentity=token)
        result = maintenance.reset_instance(self.library, self.identifier, finish_sessions=False)
        self.assertTrue(result["active"])
        self.owner(owner="cli", helperPID=None, ownerPID=pid, ownerIdentity="0" * 64)
        result = maintenance.reset_instance(self.library, self.identifier, finish_sessions=False)
        self.assertTrue(result["recovered"])
        self.assertFalse(self.pending.exists())

    def test_live_socket_protects_marker_without_process(self):
        self.prepare()
        self.owner(helperPID=None)
        sock = self.session / "control.sock"
        with socket.socket(socket.AF_UNIX) as server:
            server.bind(str(sock))
            sock.chmod(0o600)
            server.listen()
            result = maintenance.reset_instance(self.library, self.identifier, finish_sessions=False)
            self.assertTrue(result["active"])
            self.assertTrue(self.pending.exists())
        result = maintenance.reset_instance(self.library, self.identifier, finish_sessions=False)
        self.assertTrue(result["recovered"])
        self.assertFalse(self.pending.exists())

    def test_cli_preparation_keeps_its_directory_lease(self):
        self.owner(owner="cli", helperPID=None)
        fd = os.open(self.instance, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.assertTrue(maintenance.reset_instance(self.library, self.identifier).get("active"))
        with closing(instance_storage._prepare_store(self.library, self.session, self.identifier,
                                                     self.firmware.model)) as store:
            store.begin(self.firmware, session_root=self.session)
        original = self.pending.read_bytes()
        with self.assertRaisesRegex(maintenance.MaintenanceError, "另一个操作"):
            instance_storage._prepare_store(self.library, self.session, self.identifier, self.firmware.model)
        self.assertEqual(self.pending.read_bytes(), original)

    def test_app_only_delegates_explicit_recovery_for_a_sessionless_marker(self):
        self.prepare()
        original = self.pending.read_bytes()
        self.owner()
        command = [sys.executable, "-B", str(RUNTIME / "azki-simulator.py"), "instance-reset",
                   "--engine-root", str(self.base / "Engine"), "--library-root", str(self.library),
                   "--instance-id", self.identifier]
        result = json.loads(subprocess.check_output(command))
        self.assertTrue(result["active"])
        self.assertEqual(self.pending.read_bytes(), original)

        self.owner(session=None, appPID=os.getpid(), helperPID=None)
        old = time.time() - maintenance.GRACE_SECONDS - 60
        for node in [self.container, *self.container.rglob("*")]:
            os.utime(node, (old, old))
        result = json.loads(subprocess.check_output(command))
        self.assertTrue(result["recovered"])
        self.assertFalse(self.pending.exists())

    def test_malformed_marker_never_authorizes_rollback(self):
        self.prepare()
        other = self.base / "other-owner.json"
        other.write_text("{}")
        (self.instance / ".owner.json").symlink_to(other)
        self.assertTrue(maintenance.reset_instance(self.library, self.identifier, finish_sessions=False)["active"])
        self.assertTrue(self.pending.is_file())
