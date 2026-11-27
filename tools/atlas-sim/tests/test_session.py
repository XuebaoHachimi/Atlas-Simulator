from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import socket
import threading
import unittest
from unittest.mock import MagicMock, patch

from support import environment, fixture, make_session
from atlas_sim import AtlasError, Deadline
from atlas_sim.client import Client, unix_path
from atlas_sim.session import Simulator, _start, reserve


class ProtocolTests(unittest.TestCase):
    def setUp(self):
        self.tmp = fixture()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve() / "session"
        self.descriptor = make_session(self.root)
        # macOS uses long TMPDIR names. Keep the actual AF_UNIX path short.
        if len(os.fsencode(self.root / "control.sock")) > 103:
            self.skipTest("System temporary path exceeds Unix socket limit")

    def test_real_unix_envelope_and_peer(self):
        received = []
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            node = self.root / "control.sock"
            server.bind(str(node))
            node.chmod(0o600)
            server.listen(1)

            def serve():
                with server.accept()[0] as connection, connection.makefile("rb") as stream:
                    received.append(json.loads(stream.readline()))
                    connection.sendall(json.dumps({"ok": True, "result": {"id": self.descriptor["id"],
                                       "hostProcessRunning": True}}).encode() + b"\n")

            worker = threading.Thread(target=serve, daemon=True)
            worker.start()
            client = Client(self.root, self.descriptor["id"], os.getpid())
            self.assertIs(client.request("status", timeout=1)["hostProcessRunning"], True)
            worker.join(timeout=1)
        self.assertEqual(received, [{"version": 1, "id": self.descriptor["id"],
                                     "command": "status", "arguments": {}}])

    def test_wrong_peer_is_rejected_before_send(self):
        node = self.root / "control.sock"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            server.bind(str(node))
            node.chmod(0o600)
            server.listen(1)
            with self.assertRaisesRegex(AtlasError, "expected session"):
                Client(self.root, expected_pid=os.getpid() + 1).request("status", timeout=1)
            with server.accept()[0] as connection:
                self.assertEqual(connection.recv(1), b"")

    def test_symlink_socket_is_rejected(self):
        (self.root / "control.sock").symlink_to("session.json")
        with self.assertRaises(AtlasError) as exc:
            Client(self.root).request("status")
        self.assertEqual(exc.exception.code, "unsafe_socket")

    def test_inner_timeout_must_fit_in_socket_timeout(self):
        with self.assertRaisesRegex(AtlasError, "must exceed"):
            Client(self.root).request("guest-install", {"connectionTimeoutSeconds": 12}, timeout=12)

    def test_unicode_sock_bound_and_reservation(self):
        unix_path("a" * 103)
        with self.assertRaises(AtlasError):
            unix_path("é" * 52)
        with patch("atlas_sim.session.TMP_ROOT", self.root.parent):
            container, nonce, _ = reserve()
            self.assertRegex(container.name, r"^atl-[a-f0-9]{8}$")
            self.assertEqual(container.stat().st_mode & 0o777, 0o700)
            self.assertEqual(json.loads((container / ".reservation.json").read_text())["nonce"], nonce)


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = fixture()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.sim = Simulator(environment(self.root))
        self.instance = self.sim.registry.create("band", "profile")
        self.transaction = "r-" + "a" * 32
        descriptor = make_session(self.root / "session")
        self.item = {"alias": "band", "instance_id": self.instance["uuid"], "transaction_id": self.transaction,
                     "id": descriptor["id"], "phase": "running", "borrowed": False,
                     "session": str(self.root / "session"), "environment": self.sim.env.pins(),
                     "gdb": {"enabled": False, "port": None, "wait": False}}
        self.sim.registry.save_session(self.item)
        self.client = MagicMock()
        self.client.request.side_effect = lambda *args, **kwargs: {"hostProcessRunning": False, "cleanup": "reaped"}
        self.sim.client_for = MagicMock(return_value=self.client)
        self.order = []

    def test_down_orders_final_frame_reap_verified_commit_archive_and_release(self):
        def request(cmd, **kwargs):
            self.order.append(cmd)
            return {"hostProcessRunning": False, "cleanup": "reaped" if cmd == "status" else None}

        self.client.request.side_effect = request
        def commit(_env, action, *args, **kwargs):
            self.order.append(action)
            self.assertEqual(args, ("--instance-id", self.instance["uuid"], "--session", self.item["session"]))
            self.assertEqual(_env.pins(), self.item["environment"])
            return {"ok": True, "transactionID": self.transaction, "committed": True}

        with patch("atlas_sim.vision.capture", side_effect=lambda *_a, **_k: self.order.append("frame") or {"path": "frame"}), \
             patch("atlas_sim.env.Environment.call", autospec=True, side_effect=commit), \
             patch("atlas_sim.logs.export", side_effect=lambda *_a, **_k: self.order.append("export") or {"complete": True}), \
             patch.object(self.sim, "_retire", side_effect=lambda *_: self.order.append("retire")), \
             patch.object(self.sim, "_release", side_effect=lambda *_: self.order.append("release")):
            result = self.sim.down("band", commit=True, tail_frame=self.root / "tail.png", export_logs=self.root / "logs")
        self.assertEqual(self.order, ["frame", "stop", "status", "instance-storage-finish", "export", "retire", "release"])
        self.assertIs(result["committed"], True)
        registry = self.sim.registry.read()
        self.assertEqual(registry["sessions"], {})
        self.assertEqual(registry["transactions"][self.transaction]["phase"], "released")

    def test_start_waits_for_authenticated_control_publication(self):
        starting = {"hostProcessRunning": True, "adapterState": "starting", "generation": 1}
        ready = {**starting, "adapterState": "running"}
        self.client.request.side_effect = [starting, starting, ready]
        self.assertEqual(_start(self.client, Deadline(2)), ready)
        self.assertEqual([call.args[0] for call in self.client.request.call_args_list], ["start", "status", "status"])

    def test_wrong_or_negative_receipt_preserves_reaped_session(self):
        replies = ({"ok": True, "transactionID": self.transaction, "committed": False},
                   {"ok": True, "transactionID": "different", "committed": True},
                   {"ok": True, "transactionID": self.transaction, "committed": 1})
        for reply in replies:
            with self.subTest(reply=reply), patch("atlas_sim.env.Environment.call", return_value=reply), \
                 patch.object(self.sim, "_retire") as retire:
                with self.assertRaises(AtlasError) as exc:
                    self.sim.down("band", commit=True)
                self.assertEqual(exc.exception.details["status"], "stopped_uncommitted")
                self.assertEqual(exc.exception.details["transactionID"], self.transaction)
                self.assertEqual(self.sim.registry.session("band")["phase"], "stopped")
                retire.assert_not_called()
        self.client.request.assert_called_once()

    def test_failed_archive_preserves_committed_receipt_for_retry(self):
        with patch("atlas_sim.env.Environment.call", return_value={"transactionID": self.transaction,
                   "committed": True}) as commit, patch("atlas_sim.logs.export",
                   side_effect=[AtlasError("permission", "archive failed"), {"complete": True}]) as archive, \
             patch.object(self.sim, "_retire") as retire, patch.object(self.sim, "_release"):
            with self.assertRaises(AtlasError):
                self.sim.down("band", commit=True, export_logs=self.root / "logs")
            retire.assert_not_called()
            self.assertEqual(self.sim.registry.session("band")["phase"], "committed")
            self.assertIs(self.sim.down("band", commit=True)["committed"], True)
        commit.assert_called_once()
        self.client.request.assert_called_once()
        self.assertEqual(archive.call_count, 2)

    def test_reboot_same_uuid_only_after_commit(self):
        with patch.object(self.sim, "_down", return_value={"committed": False}), patch.object(self.sim, "_up") as up:
            with self.assertRaises(AtlasError):
                self.sim.reboot("band")
            up.assert_not_called()
        with patch.object(self.sim, "_down", return_value={"committed": True}) as down, \
             patch.object(self.sim, "_up", return_value={"status": "started"}) as up:
            self.assertEqual(self.sim.reboot("band")["status"], "rebooted")
        self.assertIs(down.call_args.args[1], True)
        self.assertEqual(up.call_args.args[1]["uuid"], self.instance["uuid"])

    def test_attached_handle_is_never_stopped_or_committed(self):
        self.item.update(alias="gui", borrowed=True, instance_id=None, transaction_id=None)
        self.sim.registry.save_session(self.item)
        with self.assertRaisesRegex(AtlasError, "can only be detached"):
            self.sim.down("gui", commit=True)
        self.assertTrue(self.sim.detach("gui")["borrowed"])
        self.client.request.assert_not_called()

    def test_registry_serializes_concurrent_writers(self):
        with ThreadPoolExecutor(max_workers=8) as pool:
            created = list(pool.map(lambda i: self.sim.registry.create(f"band-{i}", "profile"), range(20)))
        self.assertEqual(len({row["uuid"] for row in created}), 20)
        self.assertEqual(len(self.sim.registry.read()["instances"]), 21)
