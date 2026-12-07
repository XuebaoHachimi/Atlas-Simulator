from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import struct
import threading
import unittest
from unittest.mock import MagicMock, patch

from support import fixture, make_session, private_file, simulator_at
from atlas_sim import AtlasError, Deadline, atomic_output, path_contains, private_dir, write_json
from atlas_sim import logs, matrix, snapshots, vision
from atlas_sim.client import Client, unix_path
from atlas_sim.ownership import InstanceOccupancy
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
        self.sim = simulator_at(self.root)
        self.instance = self.sim.registry.create("band", "profile")
        self.transaction = "r-" + "a" * 32
        patched_root = patch("atlas_sim.session.TMP_ROOT", self.root)
        patched_root.start()
        self.addCleanup(patched_root.stop)
        container, _, identity = reserve()
        session = container / "session"
        descriptor = make_session(session)
        self.item = {"alias": "band", "instance_id": self.instance["uuid"], "transaction_id": self.transaction,
                     "id": descriptor["id"], "phase": "running", "borrowed": False,
                     "container": str(container), "container_identity": identity,
                     "session": str(session), "environment": self.sim.env.pins(),
                     "gdb": {"enabled": False, "port": None, "wait": False}}
        self.sim.registry.save_session(self.item)
        run = session / "m-000000000000"
        run.mkdir(mode=0o700)
        self.raw_log = run / "uart0.log"
        private_file(run, self.raw_log.name, b"full log")
        self.reaped = {"hostProcessRunning": False, "cleanup": "reaped", "generation": 5, "runRoot": str(run)}
        self.client = Client(session)
        self.client.request = MagicMock(return_value=self.reaped)
        self.sim.client_for = MagicMock(return_value=self.client)
        self.order = []

    def test_down_orders_final_frame_reap_verified_commit_archive_and_release(self):
        occupancy = InstanceOccupancy(self.sim.env.library, self.instance["uuid"])
        occupancy.claim(self.item, lambda _: None)
        owner = occupancy.root / ".owner.json"

        def request(cmd, **kwargs):
            self.order.append(cmd)
            return {**self.reaped, "cleanup": "reaped" if cmd == "status" else None}

        self.client.request.side_effect = request
        def commit(_env, action, *args, **kwargs):
            self.order.append(action)
            self.assertTrue(owner.is_file())
            self.assertEqual(args, ("--instance-id", self.instance["uuid"], "--session", self.item["session"]))
            self.assertEqual(_env.pins(), self.item["environment"])
            return {"ok": True, "transactionID": self.transaction, "committed": True}

        def capture(_env, _client, output):
            self.order.append("frame")
            return vision.save_capture((2, 1, 1, bytes(3)), output)

        export = logs.export
        with patch("atlas_sim.vision.capture", side_effect=capture), \
             patch("atlas_sim.env.Environment.call", autospec=True, side_effect=commit), \
             patch("atlas_sim.logs.export", side_effect=lambda *a, **k: self.order.append("export") or export(*a, **k)), \
             patch.object(self.sim, "_retire", side_effect=lambda *_: self.order.append("retire")), \
             patch.object(self.sim, "_release", side_effect=lambda *_: self.order.append("release")):
            result = self.sim.down("band", commit=True, tail_frame=self.root / "tail.png", export_logs=self.root / "logs")
        self.assertEqual(self.order, ["frame", "stop", "status", "instance-storage-finish", "export", "retire", "release"])
        self.assertIs(result["committed"], True)
        self.assertFalse(owner.exists())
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
        export = logs.export
        attempts = 0
        def transient(*args, **kwargs):
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise AtlasError("permission", "archive failed")
            return export(*args, **kwargs)

        with patch("atlas_sim.env.Environment.call", return_value={"transactionID": self.transaction,
                   "committed": True}) as commit, patch("atlas_sim.logs.export", side_effect=transient) as archive, \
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
        directory = self.root / "gui"
        descriptor = make_session(directory)
        item = {**self.item, "alias": "gui", "borrowed": True, "instance_id": None,
                "transaction_id": None, "id": descriptor["id"], "session": str(directory)}
        self.sim.registry.attach(item)
        with self.assertRaisesRegex(AtlasError, "can only be detached"):
            self.sim.down("gui", commit=True)
        self.assertTrue(self.sim.detach("gui")["borrowed"])
        self.client.request.assert_not_called()

    def test_stop_received_then_interrupted_resumes_durable_commit_and_archive(self):
        destination = self.root / "resumed-logs"
        service = {"stopped": False, "stops": 0}

        def request(command, **kwargs):
            if command == "stop":
                persisted = self.sim.registry.session("band")
                self.assertIs(persisted["commit_requested"], True)
                self.assertEqual(persisted["archives"], {str(destination): None})
                service.update(stopped=True, stops=service["stops"] + 1)
                raise KeyboardInterrupt
            self.assertTrue(service["stopped"])
            return self.reaped

        self.client.request.side_effect = request
        with self.assertRaises(KeyboardInterrupt):
            self.sim.down("band", commit=True, export_logs=destination)
        resumed = Simulator(self.sim.env, self.sim.app_store)
        resumed.client_for = self.sim.client_for
        with patch("atlas_sim.env.Environment.call", return_value={"transactionID": self.transaction,
                   "committed": True}) as finish, patch.object(resumed, "_retire"), patch.object(resumed, "_release"):
            result = resumed.down("band")
        self.assertEqual(service["stops"], 1)
        finish.assert_called_once()
        self.assertIs(result["committed"], True)
        self.assertEqual((destination / "uart0.log").read_bytes(), b"full log")
        self.assertEqual(result["logs"]["generation"], 5)

    def test_commit_resumes_after_lost_stop_reply_and_dead_helper(self):
        destination = self.root / "after-helper"
        scope = self.sim.env.module("developer_storage")
        native = self.sim.env.module("minative")
        self._write_rollback()
        session = Path(self.item["session"])
        (session / "instance-storage-result.json").unlink()
        binding = json.loads((session / "instance-storage.json").read_text())
        plan = {"identity": {"instanceStorage": binding}}
        plan["approvalDigest"] = native._digest(plan["identity"])
        self.client.descriptor["approvalDigest"] = plan["approvalDigest"]
        write_json(session / "session.json", self.client.descriptor)
        write_json(session / "backend-plan.json", plan)
        self.item.update(helper_pid=91234, generation=5)
        self.sim.registry.save_session(self.item)
        run = self.raw_log.parent
        result = run / "result.json"
        host_ids = {"supervisorPID": 99, "runnerPID": 98, "corePID": 97}
        info = run.stat()
        identity = {"uid": os.getuid(), "launch": "fixture"}
        service = {"helper": identity}

        def lose_reply(command, **kwargs):
            self.assertEqual(command, "stop")
            write_json(result, {"exit": 0})
            write_json(run / "runner-process.json", {"pid": host_ids["runnerPID"], "supervisorPID": host_ids["supervisorPID"]})
            completion = {"version": 1, "mode": "developer-inner-sandbox", "approvalDigest": plan["approvalDigest"],
                          "sessionID": self.client.id, "transactionID": self.transaction, "run": run.name,
                          "runDevice": info.st_dev, "runInode": info.st_ino, **host_ids, "exitCode": 0,
                          "cleanup": "reaped", "state": "exited", "reason": "stopped",
                          "resultSHA256": hashlib.sha256(result.read_bytes()).hexdigest()}
            write_json(session / "developer-run.json", completion)
            # A dead helper can leave a stale but idle socket node.
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stale:
                stale.bind(str(session / "control.sock"))
                (session / "control.sock").chmod(0o600)
            service["helper"] = None
            raise KeyboardInterrupt

        self.client.request.side_effect = lose_reply
        with patch("atlas_sim.session.process_identity", side_effect=lambda _: service["helper"]), \
             patch.object(scope, "_dead"), patch.object(scope, "_group_members", return_value=[]), \
             patch("atlas_sim.env.Environment.call", return_value={"transactionID": self.transaction,
                   "committed": True}) as finish:
            with self.assertRaises(KeyboardInterrupt):
                self.sim.down("band", commit=True, export_logs=destination)
            original = result.read_bytes()
            result.write_bytes(b"tampered")
            with self.assertRaises(AtlasError) as err:
                self.sim.down("band", commit=True)
            self.assertEqual(err.exception.code, "stop_unverified")
            finish.assert_not_called()
            result.write_bytes(original)
            recovered = self.sim._recover_stopped(self.item, self.sim.env)
            self.assertEqual(recovered["approvalDigest"], plan["approvalDigest"])
            done = self.sim.down("band", commit=True)
        self.assertTrue(done["committed"])
        self.assertEqual((destination / "uart0.log").read_bytes(), b"full log")
        self.assertFalse(session.exists())
        self.client.request.assert_called_once()
        finish.assert_called_once()

    def test_stopped_checkpoint_releases_stale_socket_only_with_verified_completion(self):
        self.sim.down("band")
        stored = self.sim.registry.session("band")
        self.assertEqual(stored["phase"], "stopped")
        self.assertNotIn("host_completion_verified", stored["stopped"])
        session = Path(self.item["session"])
        self._write_rollback()
        binding = json.loads((session / "instance-storage.json").read_text())
        plan = {"identity": {"instanceStorage": binding}}
        env = self.sim.env
        plan["approvalDigest"] = env.module("minative")._digest(plan["identity"])
        self.client.descriptor["approvalDigest"] = plan["approvalDigest"]
        write_json(session / "session.json", self.client.descriptor)
        write_json(session / "backend-plan.json", plan)
        run = self.raw_log.parent
        result = run / "result.json"
        write_json(result, {"exit": 0})
        write_json(run / "runner-process.json", {"pid": 98, "supervisorPID": 99})
        info = run.stat()
        write_json(session / "developer-run.json",
                   {"version": 1, "mode": "developer-inner-sandbox", "approvalDigest": plan["approvalDigest"],
                    "sessionID": self.client.id, "transactionID": self.transaction, "run": run.name,
                    "runDevice": info.st_dev, "runInode": info.st_ino, "supervisorPID": 99, "runnerPID": 98,
                    "corePID": 97, "exitCode": 0, "cleanup": "reaped", "state": "exited", "reason": "stopped",
                    "resultSHA256": hashlib.sha256(result.read_bytes()).hexdigest()})
        developer = env.module("developer_storage")
        with patch.object(developer, "_dead"), patch.object(developer, "_group_members", return_value=[]), \
             patch("atlas_sim.env.Environment.call", return_value={"transactionID": self.transaction, "committed": True}) as finish:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                endpoint = session / "control.sock"
                listener.bind(str(endpoint))
                endpoint.chmod(0o600)
                listener.listen()
                with self.assertRaisesRegex(AtlasError, "socket still has a listener"):
                    self.sim.down("band", commit=True)
            original = result.read_bytes()
            result.write_bytes(b"changed")
            with self.assertRaisesRegex(AtlasError, "changed after the supervisor"):
                self.sim.down("band")
            self.assertTrue(self.raw_log.is_file())
            result.write_bytes(original)
            done = self.sim.down("band")
        self.assertTrue(done["committed"])
        self.assertFalse(session.exists())
        self.assertEqual(self.sim.registry.read()["sessions"], {})
        self.client.request.assert_called_once()
        finish.assert_called_once()

    def test_tail_and_archive_paths_cannot_overlap_before_stop_or_commit(self):
        base = self.root / "out"
        base.mkdir(mode=0o700)
        alias = self.root / "alias"
        alias.symlink_to(base, target_is_directory=True)
        cases = ((base, base), (base / "last.png", base), (base, base / "logs"), (alias / "last.png", base))
        with patch("atlas_sim.env.Environment.call") as finish:
            for frame, archive in cases:
                with self.subTest(frame=frame, archive=archive), self.assertRaises(AtlasError) as err:
                    self.sim.down("band", commit=True, tail_frame=frame, export_logs=archive)
                self.assertEqual(err.exception.code, "output_conflict")
            self.assertNotIn("commit_requested", self.sim.registry.session("band"))
            item = self.sim.registry.session("band")
            item["archives"] = {str(base): None}
            self.sim.registry.save_session(item)
            with self.assertRaisesRegex(AtlasError, "paths overlap"):
                self.sim.down("band", tail_frame=alias / "last.png")
            finish.assert_not_called()
        self.client.request.assert_not_called()

    def test_output_preflight_detects_case_insensitive_aliases(self):
        archive = self.root / "out"
        archive.mkdir(mode=0o700)
        uppercase = self.root / "OUT"
        if not uppercase.exists() or not uppercase.samefile(archive):
            self.skipTest("Temporary directory is on a case-sensitive volume")
        container = Path(self.item["container"])
        aliased_container = container.with_name(container.name.upper())
        outside = self.root / "outside.png"
        outside.touch()
        inside_link = container / "link.png"
        inside_link.symlink_to(outside)
        cases = (
            ({"tail_frame": uppercase / "last.png", "export_logs": archive}, "output_conflict"),
            ({"tail_frame": uppercase / "MISSING" / "last.png", "export_logs": archive / "missing"}, "output_conflict"),
            ({"tail_frame": aliased_container / "SESSION" / "last.png"}, "invalid_output"),
            ({"tail_frame": aliased_container / "LINK.PNG"}, "invalid_output"),
            ({"export_logs": aliased_container / "SESSION" / "logs"}, "invalid_output"),
        )
        with patch("atlas_sim.env.Environment.call") as finish:
            for paths, code in cases:
                with self.subTest(paths=paths), self.assertRaises(AtlasError) as err:
                    self.sim.down("band", commit=True, **paths)
                self.assertEqual(err.exception.code, code)
            finish.assert_not_called()
        self.client.request.assert_not_called()
        self.assertNotIn("commit_requested", self.sim.registry.session("band"))

    def test_nonexistent_path_suffixes_follow_volume_case_sensitivity(self):
        parent = self.root / "out"
        target = self.root / "OUT" / "last.png"
        for insensitive in (False, True):
            with self.subTest(insensitive=insensitive), patch("atlas_sim._case_insensitive", return_value=insensitive):
                self.assertIs(path_contains(parent, target), insensitive)
                self.assertFalse(path_contains(parent, self.root / "outsider" / "last.png"))

    def test_reused_tail_frame_must_match_digest_even_if_png_still_exists(self):
        output = self.root / "tail.png"
        expected = vision.png(1, 1, b"\x00\x00\x00")
        replacement = vision.png(1, 1, b"\xff\xff\xff")

        def capture(_env, _client, target):
            return vision.save_capture((2, 1, 1, bytes(3)), target)

        with patch("atlas_sim.vision.capture", side_effect=capture):
            stopped = self.sim.down("band", tail_frame=output)
        receipt = stopped["session"]["tail_frame"]
        self.assertEqual(receipt["png_sha256"], hashlib.sha256(expected).hexdigest())
        with patch("atlas_sim.env.Environment.call", return_value={"transactionID": self.transaction,
                   "committed": True}) as finish:
            output.write_bytes(replacement)
            with self.assertRaises(AtlasError) as err:
                self.sim.down("band", commit=True, tail_frame=output)
            self.assertEqual(err.exception.code, "tail_frame_conflict")
            self.assertEqual(output.read_bytes(), replacement)
            output.unlink()
            with self.assertRaisesRegex(AtlasError, "Cannot verify the tail frame"):
                self.sim.down("band", commit=True)
            finish.assert_not_called()
            self.assertTrue(self.raw_log.exists())
            private_file(output.parent, output.name, expected)
            self.assertTrue(self.sim.down("band", commit=True)["committed"])
        self.assertFalse(self.raw_log.exists())

    def test_tail_frame_receipt_does_not_adopt_a_concurrent_replacement(self):
        output = self.root / "tail.png"
        width, height = self.client.geometry
        pixels = bytes(width * height * 3)
        expected = vision.png(width, height, pixels)
        replacement = vision.png(1, 1, b"\xff\xff\xff")

        @contextmanager
        def replace_after_publish(destination):
            with atomic_output(destination) as original:
                yield original
            with atomic_output(destination) as other_writer:
                other_writer.write(replacement)

        with patch("atlas_sim.vision.atomic_output", side_effect=replace_after_publish), \
             patch("atlas_sim.vision.stable_frame", return_value=(2, width, height, pixels)), \
             patch("atlas_sim.env.Environment.call") as finish:
            with self.assertRaises(AtlasError) as err:
                self.sim.down("band", commit=True, tail_frame=output)
            self.assertEqual(err.exception.code, "tail_frame_conflict")
            with self.assertRaisesRegex(AtlasError, "recorded PNG receipt"):
                self.sim.down("band", commit=True)
            finish.assert_not_called()
        self.assertEqual(output.read_bytes(), replacement)
        item = self.sim.registry.session("band")
        self.assertNotIn("stop_requested", item)
        self.assertEqual(item["tail_frame"]["png_sha256"], hashlib.sha256(expected).hexdigest())
        self.assertTrue(self.raw_log.exists())
        self.assertTrue(all(call.args[0] == "status" for call in self.client.request.call_args_list))

    def test_tail_frame_tampering_during_helper_exit_blocks_container_release(self):
        output = self.root / "tail.png"
        altered = vision.png(1, 1, b"\xff\x00\x00")
        width, height = self.client.geometry
        frame = struct.pack("<8s6I", b"Q66FRAME", 1, 12, width, height, width * 2, 1) + bytes(width * height * 2)
        private_file(self.raw_log.parent, "lcd-frame.raw", frame)
        self.sim.down("band")

        def on_retire(*_):
            output.write_bytes(altered)

        with patch("atlas_sim.env.Environment.call", return_value={"transactionID": self.transaction,
                   "committed": True}) as finish, patch.object(self.sim, "_retire", side_effect=on_retire):
            with self.assertRaises(AtlasError) as err:
                self.sim.down("band", commit=True, tail_frame=output)
            self.assertEqual(err.exception.code, "tail_frame_conflict")
            self.assertEqual(output.read_bytes(), altered)
            self.assertTrue(self.raw_log.exists())
            receipt = self.sim.registry.session("band")["tail_frame"]
            self.assertNotEqual(receipt["png_sha256"], hashlib.sha256(altered).hexdigest())
            # Select a different output to recapture from the preserved run.
            replacement = self.root / "recaptured.png"
            done = self.sim.down("band", tail_frame=replacement)
            self.assertEqual(done["tail_frame"]["png_sha256"], hashlib.sha256(replacement.read_bytes()).hexdigest())
        self.assertFalse(self.raw_log.exists())
        finish.assert_called_once()

    def test_deleted_archive_is_rebuilt_only_if_raw_digests_still_match(self):
        destination = self.root / "lost-archive"

        def remove_archive(*_):
            shutil.rmtree(destination)

        with patch("atlas_sim.env.Environment.call", return_value={"transactionID": self.transaction,
                   "committed": True}) as finish, patch.object(self.sim, "_retire", side_effect=remove_archive):
            with self.assertRaises(AtlasError):
                self.sim.down("band", commit=True, export_logs=destination)
            saved = self.sim.registry.session("band")
            self.assertEqual(saved["phase"], "helper_exited")
            expected = saved["archives"][str(destination)]
            self.assertIsNotNone(expected)
            self.assertFalse(destination.exists())
            self.raw_log.write_bytes(b"changed")
            with self.assertRaisesRegex(AtlasError, "differ from the original archive"):
                self.sim.down("band")
            self.assertFalse(destination.exists())
            self.assertEqual(self.raw_log.read_bytes(), b"changed")
            self.raw_log.write_bytes(b"full log")
            recovered = self.sim.down("band")
        self.assertEqual(recovered["logs"], expected)
        self.assertEqual((destination / "uart0.log").read_bytes(), b"full log")
        self.assertFalse(self.raw_log.exists())
        finish.assert_called_once()

    def test_stopped_session_can_add_tail_frame_from_verified_run(self):
        self.sim.down("band")
        width, height = self.client.geometry
        frame = struct.pack("<8s6I", b"Q66FRAME", 1, 12, width, height, width * 2, 1) + b"\x00\xf8" * (width * height)
        private_file(self.raw_log.parent, "lcd-frame.raw", frame)
        output = self.root / "last.png"
        with patch("atlas_sim.env.Environment.call", return_value={"transactionID": self.transaction, "committed": True}), \
             patch("atlas_sim.vision.capture") as live:
            done = self.sim.down("band", commit=True, tail_frame=output)
        live.assert_not_called()
        self.assertEqual(done["tail_frame"]["sequence"], 12)
        self.assertEqual(done["tail_frame"]["source"], "lcd-frame.raw")
        self.assertTrue(output.read_bytes().startswith(b"\x89PNG"))
        self.assertFalse(self.raw_log.exists())

    def test_stopped_session_with_missing_or_invalid_requested_frame_is_retained(self):
        self.sim.down("band")
        output = self.root / "last.png"
        with patch("atlas_sim.env.Environment.call") as finish, patch.object(self.sim, "_release") as release:
            for invalid in (False, True):
                if invalid:
                    private_file(self.raw_log.parent, "lcd-frame.raw", b"invalid header")
                with self.subTest(invalid=invalid), self.assertRaises(AtlasError) as err:
                    self.sim.down("band", commit=True, tail_frame=output)
                self.assertEqual(err.exception.code, "tail_frame_unavailable")
                self.assertEqual(self.sim.registry.session("band")["tail_frame_requested"], str(output))
            finish.assert_not_called()
            release.assert_not_called()
        self.assertFalse(output.exists())
        self.assertTrue(self.raw_log.exists())

    def test_rechecks_every_archive_after_helper_exits_before_release(self):
        first, second = self.root / "first", self.root / "second"
        verify = logs.verify_archive

        def after_helper(*_):
            (first / "uart0.log").write_bytes(b"tampered")

        with patch("atlas_sim.env.Environment.call", return_value={"transactionID": self.transaction,
                   "committed": True}), patch.object(self.sim, "_retire", side_effect=AtlasError("temporary", "busy")), \
             patch.object(self.sim, "_release") as release:
            with self.assertRaisesRegex(AtlasError, "busy"):
                self.sim.down("band", commit=True, export_logs=first)
            release.assert_not_called()
        with patch.object(self.sim, "_retire", side_effect=after_helper), patch.object(self.sim, "_release") as release, \
             patch("atlas_sim.logs.verify_archive", wraps=verify) as checked:
            with self.assertRaisesRegex(AtlasError, "archive bytes differ"):
                self.sim.down("band", export_logs=second)
            release.assert_not_called()
        self.assertGreaterEqual(len(checked.call_args_list), 3)
        self.assertEqual(set(self.sim.registry.session("band")["archives"]), {str(first), str(second)})
        self.assertEqual(self.raw_log.read_bytes(), b"full log")

    def _write_rollback(self, **overrides):
        session = Path(self.item["session"])
        previous = "r-" + "c" * 32
        binding = {"available": True, "transactionID": self.transaction, "instanceID": self.item["instance_id"],
                   "sessionRoot": str(session), "libraryRoot": str(self.sim.env.library), "previousRevision": previous}
        receipt = {"ok": True, "version": 1, "instanceID": self.item["instance_id"], "transactionID": self.transaction,
                   "committed": False, "previousRevision": previous, "revision": previous,
                   "consistency": "previous-snapshot-preserved", **overrides}
        write_json(session / "instance-storage.json", binding)
        write_json(session / "instance-storage-result.json", receipt)
        return receipt

    def test_durable_rollback_can_archive_and_release_by_explicit_discard(self):
        receipt = self._write_rollback()
        destination = self.root / "rollback-logs"
        with patch("atlas_sim.env.Environment.call", return_value=receipt) as finish, \
             patch.object(self.sim, "_retire") as retire, patch.object(self.sim, "_release") as release:
            with self.assertRaises(AtlasError) as failure:
                self.sim.down("band", commit=True, export_logs=destination)
            self.assertEqual(failure.exception.details["status"], "stopped_rolled_back")
            retire.assert_not_called()
            output = self.sim.down("band", discard=True)
            release.assert_called_once()
        self.assertEqual(output["status"], "rolled_back")
        self.assertEqual(output["receipt"], receipt)
        self.assertEqual((destination / "uart0.log").read_bytes(), b"full log")
        finish.assert_called_once()
        self.assertEqual(self.sim.registry.read()["transactions"][self.transaction]["phase"], "released")
        self.assertEqual(self.sim.registry.instance("band")["uuid"], self.instance["uuid"])

    def test_prepared_transaction_can_settle_without_ever_starting_a_helper(self):
        self.raw_log.unlink()
        self.raw_log.parent.rmdir()
        self.item["phase"] = "prepared"
        self.sim.registry.save_session(self.item)
        with patch("atlas_sim.env.Environment.call", side_effect=lambda *_a, **_k: self._write_rollback()) as finish, \
             patch.object(self.sim, "_retire"), patch.object(self.sim, "_release") as release:
            with self.assertRaises(AtlasError) as err:
                self.sim.down("band", commit=True)
            self.assertEqual(err.exception.code, "storage_rolled_back")
            self.assertTrue(self.sim.registry.session("band")["never_started"])
            release.assert_not_called()
            self.assertEqual(self.sim.down("band", discard=True)["status"], "rolled_back")
            release.assert_called_once()
        finish.assert_called_once()
        self.client.request.assert_not_called()

    def test_idle_listening_helper_exits_before_unstarted_storage_settlement(self):
        self.raw_log.unlink()
        self.raw_log.parent.rmdir()
        session = Path(self.item["session"])
        pid = 91234
        token = {"uid": os.getuid(), "launch": "python serve " + str(session)}
        self.item.update(phase="serving", helper_pid=pid, helper_identity=token, start_requested=False)
        self.sim.registry.save_session(self.item)
        alive = True

        def process_identity(_pid):
            return token if alive else None

        with private_dir(session) as helper_lease, socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            fcntl.flock(helper_lease, fcntl.LOCK_SH)
            node = session / "control.sock"
            server.bind(str(node))
            node.chmod(0o600)
            server.listen(4)

            def terminate(actual_pid, sig):
                nonlocal alive
                self.assertEqual((actual_pid, sig), (pid, signal.SIGTERM))
                self.client.request.assert_called_once()
                self.assertEqual(self.client.request.call_args.args, ("status",))
                server.close()  # Keep a stale socket node to exercise release too.
                fcntl.flock(helper_lease, fcntl.LOCK_UN)
                alive = False

            def settle(action, *args, **kwargs):
                self.assertEqual(action, "instance-storage-finish")
                self.assertFalse(alive)
                with private_dir(session) as check, self.assertRaises(BlockingIOError):
                    fcntl.flock(check, fcntl.LOCK_SH | fcntl.LOCK_NB)
                return self._write_rollback()

            self.client.request.return_value = {"hostProcessRunning": False, "cleanup": None, "runRoot": None}
            with patch("atlas_sim.session.process_identity", side_effect=process_identity), \
                 patch("atlas_sim.session.os.kill", side_effect=terminate) as kill, \
                 patch("atlas_sim.env.Environment.call", side_effect=settle) as finish:
                self.raw_log.parent.mkdir(mode=0o700)
                self.assertFalse(self.sim._known_unstarted(self.item, deadline=Deadline(1)))
                self.raw_log.parent.rmdir()
                with self.assertRaises(AtlasError) as unavailable:
                    self.sim.down("band", commit=True, export_logs=self.root / "no-run")
                self.assertEqual(unavailable.exception.code, "archive_unavailable")
                kill.assert_not_called()
                with self.assertRaises(AtlasError) as rolled:
                    self.sim.down("band", commit=True, timeout=2)
                self.assertEqual(rolled.exception.code, "storage_rolled_back")
                self.assertTrue(self.sim.registry.session("band")["never_started"])
                self.raw_log.parent.mkdir(mode=0o700)
                with self.assertRaisesRegex(AtlasError, "Run evidence appeared"):
                    self.sim.down("band", discard=True)
                self.assertTrue(self.raw_log.parent.is_dir())
                self.raw_log.parent.rmdir()
                self.assertEqual(self.sim.down("band", discard=True)["status"], "rolled_back")
                kill.assert_called_once()
                finish.assert_called_once()
        self.assertFalse(session.parent.exists())

    def test_durable_rollback_with_helper_gone_requires_verified_host_completion(self):
        self._write_rollback()
        directory = Path(self.item["session"])
        with (directory / "instance-storage.json").open() as stream:
            binding = json.load(stream)
        self.item.update(helper_pid=9123, generation=5)
        self.sim.registry.save_session(self.item)
        digest = "c" * 64
        self.client.descriptor["approvalDigest"] = digest
        plan = {"approvalDigest": digest, "identity": {"instanceStorage": binding}}
        write_json(directory / "backend-plan.json", plan)
        minative, developer = MagicMock(), MagicMock()
        minative._digest.return_value = digest
        developer.read_completion.side_effect = [ValueError("wrong completion"), {"run": self.raw_log.parent.name}]
        modules = {"minative": minative, "developer_storage": developer}
        with patch("atlas_sim.session.process_identity", return_value=None), \
             patch("atlas_sim.env.Environment.module", side_effect=modules.__getitem__), \
             patch.object(self.sim, "_release") as release:
            with self.assertRaises(AtlasError) as err:
                self.sim.down("band", discard=True)
            self.assertEqual(err.exception.code, "stop_unverified")
            release.assert_not_called()
            result = self.sim.down("band", discard=True, export_logs=self.root / "recovered")
            release.assert_called_once()
        self.assertEqual(developer.read_completion.call_args.args, (directory, plan, binding))
        self.assertEqual(result["status"], "rolled_back")
        self.assertEqual((self.root / "recovered" / "uart0.log").read_bytes(), b"full log")
        self.client.request.assert_not_called()

    def test_unrelated_archive_is_rejected_before_stop_intent(self):
        destination = self.root / "unrelated"
        destination.mkdir(mode=0o700)
        private_file(destination, "uart0.log", b"belongs to another task")
        with self.assertRaises(AtlasError):
            self.sim.down("band", commit=True, export_logs=destination)
        self.assertNotIn("stop_requested", self.sim.registry.session("band"))
        self.client.request.assert_not_called()
        self.assertEqual((destination / "uart0.log").read_bytes(), b"belongs to another task")

    def test_unknown_outcome_or_foreign_rollback_keeps_session(self):
        with patch("atlas_sim.env.Environment.call", side_effect=AtlasError("runtime_timeout", "lost receipt")), \
             patch.object(self.sim, "_retire") as retire, patch.object(self.sim, "_release") as release:
            with self.assertRaisesRegex(AtlasError, "lost receipt"):
                self.sim.down("band", commit=True)
            for untrusted in (None, {"instanceID": "foreign"}, {"revision": self.transaction}):
                if untrusted:
                    self._write_rollback(**untrusted)
                with self.subTest(untrusted=untrusted), self.assertRaises(AtlasError) as err:
                    self.sim.down("band", discard=True)
                self.assertEqual(err.exception.code, "rollback_unverified")
            retire.assert_not_called()
            release.assert_not_called()
        self.assertTrue(self.sim.registry.session("band")["commit_requested"])
        self.assertTrue(self.raw_log.is_file())

    def test_cross_field_identity_collisions_rejected_in_creation_and_attach(self):
        with self.assertRaises(AtlasError):
            self.sim.registry.create(self.item["id"], "profile")
        for name, session_id in ((self.instance["uuid"], "other"), ("other", self.instance["uuid"]),
                                 (self.item["id"], "other"), ("other", self.item["alias"])):
            with self.subTest(name=name, session_id=session_id), self.assertRaises(AtlasError) as err:
                self.sim.registry.attach({"alias": name, "id": session_id, "borrowed": True})
            self.assertTrue(err.exception.details["candidates"])

    def test_ambiguous_legacy_identity_refuses_down_reboot_and_snapshot_changes(self):
        with self.sim.registry.edit() as data:
            data["sessions"]["collider"] = {"alias": "collider", "id": "another-id",
                                             "instance_id": self.item["id"], "session": "/nowhere"}
        for action in (lambda: self.sim.down("band"), lambda: self.sim.reboot("band"),
                       lambda: snapshots.snapshot(self.sim, "restore", "band", "baseline"),
                       lambda: snapshots.snapshot(self.sim, "delete", "band", "baseline")):
            with self.assertRaises(AtlasError) as err:
                action()
            self.assertEqual(err.exception.code, "ambiguous_identity")
            self.assertEqual({row["alias"] for row in err.exception.details["candidates"]}, {"band", "collider"})
        self.client.request.assert_not_called()

    def test_registry_serializes_concurrent_writers(self):
        with ThreadPoolExecutor(max_workers=8) as pool:
            created = list(pool.map(lambda i: self.sim.registry.create(f"band-{i}", "profile"), range(20)))
        self.assertEqual(len({row["uuid"] for row in created}), 20)
        self.assertEqual(len(self.sim.registry.read()["instances"]), 21)


class PreparationTests(unittest.TestCase):
    def setUp(self):
        tmp = fixture()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.sim = simulator_at(self.root)
        self.instance = self.sim.registry.create("band", "profile")
        patched_root = patch("atlas_sim.session.TMP_ROOT", self.root)
        patched_root.start()
        self.addCleanup(patched_root.stop)

    def test_failure_without_a_session_removes_preparing_entry_and_allows_retry(self):
        replies = [{"start_options": {"skipOOBE": True}},
                   AtlasError("prepare_failed", "preparation failed before session creation")] * 2
        with patch("atlas_sim.env.Environment.call", side_effect=replies) as runtime:
            for _ in range(2):
                with self.assertRaisesRegex(AtlasError, "before session creation"):
                    self.sim.up("band")
                self.assertEqual(self.sim.registry.read()["sessions"], {})
                self.assertEqual(list(self.root.glob("atl-*")), [])
        self.assertEqual([call.args[0] for call in runtime.call_args_list],
                         ["instance-parameters", "prepare-bundled"] * 2)

    def test_failure_before_runtime_dispatch_never_creates_preparing_record(self):
        with patch("atlas_sim.env.Environment.call", side_effect=AtlasError("parameters_failed", "invalid boot options")):
            with self.assertRaisesRegex(AtlasError, "invalid boot options"):
                self.sim.up("band")
        self.assertEqual(self.sim.registry.read()["sessions"], {})
        self.assertEqual(list(self.root.glob("atl-*")), [])

    def test_matrix_up_rechecks_exact_uuid_under_lifecycle_lock_before_allocating(self):
        identifier = self.instance["uuid"]
        lock = self.sim.registry.lock

        @contextmanager
        def replace_at_lock(name="registry"):
            with lock(name):
                if name == "lifecycle:band":
                    with self.sim.registry.edit() as data:
                        del data["instances"]["band"]
                    self.sim.registry.create("band", "profile")
                    # A replacement can match the UUID string as a display name.
                    with self.sim.registry.edit() as data:
                        data["instances"]["band"]["display_name"] = identifier
                yield

        with patch.object(self.sim.registry, "lock", side_effect=replace_at_lock), \
                patch("atlas_sim.session.InstanceOccupancy") as occupancy, \
                patch("atlas_sim.session.reserve") as reserve:
            with self.assertRaises(AtlasError) as failure:
                self.sim.up(identifier, launch_token="matrix-row")
        self.assertEqual(failure.exception.code, "instance_changed")
        occupancy.assert_not_called()
        reserve.assert_not_called()
        self.assertNotEqual(self.sim.registry.instance("band")["uuid"], identifier)
        self.assertEqual(self.sim.registry.read()["sessions"], {})

    def test_first_frame_timeout_marks_only_newly_launched_session_as_owned(self):
        options = {"serial": "TEST", "address": "02:11:22:33:44:55"}
        prepare = self._prepare(True, {"skipOOBE": True, "virtualIdentity": options}, options)
        timeout = AtlasError("timeout", "No first frame", exit_code=3)
        with patch("atlas_sim.env.Environment.call", side_effect=prepare), \
                patch("atlas_sim.session.subprocess.Popen", return_value=MagicMock(pid=41200)) as launch, \
                patch("atlas_sim.session.reap_in_background"), patch("atlas_sim.session.process_identity", return_value=None), \
                patch("atlas_sim.session._start", return_value={"generation": 7}), \
                patch("atlas_sim.vision.wait_stable_frame", side_effect=timeout):
            with self.assertRaises(AtlasError) as failed:
                self.sim.up(self.instance["uuid"], launch_token="matrix-row")
            with self.assertRaises(AtlasError) as existing:
                self.sim.up(self.instance["uuid"], launch_token="different-row")
        launch.assert_called_once()
        self.assertIs(failed.exception, timeout)
        self.assertEqual(timeout.details["launch_token"], "matrix-row")
        session = self.sim.registry.session("band")
        self.assertEqual(session, timeout.details["session"])
        self.assertEqual(session["phase"], "starting")
        self.assertNotIn("launch_token", session)
        self.assertEqual(existing.exception.code, "instance_busy")
        self.assertNotIn("launch_token", existing.exception.details)

    def test_matrix_cleans_original_session_before_propagating_first_frame_interrupt(self):
        options = {"serial": "TEST", "address": "02:11:22:33:44:55"}
        prepare = self._prepare(True, {"skipOOBE": True, "virtualIdentity": options}, options)
        interrupt = KeyboardInterrupt("first frame interrupted")
        directory = self.root / "p67"
        device = {"model": "p67", "profile": "profile", "firmware": "fixture", "ap_sha256": "a" * 64,
                  "build_id": 5, "steps": [{"action": "pkg_install"}]}
        observed = {}

        def frame(*_args):
            observed.update(self.sim.registry.session("matrix-test-p67"))
            raise interrupt

        def stop(target, *, expected_session, commit, export_logs, timeout):
            self.assertEqual((target, expected_session), (observed["session"], (observed["id"], observed["session"])))
            self.assertTrue(commit)
            self.assertEqual(export_logs, directory / "logs")
            self.sim._clear_owner(observed)
            self.sim.registry.remove_session(observed)
            return {"committed": True, "cleanup": "reaped"}

        with patch.object(self.sim.instances, "create", side_effect=lambda name, profile, **_: self.sim.registry.create(name, profile)), \
                patch("atlas_sim.env.Environment.call", side_effect=prepare), patch.object(matrix, "_disk_space", return_value={}), \
                patch("atlas_sim.session.subprocess.Popen", return_value=MagicMock(pid=41200)) as launch, \
                patch("atlas_sim.session.reap_in_background"), patch("atlas_sim.session.process_identity", return_value=None), \
                patch("atlas_sim.session._start", return_value={"generation": 7}), \
                patch.object(vision, "wait_stable_frame", side_effect=frame), patch.object(self.sim, "down", side_effect=stop) as down:
            with self.assertRaises(KeyboardInterrupt) as failed:
                matrix._row(self.sim, {}, device, directory, "test")
        self.assertIs(failed.exception, interrupt)
        launch.assert_called_once()
        down.assert_called_once()
        self.assertEqual(self.sim.registry.read()["sessions"], {})
        self.assertNotIn("matrix-test-p67", self.sim.registry.read()["instances"])
        result = json.loads((directory / "device.json").read_text())
        self.assertEqual((result["session_id"], result["session_directory"]), (observed["id"], observed["session"]))
        self.assertTrue(result["reclaimed"])

    def test_matrix_retries_unstarted_cleanup_without_logs_then_reclaims_and_continues(self):
        options = {"serial": "TEST", "address": "02:11:22:33:44:55"}
        prepare = self._prepare(True, {"skipOOBE": True, "virtualIdentity": options}, options, socket_ready=False)
        output = self.root / "out"
        devices = [{"model": model, "profile": "profile", "firmware": "fixture", "ap_sha256": "a" * 64,
                    "build_id": 5, "steps": [{"action": "pkg_install"}]} for model in ("p67", "n67")]
        transactions = []

        def runtime(action, *args, **kwargs):
            if action != "instance-storage-finish":
                return prepare(action, *args, **kwargs)
            session = Path(args[args.index("--session") + 1])
            binding = json.loads((session / "instance-storage.json").read_text())
            receipt = {"ok": True, "version": 1, "instanceID": binding["instanceID"],
                       "transactionID": binding["transactionID"], "committed": False,
                       "consistency": "previous-snapshot-preserved", "previousRevision": None, "revision": None}
            write_json(session / "instance-storage-result.json", receipt)
            transactions.append(receipt)
            return receipt

        with patch.object(self.sim.instances, "create", side_effect=lambda name, profile, **_: self.sim.registry.create(name, profile)), \
                patch("atlas_sim.env.Environment.call", side_effect=runtime), \
                patch("atlas_sim.session.subprocess.Popen", side_effect=OSError("spawn failed")) as launch, \
                patch.object(self.sim, "down", wraps=self.sim.down) as down, \
                patch.object(matrix, "preflight", return_value={"devices": devices, "resolved_profiles": []}), \
                patch.object(matrix, "_warm_storage"), patch.object(matrix, "_disk_space", return_value={}):
            result = matrix.run(self.sim, self.root / "recipe", output)

        self.assertEqual(launch.call_count, 2)
        self.assertEqual(down.call_count, 6)
        self.assertEqual(len(transactions), 2)
        self.assertEqual(self.sim.registry.read()["sessions"], {})
        self.assertEqual(set(self.sim.registry.read()["instances"]), {"band"})
        for index, row in enumerate(result["devices"]):
            self.assertEqual(row["steps"][0]["error"]["code"], "up_failed")
            self.assertTrue(row["reclaimed"])
            first, retry, discard = down.call_args_list[index * 3:index * 3 + 3]
            for call in (first, retry, discard):
                self.assertEqual(call.args, (row["session_directory"],))
                self.assertEqual(call.kwargs["expected_session"], (row["session_id"], row["session_directory"]))
            self.assertEqual(first.kwargs["export_logs"], output / row["model"] / "logs")
            self.assertTrue(first.kwargs["commit"] and retry.kwargs["commit"])
            self.assertNotIn("export_logs", retry.kwargs)
            self.assertTrue(discard.kwargs["discard"])
            by_step = {step["step"]: step for step in row["steps"]}
            self.assertEqual(by_step["stop_commit"]["error"]["code"], "storage_rolled_back")
            self.assertEqual(by_step["stop_discard"]["receipt"]["receipt"], transactions[index])
            self.assertFalse(Path(row["session_directory"]).exists())

    def test_retry_clears_orphan_clean_preparation(self):
        container, _, identity = reserve()
        self.sim.registry.claim_session({"alias": "band", "instance_id": self.instance["uuid"], "phase": "preparing",
                                         "borrowed": False, "container": str(container), "container_identity": identity,
                                         "session": str(container / "session")})
        with patch("atlas_sim.env.Environment.call", return_value={}):
            with self.assertRaisesRegex(AtlasError, "persisted startup"):
                self.sim.up("band")
        self.assertFalse(container.exists())
        self.assertEqual(self.sim.registry.read()["sessions"], {})

    def test_half_prepared_descriptor_without_pending_is_cleaned_and_alias_can_retry(self):
        def runtime(action, *args, **kwargs):
            if action == "instance-parameters":
                return {"start_options": {"skipOOBE": True}}
            container = Path(args[args.index("--session-root") + 1])
            session = container / "session"
            make_session(session)
            write_json(container / ".atlas-owner.json", {"libraryRoot": str(self.sim.env.library),
                                                         "instanceID": self.instance["uuid"]})
            raise AtlasError("prepare_failed", "preparation stopped after writing session.json")

        with patch("atlas_sim.env.Environment.call", side_effect=runtime) as called:
            for _ in range(2):
                with self.assertRaisesRegex(AtlasError, "after writing session.json"):
                    self.sim.up("band")
                self.assertEqual(self.sim.registry.read()["sessions"], {})
                self.assertEqual(list(self.root.glob("atl-*")), [])
        self.assertEqual(called.call_count, 4)

    def test_empty_session_and_atomic_descriptor_staging_can_be_cleaned(self):
        def runtime(action, *args, **kwargs):
            if action == "instance-parameters":
                return {"start_options": {"skipOOBE": True}}
            root = Path(args[args.index("--session-root") + 1])
            session = root / "session"
            stage = ".session.json." + "a" * 32
            if descriptor_stage == "complete":
                make_session(session)
                (session / "session.json").rename(session / stage)
            else:
                session.mkdir(mode=0o700)
                if descriptor_stage == "partial":
                    private_file(session, stage, b'{\n  "version":')
            prepared = root / "prepared"
            prepared.mkdir(mode=0o700)
            source = prepared / "project/backend/src"
            source.mkdir(mode=0o700, parents=True)
            source.parent.chmod(0o755)
            private_file(source, "runner.py", b"unfinished")
            raise AtlasError("prepare_failed", "stopped before publishing session.json")

        engine = MagicMock()
        engine._manifest.return_value = {"files": {"project/backend/src/runner.py": {"bytes": 20, "executable": False}}}
        for descriptor_stage in (None, "partial", "complete"):
            with self.subTest(descriptor_stage=descriptor_stage), patch("atlas_sim.env.Environment.call", side_effect=runtime), \
                 patch("atlas_sim.env.Environment.module", return_value=engine):
                with self.assertRaisesRegex(AtlasError, "before publishing session.json"):
                    self.sim.up("band")
                self.assertEqual(self.sim.registry.read()["sessions"], {})
                self.assertEqual(list(self.root.glob("atl-*")), [])

    def test_partial_cleanup_preserves_storage_evidence_and_unknown_entries(self):
        engine = MagicMock()
        engine._manifest.return_value = {"files": {}}
        for index, name in enumerate(("session/instance-data", "session/instance-storage-result.json",
                                      "session/developer-run.json", "session/unknown.json",
                                      "session/.session.json." + "a" * 32,
                                      "session/.session.json." + "b" * 32,
                                      "prepared/project/unknown.bin", "unexpected.json")):
            alias = f"partial-{index}"
            instance = self.sim.registry.create(alias, "profile")
            root, _, identity = reserve()
            session = root / "session"
            descriptor = make_session(session)
            node = root / name
            if name.endswith("instance-data"):
                node.mkdir(mode=0o700)
                node = node / "working.bin"
            if not node.parent.exists():
                node.parent.mkdir(mode=0o700, parents=True)
                (root / "prepared").chmod(0o700)
            evidence = b"preserve"
            if node.name == ".session.json." + "a" * 32:
                evidence = json.dumps({**descriptor, "instanceStorage": {"available": False}}).encode()
            if node.name == ".session.json." + "b" * 32:
                evidence = json.dumps({**descriptor, "directory": str(self.root / "foreign")}).encode()
            private_file(node.parent, node.name, evidence)
            # Include an ephemeral orphan too, so a failed whitelist check
            # cannot fall through to nonpersistent release in down.
            instance_id = None if name == "unexpected.json" else instance["uuid"]
            registry = self.sim.registry
            item = {"alias": alias if instance_id else alias + "-temp", "phase": "preparing", "borrowed": False,
                    "container": str(root), "container_identity": identity, "instance_id": instance_id,
                    "session": str(session), "environment": self.sim.env.pins()}
            registry.claim_session(item)
            with self.subTest(name=name), patch("atlas_sim.env.Environment.module", return_value=engine), \
                 patch("atlas_sim.env.Environment.call") as runtime:
                with self.assertRaises(AtlasError) as err:
                    self.sim.up(item["alias"], profile=None if instance_id else "profile")
                self.assertEqual(err.exception.code, "session_exists")
                with self.assertRaises(AtlasError) as err:
                    self.sim.down(item["alias"])
                self.assertEqual(err.exception.code, "unsafe_release")
                runtime.assert_not_called()
            self.assertEqual(node.read_bytes(), evidence)
            self.assertEqual(registry.session(item["alias"])["phase"], "preparing")

    def test_truncated_descriptor_checks_every_complete_identity_field(self):
        for field in ("id", "directory", None):
            with self.subTest(field=field):
                root, _, identity = reserve()
                session = root / "session"
                descriptor = make_session(session)
                item = {"alias": "band", "instance_id": self.instance["uuid"], "borrowed": False,
                        "phase": "preparing", "container": str(root), "container_identity": identity,
                        "session": str(session), "environment": self.sim.env.pins()}
                # When session.json exists, its verified id binds the staged update even
                # if preparation was interrupted before the registry recorded the ID.
                values = {"version": 1, "id": descriptor["id"], "directory": str(session)}
                if field == "id":
                    values["id"] = self.instance["uuid"]
                elif field == "directory":
                    values["directory"] = str(self.root / 'foreign "workspace"')
                    (session / "session.json").unlink()
                stage = ".session.json." + "a" * 32
                payload = json.dumps(values, indent=2).removesuffix("\n}").encode() + b',\n  "socket": "control'
                if field == "directory":
                    payload = payload.replace(b'\n  "directory":', b' "directory" :')
                private_file(session, stage, payload)
                self.sim.registry.claim_session(item)
                if field:
                    with self.assertRaises(AtlasError) as err:
                        self.sim.down("band")
                    self.assertEqual(err.exception.code, "unsafe_release")
                    self.assertEqual((session / stage).read_bytes(), payload)
                    self.sim.registry.remove_session(item)
                else:
                    self.assertEqual(self.sim.down("band")["status"], "not_started")
                    self.assertFalse(root.exists())

    def test_partial_recovery_checks_pending_owner_and_exclusive_leases(self):
        container, _, identity = reserve()
        session = container / "session"
        make_session(session)
        owner = {"libraryRoot": str(self.sim.env.library), "instanceID": self.instance["uuid"]}
        self.sim.registry.claim_session({"alias": "band", "instance_id": owner["instanceID"], "phase": "preparing",
                                         "borrowed": False, "container": str(container), "container_identity": identity,
                                         "session": str(session), "environment": self.sim.env.pins()})
        write_json(container / ".atlas-owner.json", owner)
        storage = self.sim.env.library / "instances" / owner["instanceID"] / "storage"
        storage.mkdir(mode=0o700, parents=True)
        marker = {"revision": "r-" + "b" * 32, "phase": "preparing", "sessionWorkDisk": True}
        pending = storage / "pending.json"
        write_json(pending, {**marker, "sessionRoot": str(session)})
        with patch("atlas_sim.env.Environment.call") as runtime, self.assertRaises(AtlasError) as err:
            self.sim.up("band")
        self.assertEqual(err.exception.code, "instance_busy")
        runtime.assert_not_called()
        self.assertTrue(container.exists())
        write_json(pending, {**marker, "sessionRoot": str(self.root / "another-session")})
        with patch("atlas_sim.env.Environment.call") as runtime:
            write_json(container / ".atlas-owner.json", {**owner, "instanceID": "foreign"})
            with self.assertRaisesRegex(AtlasError, "Existing session"):
                self.sim.up("band")
            write_json(container / ".atlas-owner.json", owner)
            (session / "m-000000000000").mkdir(mode=0o700)
            with self.assertRaisesRegex(AtlasError, "Existing session"):
                self.sim.up("band")
            (session / "m-000000000000").rmdir()
            fd = os.open(session, os.O_RDONLY | os.O_DIRECTORY)
            try:
                fcntl.flock(fd, fcntl.LOCK_SH)
                with self.assertRaisesRegex(AtlasError, "Existing session"):
                    self.sim.up("band")
            finally:
                os.close(fd)
            runtime.assert_not_called()
        self.assertEqual(self.sim.down("band")["status"], "not_started")
        self.assertFalse(container.exists())
        self.assertTrue(pending.exists())

    def test_virtual_identity_uses_runtime_model_limits_before_reserving_alias(self):
        self.sim.registry.create("n67", "miwear.watch.n67cn@3.1.187@6d33afe20089")
        valid_settings = {"start_options": {"skipOOBE": True}, "model": "miwear.watch.n67cn"}
        for serial in ("WITH SPACE", "含非ASCII", "X" * 22):
            with self.subTest(serial=serial), patch("atlas_sim.env.Environment.call", return_value=valid_settings) as runtime, \
                 patch("atlas_sim.session.reserve") as reserve_session:
                with self.assertRaises(AtlasError) as err:
                    self.sim.up("n67", virtual_serial=serial, virtual_address="02:01:02:03:04:05")
                self.assertEqual(err.exception.code, "invalid_boot_options")
                reserve_session.assert_not_called()
                self.assertEqual([call.args[0] for call in runtime.call_args_list], ["instance-parameters"])
        self.assertEqual(self.sim.registry.read()["sessions"], {})

    def test_synchronous_helper_launch_failures_settle_known_unstarted_transaction(self):
        options = {"serial": "TEST", "address": "02:11:22:33:44:55"}
        saved = self._prepare(True, {"skipOOBE": True, "virtualIdentity": options}, options, socket_ready=False)
        original_open = Path.open
        for log_failure in (True, False):
            name = f"band-{log_failure}"
            self.sim.registry.create(name, "profile")

            def runtime(action, *args, **kwargs):
                if action != "instance-storage-finish":
                    return saved(action, *args, **kwargs)
                session = Path(args[args.index("--session") + 1])
                binding = json.loads((session / "instance-storage.json").read_text())
                receipt = {"ok": True, "version": 1, "instanceID": binding["instanceID"],
                           "transactionID": binding["transactionID"], "committed": False,
                           "consistency": "previous-snapshot-preserved", "previousRevision": None, "revision": None}
                write_json(session / "instance-storage-result.json", receipt)
                return receipt

            def fail_log(node, mode="r", *args, **kwargs):
                if log_failure and node.name == "helper.log" and mode == "xb":
                    raise PermissionError("log open failed")
                return original_open(node, mode, *args, **kwargs)

            with self.subTest(log_failure=log_failure), patch("atlas_sim.env.Environment.call", side_effect=runtime), \
                 patch.object(Path, "open", fail_log), patch("atlas_sim.session.subprocess.Popen",
                      side_effect=OSError("spawn failed")) as popen:
                with self.assertRaisesRegex(AtlasError, "log open failed" if log_failure else "spawn failed"):
                    self.sim.up(name)
                item = self.sim.registry.session(name)
                self.assertIs(item["helper_launch_failed"], True)
                self.assertNotIn("helper_pid", item)
                self.assertEqual(popen.call_count, 0 if log_failure else 1)
                with self.assertRaises(AtlasError) as err:
                    self.sim.down(name, commit=True)
                self.assertEqual(err.exception.code, "storage_rolled_back")
                self.assertTrue(self.sim.registry.session(name)["never_started"])
                self.assertEqual(self.sim.down(name, discard=True)["status"], "rolled_back")
            self.assertFalse(Path(item["container"]).exists())

    def test_helper_exits_before_socket_and_no_start_intent_allows_settlement(self):
        options = {"serial": "TEST", "address": "02:11:22:33:44:55"}
        prepare = self._prepare(True, {"skipOOBE": True, "virtualIdentity": options}, options, socket_ready=False)
        helper = MagicMock(pid=91234)
        helper.poll.return_value = 1

        def runtime(action, *args, **kwargs):
            if action != "instance-storage-finish":
                return prepare(action, *args, **kwargs)
            session = Path(args[args.index("--session") + 1])
            binding = json.loads((session / "instance-storage.json").read_text())
            receipt = {"ok": True, "version": 1, "instanceID": binding["instanceID"],
                       "transactionID": binding["transactionID"], "committed": False,
                       "consistency": "previous-snapshot-preserved", "previousRevision": None, "revision": None}
            write_json(session / "instance-storage-result.json", receipt)
            return receipt

        with patch("atlas_sim.env.Environment.call", side_effect=runtime), \
             patch("atlas_sim.session.subprocess.Popen", return_value=helper), \
             patch("atlas_sim.session.reap_in_background"), patch("atlas_sim.session.process_identity", return_value=None), \
             patch("atlas_sim.session._start") as start:
            with self.assertRaises(AtlasError) as returned:
                self.sim.up("band")
            self.assertEqual(returned.exception.code, "helper_exited")
            layers = returned.exception.details["readiness"]
            self.assertEqual(layers["control"]["stage"], "socket_publication")
            self.assertEqual(layers["control"]["code"], "helper_exited")
            self.assertEqual(layers["first_frame"]["state"], "not_probed")
            self.assertEqual(layers["bluetooth"]["state"], "not_probed")
            item = self.sim.registry.session("band")
            self.assertIs(item["start_requested"], False)
            self.assertEqual(item["helper_pid"], helper.pid)
            start.assert_not_called()
            # Both a sent request and an old record without the marker
            # are ambiguous and must stay out of the unstarted path.
            self.assertFalse(self.sim._known_unstarted({**item, "start_requested": True}))
            self.assertFalse(self.sim._known_unstarted({key: value for key, value in item.items() if key != "start_requested"}))
            with patch("atlas_sim.session.process_identity", return_value={"uid": os.getuid()}):
                self.assertFalse(self.sim._known_unstarted(item))
            with self.assertRaises(AtlasError) as rolled:
                self.sim.down("band", commit=True)
            self.assertEqual(rolled.exception.code, "storage_rolled_back")
            self.assertTrue(self.sim.registry.session("band")["never_started"])
            self.assertEqual(self.sim.down("band", discard=True)["status"], "rolled_back")
        self.assertFalse(Path(item["container"]).exists())

    def _prepare(self, expected_skip, saved, expected_identity, *, actual=None, wrong_skip=False, socket_ready=True):
        digest = "a" * 64

        def runtime(action, *args, **kwargs):
            if action == "instance-parameters":
                return {"start_options": saved}
            self.assertEqual(action, "prepare-bundled")
            self.assertIn("--skip-oobe" if expected_skip else "--no-skip-oobe", args)
            self.assertEqual(args[args.index("--virtual-serial") + 1], expected_identity["serial"])
            self.assertEqual(args[args.index("--virtual-address") + 1], expected_identity["address"])
            session = Path(args[args.index("--session-root") + 1]) / "session"
            instance_id = args[args.index("--instance-id") + 1]
            descriptor = make_session(session)
            directory = session / "instance-data"
            directory.mkdir(mode=0o700)
            identity = directory / "virtual-peer-state.json"
            write_json(identity, {"instanceID": instance_id, "identity": actual or expected_identity})
            binding = {"available": True, "instanceID": instance_id, "transactionID": "r-" + instance_id.replace("-", ""),
                       "profileID": "profile", "libraryRoot": str(self.sim.env.library), "sessionRoot": str(session),
                       "previousRevision": None, "virtualPeerEnabled": True, "virtualPeerStatePath": str(identity),
                       "virtualPeerStateSHA256": hashlib.sha256(identity.read_bytes()).hexdigest()}
            write_json(session / "instance-storage.json", binding)
            descriptor.update(approvalDigest=digest, skipOOBE=not expected_skip if wrong_skip else expected_skip,
                              instanceStorage=binding, profileID="profile")
            write_json(session / "session.json", descriptor)
            if socket_ready:
                (session / "control.sock").touch()
            return {**descriptor, "identityDigest": digest, "executionApproved": True}
        return runtime

    def test_persistent_boot_uses_saved_options_and_cli_overrides(self):
        saved_identity = {"serial": "SAVED", "address": "02:11:22:33:44:55"}
        saved = {"skipOOBE": False, "virtualIdentity": saved_identity}
        override = {"serial": "OVERRIDE", "address": "02:FF:EE:DD:CC:BB"}
        for i, (expected, skip, extra) in enumerate(((saved_identity, False, {}), (override, True, {
                "skip_oobe": True, "virtual_serial": override["serial"], "virtual_address": override["address"]}))):
            alias = f"boot-{i}"
            self.sim.registry.create(alias, "profile")
            def start(_client, _deadline):
                item = self.sim.registry.session(alias)
                self.assertIs(item["start_requested"], True)
                occupancy = InstanceOccupancy(self.sim.env.library, item["instance_id"])
                with occupancy.lock() as held:
                    owner = held.read()
                self.assertEqual((owner["session"], owner["sessionID"], owner["helperPID"]),
                                 (item["session"], item["id"], 41200))
                return {"generation": 7}

            with self.subTest(alias=alias), patch("atlas_sim.env.Environment.call",
                    side_effect=self._prepare(skip, saved, expected)), \
                 patch("atlas_sim.session.subprocess.Popen", return_value=MagicMock(pid=41200)), \
                 patch("atlas_sim.session.reap_in_background"), patch("atlas_sim.session.process_identity", return_value=None), \
                 patch("atlas_sim.session._start", side_effect=start), \
                 patch("atlas_sim.vision.wait_stable_frame", return_value=5):
                self.assertEqual(self.sim.up(alias, **extra)["first_frame_sequence"], 5)

    def test_up_waits_for_frame_then_pairable_hci_without_sending_connect(self):
        identity = {"serial": "SAVED", "address": "02:11:22:33:44:55"}
        saved = {"skipOOBE": True, "virtualIdentity": identity}
        host = {"generation": 7, "hostProcessRunning": True, "adapterState": "running",
                "guestConnectSupported": True, "profileID": "profile"}
        peer = {"generation": 2, "profileID": "profile", "connectAvailable": True, "authPhase": "idle"}
        events = []

        def frame(*_args):
            events.append("frame")
            return 5

        def request(command, **_kwargs):
            events.append(command)
            if command == "status":
                return host
            self.assertEqual(command, "guest-status")
            if events.count(command) == 1:
                raise AtlasError("guest_transport", "HCI endpoint still starting")
            return peer

        self.sim.registry.create("ready-boot", "profile")
        with patch("atlas_sim.env.Environment.call", side_effect=self._prepare(True, saved, identity)), \
             patch("atlas_sim.session.subprocess.Popen", return_value=MagicMock(pid=41200)), \
             patch("atlas_sim.session.reap_in_background"), patch("atlas_sim.session.process_identity", return_value=None), \
             patch("atlas_sim.session._start", return_value=host), patch.object(Client, "request", side_effect=request), \
             patch("atlas_sim.vision.wait_stable_frame", side_effect=frame), patch("atlas_sim.time.sleep"):
            result = self.sim.up("ready-boot")
        self.assertEqual(events, ["frame", "guest-status", "status", "guest-status", "status"])
        self.assertEqual(result["first_frame_sequence"], 5)
        self.assertEqual(result["readiness"]["host_generation"], 7)
        self.assertEqual(result["readiness"]["bluetooth"]["state"], "pairing_available")

    def test_wrong_boot_descriptor_or_identity_blocks_launch(self):
        identity = {"serial": "EXPECTED", "address": "02:11:22:33:44:55"}
        saved = {"skipOOBE": False, "virtualIdentity": identity}
        for i, (details, code) in enumerate((({"wrong_skip": True}, "prepare_unverified"),
                                            ({"actual": {**identity, "serial": "WRONG"}}, "boot_identity_unverified"))):
            alias = f"bad-boot-{i}"
            self.sim.registry.create(alias, "profile")
            with self.subTest(alias=alias), patch("atlas_sim.env.Environment.call",
                    side_effect=self._prepare(False, saved, identity, **details)), \
                 patch("atlas_sim.session.subprocess.Popen") as popen:
                with self.assertRaises(AtlasError) as failure:
                    self.sim.up(alias)
                self.assertEqual(failure.exception.code, code)
                self.assertIsNotNone(self.sim.registry.session(alias)["transaction_id"])
                popen.assert_not_called()
