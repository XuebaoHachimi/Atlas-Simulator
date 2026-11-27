import base64
import io
import json
from pathlib import Path
import threading
import unittest
from unittest.mock import MagicMock, patch
import uuid

from support import environment, fixture, make_session
from atlas_sim import AtlasError
from atlas_sim import gestures, matrix, mcp_server, packages, params, snapshots
from atlas_sim.client import Client
from atlas_sim.session import Simulator


class PackageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = fixture()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.session = self.root / "session"
        make_session(self.session)
        self.client = Client(self.session)
        self.env = environment(self.root)
        self.operation = str(uuid.uuid4())
        self.source = self.root / "watchface.bin"
        self.source.write_bytes(b"sample payload")
        self.target_id = "123456789012"
        self.ready = {"sessionID": "peer", "generation": 3, "authenticated": True, "transportReady": True}
        self.host = {"hostProcessRunning": True, "generation": 81}

    def _connected(self):
        return [self.host, self.ready, self.host]

    def _operation(self, kind, **fields):
        return {"kind": kind, "operationID": self.operation, "state": "completed", "receipt": {
            "backendKind": "guest", "operationID": self.operation, "state": "completed", **fields}}

    def test_stage_auth_install_and_select_terminal_receipts(self):
        calls = []
        active = None

        def request(command, args=None, timeout=None):
            nonlocal active
            calls.append(command)
            if command == "status":
                return self.host
            self.assertGreater(timeout, args["connectionTimeoutSeconds"])
            if command == "guest-status":
                return {**self.ready, "generation": 4} if calls.count(command) > 1 else {**self.ready, "authenticated": False}
            self.assertEqual(args["expected_session_id"], "peer")
            self.assertEqual(args["expected_generation"], 3 if command == "guest-connect" else 4)
            if command == "guest-connect":
                return {**self.ready, "transportReady": False}
            if command == "guest-install":
                node = self.session / "incoming" / args["fileName"]
                self.assertRegex(node.name, r"^[a-f0-9-]{36}\.bin$")
                self.assertEqual(node.stat().st_mode & 0o777, 0o600)
                self.assertEqual(node.read_bytes(), self.source.read_bytes())
                active = self._operation("install", guestInstallerAccepted=True)
            if command == "guest-select":
                self.assertEqual(args["identifier"], self.target_id)
                active = self._operation("watchface-select", guestSelectionVerified=True,
                                         targetInventory={"id": self.target_id, "current": True})
            if command == "guest-operation":
                return active
            return {"operationID": self.operation}

        with patch.object(self.client, "request", side_effect=request), \
             patch("atlas_sim.packages.inspect", return_value={"metadata": {"faceID": self.target_id}}):
            result = packages.install(self.env, self.client, self.source, select=True)
        self.assertTrue(result["selected"])
        self.assertEqual(calls, ["status", "guest-status", "guest-connect", "guest-status", "status",
                                 "guest-install", "guest-operation", "guest-select", "guest-operation"])
        self.assertEqual(list((self.session / "incoming").iterdir()), [])

    def test_unknown_outcome_is_never_retried_and_retains_incoming(self):
        outcomes = (
            AtlasError("timeout", "transport deadline", requestMayHaveBeenSent=True),
            {},
            {"operationID": self.operation},
        )
        for accepted in outcomes:
            with self.subTest(accepted=accepted), patch.object(self.client, "request",
                    side_effect=[*self._connected(), accepted, AtlasError("timeout", "poll failed")]) as request:
                with self.assertRaises(AtlasError) as caught:
                    packages.install(self.env, self.client, self.source)
                error = caught.exception
                self.assertEqual(error.exit_code, 4)
                self.assertEqual(error.details["status"], "unknown_outcome")
                self.assertTrue(Path(error.details["incoming"]).is_file())
                actions = [call.args[0] for call in request.call_args_list]
                self.assertEqual(actions.count("guest-install"), 1)

    def test_install_acceptance_is_boolean_verified_not_just_completed(self):
        responses = [*self._connected(), {"operationID": self.operation}, self._operation("install", guestInstallerAccepted=1)]
        with patch.object(self.client, "request", side_effect=responses):
            with self.assertRaisesRegex(AtlasError, "acceptance is unverified"):
                packages.install(self.env, self.client, self.source)

    def test_already_connecting_waits_without_submitting_another_connect(self):
        connecting = {**self.ready, "authenticated": False, "authPhase": "connecting"}
        responses = [self.host, connecting, self.ready, self.host, {"operationID": self.operation},
                     self._operation("install", guestInstallerAccepted=True)]
        with patch.object(self.client, "request", side_effect=responses) as request:
            result = packages.install(self.env, self.client, self.source)
        self.assertEqual(result["status"], "completed")
        self.assertNotIn("guest-connect", [item.args[0] for item in request.call_args_list])

    def test_restart_during_authentication_refuses_to_send_install(self):
        responses = [self.host, self.ready, {**self.host, "generation": 82}]
        with patch.object(self.client, "request", side_effect=responses) as request:
            with self.assertRaisesRegex(AtlasError, "restarted"):
                packages.install(self.env, self.client, self.source)
        self.assertEqual([item.args[0] for item in request.call_args_list], ["status", "guest-status", "status"])

    def test_current_must_match_target(self):
        responses = [*self._connected(), {"operationID": self.operation}, self._operation(
            "watchface-select", guestSelectionVerified=True, targetInventory={"id": "987654321", "current": True})]
        with patch.object(self.client, "request", side_effect=responses):
            with self.assertRaisesRegex(AtlasError, "target watchface"):
                packages.select(self.client, self.target_id)

    def test_quickapp_removal_uses_verified_inventory_fingerprint(self):
        entry = {"id": "atlas.sample", "fingerprint": "abcd"}
        responses = [*self._connected(), {"operationID": self.operation}, self._operation("inventory",
            guestInventoryVerified=True, readOnly=True, inventoryKind="quickapp", inventory=[entry]),
            *self._connected(), {"operationID": self.operation}, self._operation("quickapp-uninstall",
                guestUninstallVerified=True, packageID=entry["id"], afterInventory=[])]
        with patch.object(self.client, "request", side_effect=responses) as request:
            result = packages.uninstall(self.client, entry["id"])
        self.assertEqual(result["status"], "completed")
        self.assertEqual(request.call_args_list[-2].args[1]["fingerprint"], entry["fingerprint"])


class InputTests(unittest.TestCase):
    def test_segmented_drag_and_percentage_bounds(self):
        client = MagicMock(geometry=(336, 480))
        batches = []

        def request(cmd, args=None, timeout=None):
            if cmd == "status":
                return {"generation": 10, "hostProcessRunning": True}
            batch = args["batch"]
            batches.append(batch)
            return {"completed": True, "releaseAccepted": True, "generation": 10, "sequence": batch["sequence"]}

        client.request.side_effect = request
        result = gestures.drag(client, 0, 0, 100, 100, pct=True, ms=3500)
        self.assertTrue(result["completed"])
        self.assertEqual(len(batches), 3)
        self.assertEqual(batches[-1]["events"][-1]["x"], 335)
        self.assertEqual(batches[-1]["events"][-1]["y"], 479)
        for batch in batches:
            self.assertLessEqual(len(batch["events"]), 32)
            self.assertLessEqual(batch["events"][-1]["timestampMs"], 1500)
            self.assertFalse(batch["events"][-1]["down"])

    def test_long_press_releases_when_hold_interrupted(self):
        client = MagicMock(geometry=(192, 490))
        state = {"generation": 12, "hostProcessRunning": True}
        client.request.side_effect = [state, {"accepted": True}, state, {"accepted": True}]
        with patch("atlas_sim.gestures.time.sleep", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                gestures.long_press(client, 10, 10, ms=1600)
        self.assertEqual(client.request.call_args.args[1], {"x": 10, "y": 10, "down": False})

    def test_negative_batch_receipt_is_not_success(self):
        client = MagicMock(geometry=(192, 490))
        client.request.side_effect = [{"generation": 12, "hostProcessRunning": True},
                                      {"completed": True, "releaseAccepted": False}]
        with self.assertRaises(AtlasError):
            gestures.tap(client, 0, 0)


class SnapshotParamsTests(unittest.TestCase):
    def test_snapshot_and_instance_parameters_use_exact_arguments(self):
        with fixture() as directory:
            sim = Simulator(environment(Path(directory).resolve()))
            item = sim.registry.create("band", "profile")
            with patch("atlas_sim.env.Environment.call", return_value={"ok": True}) as call:
                snapshots.snapshot(sim, "save", "band", "saved", force=True)
                self.assertEqual(call.call_args.args, ("instance-snapshot-save", "--instance-id", item["uuid"],
                                                       "--name", "saved", "--force"))
                params.parameters(sim, "band", key="boot.skipOOBE", value=False)
                self.assertEqual(json.loads(call.call_args.args[-1]), {"boot.skipOOBE": False})


class MatrixMcpTests(unittest.TestCase):
    def test_matrix_finishes_other_devices_and_reports_required_failure(self):
        with fixture() as directory:
            root = Path(directory).resolve()
            sim = Simulator(environment(root))
            rows = [{"model": model, "profile": "profile-" + model,
                     "steps": [{"action": "tap", "x": 1, "y": 1}]} for model in matrix.GEOMETRY]
            started = threading.Barrier(5)
            cleaned = set()
            lock = threading.Lock()

            def up(name, **_):
                row = sim.registry.instance(name)
                sim.registry.save_session({"alias": name, "phase": "running", "profile": row["profile"],
                                           "id": str(uuid.uuid4()), "instance_id": row["uuid"]})
                started.wait(timeout=2)
                return {"status": "started"}

            def do_action(_sim, name, *_args):
                if name.endswith("-n66"):
                    raise AtlasError("timeout", "Timed out", exit_code=3)
                return {"completed": True}

            def cleanup(_sim, name, *_args):
                with lock:
                    cleaned.add(name)
                return {"committed": True}

            sim.up = up
            with patch("atlas_sim.matrix.preflight", return_value={"devices": rows}), \
                 patch("atlas_sim.matrix._control", return_value={"hostProcessRunning": True}), \
                 patch.object(sim, "client"), patch("atlas_sim.vision.wait_frame", return_value={"status": "non_black"}), \
                 patch("atlas_sim.matrix._action", side_effect=do_action), patch("atlas_sim.matrix._cleanup", side_effect=cleanup):
                result = matrix.run(sim, root / "recipe", root / "out", jobs=5)
            self.assertFalse(result["ok"])
            self.assertEqual(len(cleaned), 5, result["devices"])
            self.assertEqual(len({row["instance_id"] for row in result["devices"]}), 5)
            self.assertEqual([row["model"] for row in result["devices"] if not row["ok"]], ["n66"])
            self.assertTrue((root / "out/report.md").is_file())
            self.assertTrue((root / "out/summary.json").is_file())

    def test_failed_preflight_creates_reports_without_launch(self):
        with fixture() as directory:
            root = Path(directory).resolve()
            sim = Simulator(environment(root))
            with patch.object(sim, "up") as up:
                result = matrix.run(sim, root / "absent.json", root / "out")
            up.assert_not_called()
            self.assertEqual(result["status"], "preflight_failed")
            self.assertTrue((root / "out/summary.json").exists())

    def test_mcp_framing_and_shared_failure(self):
        sim = MagicMock()
        sim.status.return_value = {"state": "running"}
        sim.registry.session.return_value = {"borrowed": True}
        commands = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "status"}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
             "params": {"name": "pkg_install", "arguments": {"source": "face.bin"}}},
        ]
        output = io.StringIO()
        with patch("atlas_sim.packages.install", side_effect=AtlasError("guest_outcome_unknown", "lost",
                   status="unknown_outcome")) as install:
            mcp_server.serve(sim, io.StringIO("\n".join(map(json.dumps, commands)) + "\n{bad\n"), output)
        replies = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual([item["id"] for item in replies], [1, 2, 3, 4, None])
        self.assertEqual(len(replies[1]["result"]["tools"]), 11)
        self.assertTrue(replies[3]["result"]["isError"])
        self.assertEqual(json.loads(replies[3]["result"]["content"][0]["text"])["status"], "unknown_outcome")
        install.assert_called_once()

    def test_mcp_screenshot_embeds_png_and_metadata(self):
        with fixture() as directory:
            file = Path(directory) / "frame.png"
            image = b"\x89PNG\r\n\x1a\n"
            file.write_bytes(image)
            sim = MagicMock()
            sim.registry.session.return_value = {"borrowed": True}
            with patch("atlas_sim.vision.capture", return_value={"path": str(file)}):
                reply = mcp_server.call_tool(sim, {"name": "screenshot", "arguments": {"output": str(file)}})
            self.assertEqual(base64.b64decode(reply["content"][0]["data"]), image)
            self.assertEqual(json.loads(reply["content"][1]["text"])["path"], str(file))
