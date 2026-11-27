"""Contracts consumed by the headless Agent CLI."""
import contextlib
import io
import json
import os
from pathlib import Path
import runpy
import socket
import sys
import tempfile
import unittest
import uuid
from unittest import mock

RUNTIME = Path(__file__).resolve().parents[1] / "Sources/AzkiSimulator/Runtime"
sys.path.insert(0, str(RUNTIME))

from azki_simulator import bridge, bundled_runtime, maintenance, minative, minative_isolation
from azki_simulator.instance_storage import InstanceStorage
from azki_simulator.minative_bridge import MinativeSessionBridge, create_minative_session
from azki_simulator.minative_launch import native_invocation
from azki_simulator.storage_maintenance import maintain, report

PROFILE = "q66@4.100.177"
MODEL = "miwear.watch.q66nfc"


class RuntimeFixture(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="ar-", dir=maintenance.TMP_ROOT)
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.library = self.base / "library"

    def plan(self, project):
        python = self.base / "python" / "bin" / "python3"
        python.parent.parent.joinpath("lib").mkdir(mode=0o700, parents=True, exist_ok=True)
        identity = {"project": str(project), "profile": {"id": PROFILE, "model": MODEL},
                    "qemu": {"path": str(self.base / "qemu")}, "mode": "generated", "prepared": {},
                    "python": {"invocation": str(python), "links": [], "executable": {"path": str(python)}}}
        return {"schema": minative.SCHEMA, "profileID": PROFILE, "width": 192, "height": 490,
                "identity": identity, "approvalDigest": minative._digest(identity),
                "spec": {"project": str(project), "python": str(python)}}


class BridgeContracts(RuntimeFixture):
    def test_call_exposes_all_new_commands_and_parses_bounded_timeout(self):
        main = runpy.run_path(str(RUNTIME / "azki-simulator.py"))["main"]
        names = ("guest-status", "guest-connect", "guest-install", "guest-operation", "guest-inventory",
                 "guest-select", "guest-uninstall", "device-button", "pmu-adc-get", "pmu-adc-set")
        request = mock.Mock(return_value={"ok": True})
        with mock.patch.dict(main.__globals__, {"request": request}), contextlib.redirect_stdout(io.StringIO()):
            for name in names:
                with self.subTest(name=name), mock.patch.object(sys, "argv", [
                    "azki-simulator.py", "call", str(self.base), name, "--timeout", "21.25",
                ]):
                    self.assertEqual(main(), 0)
                    request.assert_called_with(self.base, name, {}, timeout=21.25)
            for timeout in ("0", "-1", "360.01", "nan", "inf"):
                with mock.patch.object(sys, "argv", [
                    "azki-simulator.py", "call", str(self.base), "status", "--timeout", timeout,
                ]), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                    main()

    def test_request_applies_the_effective_response_deadline(self):
        root = self.base / "session"
        bridge.create_session(root)
        cases = [("start", {}, None, 20), ("stop", {}, None, 20), ("status", {}, None, 10),
                 ("guest-connect", {}, None, 10), ("guest-connect", {"connectionTimeoutSeconds": 300}, None, 315),
                 ("guest-install", {"connectionTimeoutSeconds": 18}, None, 33),
                 ("guest-install", {"connectionTimeoutSeconds": 300}, 2.75, 2.75),
                 ("status", {"connectionTimeoutSeconds": 100}, None, 10)]
        with mock.patch.object(bridge.socket, "socket") as connection, mock.patch.object(
            bridge, "receive_line", return_value=b'{"ok":true}\n'
        ) as receive:
            for command, arguments, timeout, seconds in cases:
                with self.subTest(command=command, timeout=timeout):
                    self.assertEqual(bridge.request(root, command, arguments, timeout), {"ok": True})
                    receive.assert_called_with(connection.return_value.__enter__.return_value, seconds=seconds)

    def test_status_reports_only_a_verified_direct_run_directory(self):
        root = self.base / "session"
        create_minative_session(root, self.plan(self.base / "project"))
        session = MinativeSessionBridge(root)
        self.assertIsNone(session.status()["runRoot"])
        run = root / "m-123456789abc"
        session.run_root = run
        foreign = self.base / "foreign"
        foreign.mkdir(mode=0o700)
        run.symlink_to(foreign, target_is_directory=True)
        self.assertIsNone(session.status()["runRoot"])
        run.unlink()
        run.mkdir(mode=0o755)
        run.chmod(0o755)
        self.assertIsNone(session.status()["runRoot"])
        run.chmod(0o700)
        self.assertEqual(session.status()["runRoot"], str(run))
        session.run_root = foreign
        self.assertIsNone(session.status()["runRoot"])

    def test_status_ignores_historical_runs_without_a_generation_binding(self):
        root = self.base / "session"
        create_minative_session(root, self.plan(self.base / "project"))
        session = MinativeSessionBridge(root)
        current, historical = (root / "m-123456789abc", root / "m-987654321abc")
        current.mkdir(mode=0o700)
        self.assertIsNone(session.status()["runRoot"])
        historical.mkdir(mode=0o700)
        os.utime(current, (1_000, 1_000))
        os.utime(historical, (2_000, 2_000))
        self.assertIsNone(session.status()["runRoot"])

        session.run_root = current
        self.assertEqual(session.status()["runRoot"], str(current))
        current.rmdir()
        self.assertIsNone(session.status()["runRoot"])
        self.assertIsNone(MinativeSessionBridge(root).status()["runRoot"])


class ShortContainerContracts(RuntimeFixture):
    def container(self, *, library=None, identifier=None):
        root = self.base / ("atl-" + uuid.uuid4().hex[:12])
        root.mkdir(mode=0o700)
        bridge.atomic_json(root / maintenance.ATL_OWNER,
                           {"libraryRoot": str(library or self.library), "instanceID": identifier})
        return root

    def test_pattern_and_encoded_path_boundary(self):
        for name in ("atl-abcdef", "atl-0123456789abcdef"):
            self.assertIsNotNone(maintenance.ATL_CONTAINER.fullmatch(name))
        for name in ("atl-abcde", "atl-0123456789abcdef0", "atl-ABCDEF", "xatl-123456"):
            self.assertIsNone(maintenance.ATL_CONTAINER.fullmatch(name))
        suffix = "/session/m-000000000000/tmp/q66-qmp-00000000/peer/hci.sock"
        padding = 103 - len(os.fsencode("/private/tmp/" + suffix))
        name = "中" + "a" * (padding - len(os.fsencode("中")))
        root = Path("/private/tmp") / name
        self.assertEqual(len(os.fsencode(str(root) + suffix)), 103)
        maintenance.validate_container_socket_paths(root)
        with self.assertRaisesRegex(ValueError, "103 bytes"):
            maintenance.validate_container_socket_paths(root.with_name(name + "a"))

    def test_release_requires_the_owning_library_and_exclusive_lease(self):
        # Patch the managed parent so fixtures stay inside the test scratch tree.
        root = self.container()
        with mock.patch.object(maintenance, "TMP_ROOT", self.base):
            with self.assertRaisesRegex(ValueError, "different-atlas-owner"):
                maintenance.release_session(self.base / "other-library", root)
            with maintenance.session_lease(root):
                with self.assertRaisesRegex(ValueError, "running"):
                    maintenance.release_session(self.library, root)
            self.assertTrue(maintenance.release_session(self.library, root)["ok"])
        self.assertFalse(root.exists())

    def test_scoped_maintenance_only_releases_owned_short_containers(self):
        identifier = str(uuid.uuid4())
        instance = self.library / "instances" / identifier
        instance.mkdir(mode=0o700, parents=True)
        InstanceStorage.create(instance / "storage", MODEL).close()
        own = self.container(identifier=identifier)
        other_instance = self.container(identifier=str(uuid.uuid4()))
        other_library = self.container(library=self.base / "other-library", identifier=identifier)
        legacy = self.base / "azki-b-old"
        legacy.mkdir(mode=0o700)
        for root in (own, other_instance, other_library):
            session = root / "session"
            session.mkdir(mode=0o700)
            (session / "instance-data").mkdir(mode=0o700)
            (session / "instance-data/image").write_bytes(b"abc")
            binding = json.loads((root / maintenance.ATL_OWNER).read_bytes())
            bridge.atomic_json(session / "instance-storage.json", {
                **binding, "sessionRoot": str(session), "transactionID": "test",
            })
            bridge.atomic_json(session / "instance-storage-result.json", {
                "ok": True, "instanceID": binding["instanceID"], "transactionID": "test",
            })
        storage = report(self.library, tmp_root=self.base)
        self.assertEqual([item["path"] for item in storage["instances"][0]["sessions"]], [str(own)])
        result = maintain(self.library, instance_id=identifier, tmp_root=self.base)
        self.assertEqual(result["sessionsRemoved"], [str(own)])
        self.assertFalse(own.exists())
        self.assertTrue(all(path.is_dir() for path in (other_instance, other_library, legacy)))


class GDBContracts(RuntimeFixture):
    def prepared(self, *, reserved=False, **options):
        catalog = mock.Mock(hardware_models={MODEL}, bundle_root=self.base / "Firmware",
                            profiles={PROFILE: {"recipe": {}, "storageMode": "generated", "storageKind": "yaffs"}})
        catalog.imported_id.return_value = True
        catalog.resolve_generic.return_value = {"recipe": {"model": MODEL}, "assets": {"ap": {"path": "/ap",
            "bytes": 1, "sha256": "a" * 64}}, "catalogSHA256": "", "storageKind": "yaffs",
            "item": {"displayName": "Fixture watch"}}
        engine = {"root": self.base / "Engine", "sha256": "", "files": {},
                  "manifest": {"profile": "local", "entrypoints": {"python": "python", "bootstrap": "bootstrap.py"}}}
        root = self.base / ("atl-" + uuid.uuid4().hex[:6])
        if reserved:
            root.mkdir(mode=0o700)
            info = root.stat()
            nonce = uuid.uuid4().hex
            bridge.atomic_json(root / ".reservation.json",
                               {"version": 1, "nonce": nonce, "device": info.st_dev, "inode": info.st_ino})
            options["reservation_nonce"] = nonce
        plan = self.plan(root / "prepared/project")
        with mock.patch.object(bundled_runtime, "_manifest", return_value=engine), mock.patch.object(
            bundled_runtime, "FirmwareCatalog", return_value=catalog
        ), mock.patch.object(bundled_runtime, "inspect_backend", return_value=plan), mock.patch.object(
            bundled_runtime, "_materialize", side_effect=lambda _, prepared: (
                prepared / "project/profiles").mkdir(mode=0o700, parents=True)
        ):
            result = bundled_runtime.prepare_profile(engine["root"], self.library, PROFILE, root, **options)
        self.assertEqual(maintenance.atlas_owner(root), {"libraryRoot": str(self.library), "instanceID": None})
        return result, json.loads((root / "session/backend-plan.json").read_bytes())

    def test_preparation_pins_config_in_plan_and_descriptor(self):
        result, plan = self.prepared(reserved=True, gdb=True, gdb_port=24000, gdb_wait=True)
        root = Path(result["directory"])
        config = {"port": 24000, "waitForAttach": True}
        self.assertEqual(result["debugger"], config)
        self.assertEqual(json.loads((root / "session.json").read_bytes())["debugger"], config)
        self.assertEqual(plan["identity"]["debugger"], config)
        self.assertEqual(result["approvalDigest"], minative._digest(plan["identity"]))
        adapter = minative.MinativeAdapter(plan, root)
        self.assertEqual(adapter.launch_spec()["command"][-3:], ["--gdb", "24000", "--gdb-wait"])
        plan["identity"]["debugger"]["port"] = 24001
        with self.assertRaisesRegex(ValueError, "approved identity"):
            minative.revalidate_plan(plan)

    def test_gdb_is_opt_in_and_sandbox_grants_only_loopback_tcp_listener(self):
        result, plan = self.prepared()
        plain = minative.MinativeAdapter(plan, Path(result["directory"]))
        result, plan = self.prepared(gdb=True)
        debug = minative.MinativeAdapter(plan, Path(result["directory"]))
        self.assertNotIn("--gdb", plain.launch_spec()["command"])
        self.assertEqual(debug.launch_spec()["command"][-2:], ["--gdb", "0"])
        self.assertNotIn("debugger", plain.plan["identity"])
        for adapter, expected in ((plain, False), (debug, True)):
            policy = Path(minative_isolation.execution_prefix(adapter)[-1]).read_text()
            self.assertIn("network-outbound (local unix-socket", policy)
            self.assertEqual('(allow network-bind network-inbound (local tcp "localhost:*"))' in policy, expected)
            self.assertNotIn('network-outbound (local tcp', policy)

    def test_status_reads_the_allocated_port_from_runner_control(self):
        result, plan = self.prepared(gdb=True, gdb_wait=True)
        session = MinativeSessionBridge(Path(result["directory"]))
        adapter = minative.MinativeAdapter(plan, session.root)
        session.adapter, session.run_root = adapter, adapter.run_root
        adapter._state = "starting"
        self.assertIsNone(session.status()["debugger"])
        adapter.process = mock.Mock(pid=os.getpgrp(), returncode=None)
        adapter.process.poll.return_value = None
        run = adapter.run_root
        socket_dir = run / "tmp/q66-qmp-test"
        for folder in (run, socket_dir.parent, socket_dir):
            folder.mkdir(mode=0o700)
        paths = [socket_dir / name for name in ("qmp.sock", "input.sock")]
        for path in paths:
            listener = socket.socket(socket.AF_UNIX)
            self.addCleanup(listener.close)
            listener.bind(str(path))
            os.chmod(path, 0o600)
        frame = run / "lcd-frame.raw"
        frame.touch()
        bridge.atomic_json(run / "identity.json", {"profile_id": PROFILE})
        bridge.atomic_json(run / "board.json", {"profile_id": PROFILE})
        endpoint = {"host": "127.0.0.1", "port": 24123, "waitForAttach": True}
        record = {"qmp": str(paths[0]), "input_socket": str(paths[1]), "pid": os.getpid(),
                  "framebuffer": str(frame), "gdb": endpoint}
        bridge.atomic_json(run / "control.json", record)
        adapter._control = adapter._read_control()
        self.assertEqual(session.status()["debugger"], endpoint)
        self.assertEqual(session.status()["runRoot"], str(run))
        for config in ({"port": 24000, "waitForAttach": True}, {"port": 0, "waitForAttach": False}, None):
            adapter.debugger = config
            with self.assertRaisesRegex(ValueError, "debugger endpoint"):
                adapter._read_control()

    def test_invalid_or_xring_gdb_is_rejected_before_preparation(self):
        for profile, options, message in (
            (PROFILE, {"gdb_wait": True}, "同时启用 --gdb"),
            (PROFILE, {"gdb_port": 1}, "同时启用 --gdb"),
            (PROFILE, {"gdb": True, "gdb_port": -1}, "65535"),
            (PROFILE, {"gdb": True, "gdb_port": 65536}, "65535"),
            ("azki-marconi-probe", {"gdb": True}, "XRing"),
            ("miwear.watch.o62m", {"gdb": True}, "XRing"),
            ("miwear.watch.o62m@1.0", {"gdb": True}, "XRing"),
        ):
            root = self.base / "not-created"
            with mock.patch.object(bundled_runtime, "_manifest") as read_engine, self.assertRaisesRegex(ValueError, message):
                bundled_runtime.prepare_profile(self.base / "Engine", self.library, profile, root,
                                                instance_id=str(uuid.uuid4()), **options)
            read_engine.assert_not_called()
            self.assertFalse(root.exists())
            self.assertFalse(self.library.exists())

    def test_native_launcher_uses_the_same_runner_flags(self):
        run = self.base / "session/m-123456789abc"
        args = ["--native", "0", str(run / "runner-process.json"), "42", str(self.base / "Engine"),
                str(self.base / "prepared/project"), PROFILE, str(run), "--gdb", "65535", "--gdb-wait"]
        self.assertEqual(native_invocation(args)[-1][-3:], ["--gdb", "65535", "--gdb-wait"])
        args[6] = "azki-marconi-probe"
        with self.assertRaisesRegex(ValueError, "XRing"):
            native_invocation(args)
