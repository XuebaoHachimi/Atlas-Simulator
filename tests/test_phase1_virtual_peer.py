import binascii
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr
import errno
import io
import json
import os
from pathlib import Path
import selectors
import socket
import stat
import struct
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine/project"))
sys.path.insert(0, str(ROOT / "Sources/AzkiSimulator/Runtime"))

import multi_device
from azki_simulator import virtual_packages as runtime_packages
from azki_simulator import virtual_peer as runtime_peer
from azki_simulator import instance_storage
from backend.src import instance_data, runner
from backend.src.virtual_peer import state, wire
from backend.src.virtual_peer.business_session import BusinessChannel
from backend.src.virtual_peer.external import PackageBridge
from backend.src.virtual_peer.installer import Package
from backend.src.virtual_peer.production_client import GuestOperations
from backend.src.virtual_peer.service import PeerService, request
from backend.src.virtual_peer.session_api import SessionEvent, SessionStatus
from backend.src.virtual_peer.virtual_packages import save_quickapp_readback

PROFILE = "miwear.watch.n67cn@3.1.175@a8274e4cb29c"
AP = "4f43b325addd6d9e6e7c7e2a4d00ffe3f23d5fb1560d8fe503544002ac1f516b"
NAME = "com.example.installed"
OTHER = "com.hachimi.atlas.hub"
FINGERPRINT = bytes.fromhex("012345abcdef")


class GuestAPI:
    def __init__(self):
        self.generation = 3
        self.session = uuid.uuid4().hex
        self.events = []
        self.sent = []

    def status(self):
        return SessionStatus(self.session, self.generation, True, True, 1024, "guest")

    def poll(self):
        events, self.events = self.events, []
        return events

    def submit(self, channel, opcode, payload, *, expected_generation):
        if expected_generation != self.generation:
            raise ValueError("wrong generation")
        self.sent.append((channel, opcode, payload))
        return f"{self.generation}:{len(self.sent)}"

    def is_queued(self, request_id):
        return False

    def receive(self, payload):
        self.events.append(SessionEvent(self.session, self.generation, "business_message", 1, 2, payload))

    def ack(self, request_id):
        self.events.append(SessionEvent(self.session, self.generation, "transport_ack", request_id=request_id))


def inventory(*entries):
    items = b"".join(wire.blob(1, wire.blob(1, name) + wire.blob(2, fingerprint) + wire.integer(3, version))
                     for name, version, fingerprint in entries)
    return wire.envelope(20, 0, 22, wire.blob(1, items))


def n67_ap_fixture(source):
    catalog = json.loads((ROOT / "engine/catalog.json").read_text())
    recipe = next(item["recipe"] for item in catalog["profiles"] if item["id"] == PROFILE)
    ap = bytearray(recipe["ap"]["size"])
    for offset, name, start, count in ((0x55a7c8, b"nand_data", 57600, 73472),
                                       (0x567c28, b"flash_config", 992, 32)):
        ap[offset:offset+len(name)] = name
        struct.pack_into("<3I", ap, offset+104, start, count, 0)
    for offset in (0x49bdb4, 0x49bea0, 0x49bf78):
        struct.pack_into("<I", ap, offset, 0x287fe000)
    recipe["ap_path"] = str(source)
    source.write_bytes(ap)
    return recipe, ap


class Phase1VolumeTests(unittest.TestCase):
    def test_direct_board_profile_rejects_same_length_wrong_ap_before_nor_access(self):
        descriptor = dict(profileID=PROFILE, apSHA256=AP, apBytes=8, apOffset=0xc0000,
                          flashBytes=0x800000, offset=0x7fc000, bytes=0x8000,
                          factoryOffset=0x7fe000, configOffset=0x7c000, configBytes=0x4000)
        geometry = {"ap-offset": 0xc0000, "reset-sp": 0, "flash-bytes": 0x800000, "factory-offset": 0x7fe000,
                    "nv-offset": 0x7fc000, "nand-data-offset": 0, "config-offset": 0x7c000, "config-bytes": 0x4000}
        nand = {"dataImage": "/unused/nand-data.bin"}
        board = dict(chip="best1503", profile_id=PROFILE, ap_sha256=AP, geometry=geometry,
                     nor_geometry=descriptor, factory_bytes=0x2000, instance_storage=nand)
        virtual_state = {"profileID": PROFILE, "apSHA256": AP}
        self.assertEqual(instance_data.validate_nor_geometry(board, ap_sha256=AP, ap_bytes=8), descriptor)
        runner.validate_virtual_guest_identity(virtual_state, board, AP, None)
        for key in ("state", "board"):
            with self.subTest(identity=key), self.assertRaisesRegex(ValueError, "original AP SHA-256"):
                runner.validate_virtual_guest_identity(
                    {**virtual_state, "apSHA256": "1" * 64} if key == "state" else virtual_state,
                    {**board, "ap_sha256": "1" * 64} if key == "board" else board, AP, None)
        with self.assertRaisesRegex(ValueError, "requires the original AP SHA-256"):
            instance_data.validate_instance_nor("/unused/nor-config.bin", "1" * 64, False, board, nand)
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            firmware, profile = root / "ap.bin", root / "board.json"
            firmware.write_bytes(b"wrong AP")
            profile.write_text(json.dumps(board))
            argv = ["runner", "--firmware", str(firmware), "--board-profile", str(profile),
                    "--resource", "unused", "--instance-data-image", "unused", "--instance-nor-image", "unused",
                    "--instance-nor-sha256", "1" * 64]
            with patch.object(sys, "argv", argv), patch.object(runner, "validate_instance_images", return_value=nand), \
                    patch.object(instance_data, "_private_image") as open_image, \
                    patch.object(runner.subprocess, "Popen") as launch, redirect_stderr(io.StringIO()) as errors:
                with self.assertRaises(SystemExit) as rejected:
                    runner.main()
                self.assertEqual(rejected.exception.code, 2)
                self.assertIn("NOR descriptor differs from the original AP SHA-256", errors.getvalue())
                open_image.assert_not_called()
                launch.assert_not_called()

    def test_post_clone_hash_restarts_from_zero_when_metadata_changes(self):
        with tempfile.TemporaryDirectory() as folder:
            image = Path(folder).resolve() / "working.bin"
            image.write_bytes(b"stable contents")
            image.chmod(0o600)
            digest = instance_storage._initial_pin(image)
            fixed = image.stat()
            changed = SimpleNamespace(st_ino=fixed.st_ino, st_size=fixed.st_size,
                                      st_mtime_ns=fixed.st_mtime_ns, st_ctime_ns=fixed.st_ctime_ns + 1)
            def open_image(*_args, **_kwargs):
                return os.open(image, os.O_RDONLY), fixed
            with patch.object(instance_storage, "_open_file", side_effect=open_image) as opened, \
                    patch.object(instance_storage.os, "fstat", side_effect=[changed, fixed]):
                self.assertEqual(instance_storage._initial_pin(image, attempts=2), digest)
                self.assertEqual(opened.call_count, 2)

    def test_n67_175_split_nor_layout_uses_measured_ap_records_and_literals(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "ap"
            recipe, ap = n67_ap_fixture(source)
            with patch("multi_device.hashlib.sha256") as sha:
                sha.return_value.hexdigest.return_value = AP
                board = multi_device.board_profile(recipe, 117964800, "yaffs")
                declared = json.loads((ROOT / "engine/capabilities.json").read_text())
                self.assertEqual(board["nor_geometry"],
                                 dict(profileID=PROFILE, **declared["norPersistence"]["profiles"][PROFILE]))
                self.assertEqual((board["geometry"]["nv-offset"], board["geometry"]["factory-offset"],
                                  board["geometry"]["config-offset"], board["geometry"]["config-bytes"]),
                                 (0x7fc000, 0x7fe000, 0x7c000, 0x4000))
                struct.pack_into("<I", ap, 0x49bf78, 0x287fc000)
                source.write_bytes(ap)
                with self.assertRaisesRegex(ValueError, "measured NOR"):
                    multi_device.board_profile(recipe, 117964800, "yaffs")

    def test_n67_import_id_requires_exact_ap_and_measured_partition_evidence(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "ap"
            recipe, ap = n67_ap_fixture(source)
            imported = {**recipe, "id": "miwear.watch.n67cn@0@123456789abc"}
            with patch("multi_device.hashlib.sha256") as sha:
                sha.return_value.hexdigest.return_value = AP
                fixed = multi_device.board_profile(recipe, 117964800, "yaffs")
                board = multi_device.board_profile(imported, 117964800, "yaffs")
                self.assertEqual(board["nor_geometry"], {**fixed["nor_geometry"], "profileID": imported["id"]})
                for profile in (recipe, imported):
                    sha.return_value.hexdigest.return_value = "1" * 64
                    with self.assertRaisesRegex(ValueError, "measured NOR"):
                        multi_device.board_profile(profile, 117964800, "yaffs")
                sha.return_value.hexdigest.return_value = AP
                struct.pack_into("<I", ap, 0x49bdb4, 0x287fc000)
                source.write_bytes(ap)
                with self.assertRaisesRegex(ValueError, "measured NOR"):
                    multi_device.board_profile(imported, 117964800, "yaffs")
            with self.assertRaisesRegex(ValueError, "original AP SHA-256"):
                instance_data.validate_nor_geometry(board, ap_sha256="1" * 64, ap_bytes=len(ap))

    def test_direct_runner_passes_pinned_ap_bytes_to_qemu_when_input_is_replaced(self):
        self.check_direct_runner_pins_boot_ap(instance_nor=True)

    def test_direct_runner_without_nor_passes_pinned_ap_bytes_when_input_is_replaced(self):
        self.check_direct_runner_pins_boot_ap(instance_nor=False)

    def check_direct_runner_pins_boot_ap(self, *, instance_nor):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            original = b"verified AP"
            firmware, profile, qemu, resource = (root / name for name in ("ap.bin", "board.json", "qemu", "resource"))
            firmware.write_bytes(original)
            qemu.touch(); resource.touch()
            nor = root / "nor-config.bin"
            nor.write_bytes(bytes(0x8000))
            nor.chmod(0o600)
            geometry = {"ap-offset": 0xc0000, "reset-sp": 0, "flash-bytes": 0x800000, "factory-offset": 0x7fe000,
                        "nv-offset": 0x7fc000, "nand-data-offset": 0, "config-offset": 0x7c000, "config-bytes": 0x4000}
            descriptor = dict(profileID=PROFILE, apSHA256=AP, apBytes=len(original), apOffset=0xc0000,
                              flashBytes=0x800000, offset=0x7fc000, bytes=0x8000, factoryOffset=0x7fe000,
                              configOffset=0x7c000, configBytes=0x4000)
            nand = {"dataImage": str(root / "nand-data.bin"), "spareImage": str(root / "nand-spare.bin")}
            board = dict(chip="best1503", profile_id=PROFILE, ap_sha256=AP, geometry=geometry,
                         nor_geometry=descriptor, factory_bytes=0x2000)
            argv = ["runner", "--firmware", str(firmware), "--board-profile", str(profile), "--qemu", str(qemu),
                    "--resource", str(resource), "--log-dir", str(root / "logs")]
            if instance_nor:
                board["instance_storage"] = nand
                board["instance_nor"] = instance_data.validate_instance_nor(nor, "1" * 64, False, board, nand,
                                                                           ap_sha256=AP, ap_bytes=len(original))
                argv += ["--instance-data-image", "unused", "--instance-nor-image", str(nor),
                         "--instance-nor-sha256", "1" * 64]
            profile.write_text(json.dumps(board))
            def replace_input(*_args):
                replacement = root / "replacement"
                replacement.write_bytes(b"differentAP")
                replacement.replace(firmware)
                return "none"
            def capture_launch(command, **_kwargs):
                kernel = Path(command[command.index("-kernel") + 1])
                self.assertNotEqual(kernel, firmware)
                self.assertEqual(kernel.read_bytes(), original)
                self.assertEqual(stat.S_IMODE(kernel.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(kernel.parent.stat().st_mode), 0o700)
                raise RuntimeError("captured launch")
            with patch.object(sys, "argv", argv), patch.object(runner, "validate_instance_images", return_value=nand), \
                    patch.object(runner, "hashlib") as hashing, patch.object(runner.resource, "setrlimit"), \
                    patch.object(runner, "qemu_display_backend", side_effect=replace_input), \
                    patch.object(runner.subprocess, "Popen", side_effect=capture_launch) as launch:
                hashing.sha256.return_value.hexdigest.return_value = AP
                with self.assertRaisesRegex(RuntimeError, "captured launch"):
                    runner.main()
                hashing.sha256.assert_called_once_with(original)
                launch.assert_called_once()
                self.assertEqual(firmware.read_bytes(), b"differentAP")

    @unittest.skipUnless(sys.platform == "darwin", "synthetic P-256 uses macOS Security")
    def test_exact_ap_journal_has_crc_protected_identity_and_erased_following_slots(self):
        private = state.create_state(str(uuid.uuid4()), profile_id=PROFILE, ap_sha256=AP)
        image = state.config_image(private)
        self.assertEqual(len(image), 0x4000)
        self.assertEqual(image[1024:], b"\xff" * (0x4000-1024))
        self.assertEqual(image[0x39:0x45], private["identity"]["address"].replace(":", "").encode())
        self.assertEqual(image[0xc1:0xce], private["identity"]["did"].encode())
        self.assertEqual(image[0xd2:0xe2], state.psk_bytes(private))
        self.assertEqual(struct.unpack_from("<H", image, 0xfe)[0], binascii.crc_hqx(image[0xc0:0xfe], 0))
        self.assertEqual(image[0x3fe], binascii.crc_hqx(image[:0x3fe], 0) & 255)
        with self.assertRaisesRegex(ValueError, "exact AP"):
            state.descriptor_for(PROFILE, "0" * 64)


class QuickappBridgeTests(unittest.TestCase):
    def begin_install(self, api, folder, save=None):
        instance = str(uuid.uuid4())
        ops = GuestOperations(api, instance_id=instance, profile_id=PROFILE,
                              save_readback=save or (lambda instance, receipt: save_quickapp_readback(folder, instance, receipt)))
        operation = ops.start_install(Package("quickapp", NAME, 17, b"fixture", PROFILE),
                                      expected_session_id=api.session, expected_generation=api.generation)
        ops.client.state = "wait_terminal"
        api.receive(wire.envelope(20, 2, 22, wire.blob(4, wire.integer(1, 0) + wire.blob(2, NAME))))
        ops.tick()
        self.assertEqual(ops.operation_status(operation)["state"], "running")
        self.assertEqual(api.sent[-1], (1, 2, wire.inventory_request("quickapp")))
        return ops, instance, operation

    def test_quickapp_terminal_needs_exact_version_and_nonempty_actual_fingerprint(self):
        for entries in (((OTHER, 17, FINGERPRINT),), ((NAME, 18, FINGERPRINT),),
                        ((NAME, 17, b""), (OTHER, 17, FINGERPRINT))):
            with self.subTest(entries=entries), tempfile.TemporaryDirectory() as folder:
                api = GuestAPI()
                ops, _, operation = self.begin_install(api, folder)
                api.receive(inventory(*entries))
                ops.tick()
                self.assertEqual(ops.operation_status(operation)["state"], "failed")
                self.assertEqual(list(Path(folder).iterdir()), [])

    def test_receipt_is_saved_before_exclusive_package_handoff_and_routes_both_ways(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(os.path.realpath(folder))
            api = GuestAPI()
            ops, instance, operation = self.begin_install(api, folder)
            service = PeerService.__new__(PeerService)
            service.run = folder
            service.external, service.connection, service.operations = None, object(), ops
            service.central = MagicMock(api=api)
            opening = {"command": "external-open", "packageName": NAME, "installOperationID": operation}
            with self.assertRaisesRegex(ValueError, "owns the connection"):
                service._dispatch_external(opening)
            api.receive(inventory((OTHER, 4, b"other"), (NAME, 17, FINGERPRINT)))
            ops.tick()
            result = ops.operation_status(operation)
            self.assertTrue(ops.status()["quickappGuestAcceptance"])
            proof = result["receipt"]["readbackReceipt"]
            runtime_packages.verify_quickapp_readback(folder, result, profile_id=PROFILE, instance_id=instance)
            self.assertEqual((proof["package_name"], proof["version_code"], proof["actual_fingerprint"]),
                             (NAME, 17, FINGERPRINT.hex()))
            corrupt = folder / proof["file"]
            original = corrupt.read_bytes()
            corrupt.write_bytes(original + b" ")
            with self.assertRaises(runtime_packages.PackageError):
                runtime_packages.verify_quickapp_readback(folder, result, profile_id=PROFILE, instance_id=instance)
            with self.assertRaisesRegex(ValueError, "changed before handoff"):
                service._dispatch_external(opening)
            corrupt.write_bytes(original)
            opened = service._dispatch_external(opening)
            bridge = service.external
            self.assertIsInstance(bridge, PackageBridge)
            self.assertEqual(opened["generation"], api.generation)
            self.assertEqual(opened["maxPayloadBytes"], 768)
            ready = api.sent[-1][2]
            kind, fields = wire.route(ready)
            self.assertEqual(kind, (20, 7))
            phone_status = fields.message(22).message(8)
            self.assertEqual(phone_status.number(2), 1)
            self.assertEqual((phone_status.message(1).text(1), phone_status.message(1).data(2)),
                             (NAME, FINGERPRINT))
            with self.assertRaisesRegex(ValueError, "owns guest connection"):
                service._dispatch({"command": "inventory"})
            route = {"bridgeID": opened["bridgeID"], "packageName": NAME, "generation": api.generation}
            def call(command, **fields):
                arguments = runtime_peer.validate_arguments(command, {**route, **fields})
                return service._dispatch_external(request(json.dumps(arguments).encode()))
            api.ack(f"{api.generation}:{len(api.sent)}")
            before_queries = len(api.sent)
            for package, fp in ((OTHER, FINGERPRINT), (NAME, b""), (NAME, b"other"), (NAME, FINGERPRINT)):
                query = wire.blob(1, package) + wire.blob(2, fp)
                api.receive(wire.envelope(20, 6, 22, wire.blob(5, query)))
            bridge.tick()
            self.assertEqual(api.sent[before_queries:], [(1, 2, ready)])
            self.assertIsNone(call("external-interconnect-poll")["event"])
            with self.assertRaisesRegex(ValueError, "Stale or foreign"):
                call("external-interconnect-send", packageName=OTHER, value=b"irrelevant".hex())
            sent = call("external-interconnect-send", value=b"request".hex())
            _, fields = wire.route(api.sent[-1][2])
            message = fields.message(22).message(9)
            self.assertEqual((message.message(1).text(1), message.message(1).data(2), message.data(2)),
                             (NAME, FINGERPRINT, b"request"))
            api.ack(sent["operationID"])
            for package, fp in ((OTHER, b""), (NAME, b"other"), (NAME, FINGERPRINT)):
                envelope = wire.blob(1, wire.blob(1, package) + wire.blob(2, fp)) + wire.blob(2, b"reply")
                api.receive(wire.envelope(20, 9, 22, wire.blob(9, envelope)))
            bridge.tick()
            self.assertEqual(call("external-interconnect-poll")["event"]["operationID"], sent["operationID"])
            self.assertEqual(call("external-interconnect-poll")["event"], {"kind": "message", "value": b"reply".hex()})
            self.assertIsNone(call("external-interconnect-poll")["event"])
            api.generation += 1
            bridge.tick()
            with self.assertRaisesRegex(ValueError, "generation changed"):
                call("external-interconnect-poll")

    def test_uninstall_without_terminal_retries_inventory_after_correlated_ack(self):
        api = GuestAPI()
        clock = MagicMock(return_value=0.0)
        ops = GuestOperations(api, instance_id=str(uuid.uuid4()), profile_id=PROFILE, clock=clock)
        operation = ops.start_uninstall(NAME, FINGERPRINT.hex(), expected_session_id=api.session,
                                        expected_generation=api.generation, timeout=5)
        uninstall = (1, 2, wire.uninstall_request(NAME, FINGERPRINT))
        readback = (1, 2, wire.inventory_request("quickapp"))
        api.ack("unrelated")
        api.receive(inventory())
        clock.return_value = .5
        ops.tick()
        self.assertEqual(api.sent, [uninstall])
        api.ack(f"{api.generation}:1")
        ops.tick()
        clock.return_value = .75
        ops.tick()
        self.assertEqual(api.sent, [uninstall, readback])
        api.receive(inventory((NAME, 17, FINGERPRINT)))
        ops.tick()
        self.assertEqual(ops.operation_status(operation)["state"], "running")
        clock.return_value = 1.75
        ops.tick()
        self.assertEqual(api.sent, [uninstall, readback, readback])
        api.receive(inventory((OTHER, 5, b"other")))
        ops.tick()
        complete = ops.operation_status(operation)
        self.assertEqual(complete["phase"], "uninstall-inventory-confirmed")
        self.assertTrue(complete["receipt"]["guestUninstallVerified"])
        self.assertFalse(complete["receipt"]["installerTerminalObserved"])
        self.assertEqual(complete["receipt"]["inventoryReadbacks"], 2)

    def test_uninstall_terminal_still_requires_inventory_confirming_absence(self):
        api = GuestAPI()
        clock = MagicMock(return_value=0.0)
        ops = GuestOperations(api, instance_id=str(uuid.uuid4()), profile_id=PROFILE, clock=clock)
        operation = ops.start_uninstall(NAME, FINGERPRINT.hex(), expected_session_id=api.session,
                                        expected_generation=api.generation, timeout=5)
        api.receive(wire.envelope(20, 3, 22, wire.blob(5, wire.blob(1, OTHER))))
        ops.tick()
        self.assertEqual(len(api.sent), 1)
        api.receive(wire.envelope(20, 3, 22, wire.blob(5, wire.blob(1, NAME))))
        api.ack(f"{api.generation}:1")
        ops.tick()
        self.assertEqual(api.sent[-1], (1, 2, wire.inventory_request("quickapp")))
        self.assertEqual(ops.operation_status(operation)["state"], "running")
        api.receive(inventory((NAME, 17, FINGERPRINT)))
        ops.tick()
        clock.return_value = 5
        ops.tick()
        fail = ops.operation_status(operation)
        self.assertEqual(fail["state"], "failed")
        self.assertIn("remains in guest inventory", fail["error"])

    def test_native_runtime_verifies_install_file_only_for_quickapp_install(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as folder:
            root = Path(folder).resolve()
            endpoint = root / "peer.sock"
            instance = str(uuid.uuid4())
            arguments = dict(expected_session_id="fixture", expected_generation=3, operationID=str(uuid.uuid4()))
            control = {"input_socket": str(root / "input.sock"), "virtual_peer": {
                "schema": 1, "automaticConnect": False, "transport": "local-virtual-hci", "socket": str(endpoint)}}
            adapter = SimpleNamespace(_stop_requested=False, _lock=threading.RLock(), _control=control,
                                      _read_control=lambda: control, _runner_pid=os.getpid,
                                      process=SimpleNamespace(poll=lambda: None), run=root, root=root,
                                      plan={"profileID": PROFILE, "identity": {"instanceStorage": {"instanceID": instance}}})
            with socket.socket(socket.AF_UNIX) as endpoint_file:
                endpoint_file.bind(str(endpoint))
                endpoint.chmod(0o600)
                with patch.object(runtime_peer, "supports_peer", return_value=True), \
                        patch.object(runtime_peer, "_inside_private", return_value=endpoint), \
                        patch.object(runtime_peer, "_peer_identity", return_value=(os.getpid(), os.getuid())), \
                        patch.object(runtime_peer.socket, "socket") as connection, \
                        patch.object(runtime_packages, "verify_quickapp_readback") as verify:
                    peer = connection.return_value.__enter__.return_value
                    cases = (("inventory", "inventory-confirmed"), ("quickapp-uninstall", "uninstall-inventory-confirmed"),
                             ("install", "readback-persistence-failed"), ("install", "completed"))
                    for kind, phase in cases:
                        with self.subTest(kind=kind, phase=phase):
                            result = dict(kind=kind, state="completed", packageKind="quickapp", phase=phase)
                            def reply(_size):
                                submitted = json.loads(peer.sendall.call_args.args[0])
                                return json.dumps(dict(schema=1, requestID=submitted["requestID"],
                                                       ok=True, result=result)).encode() + b"\n"
                            peer.recv.side_effect = reply
                            self.assertEqual(runtime_peer.execute(adapter, "guest-operation", arguments), result)
                            if kind == "install" and phase == "completed":
                                verify.assert_called_once_with(root, result, profile_id=PROFILE, instance_id=instance)
                            else:
                                verify.assert_not_called()

    def test_existing_raw_external_control_requests_keep_their_shape(self):
        for command, arguments in (("external-open", {"connectionTimeoutSeconds": 25}),
                                   ("external-request", {"bridgeID": str(uuid.uuid4()), "operation": "write",
                                                         "key": "h9", "value": "1408", "offset": 0, "enabled": False})):
            value = runtime_peer.validate_arguments(command, arguments)
            self.assertEqual(request(json.dumps(value).encode()), value)

    def test_full_business_queue_coalesces_ready_queries_and_preserves_all_send_acks(self):
        with patch("backend.src.virtual_peer.business_session.AESModes") as aes:
            aes.return_value.ctr.side_effect = lambda _key, _iv, data: data
            channel = BusinessChannel()
        channel.confirm_from_guest(0, bytes(16), bytes(16), 1024)
        bridge = PackageBridge(channel.api, {"package_name": NAME, "actual_fingerprint": FINGERPRINT.hex(),
                                             "sessionID": channel.session_id, "generation": 0})
        bridge.announce_ready()
        operations = [bridge.send(NAME, 0, b"ping")["operationID"] for _ in range(7)]
        for sequence in range(8):
            self.assertIsNotNone(channel.next_wire(sequence, 1))
        basic = wire.blob(1, NAME) + wire.blob(2, FINGERPRINT)
        query = b"\x01\x02" + wire.envelope(20, 6, 22, wire.blob(5, basic))
        for sequence in (10, 11, 12):
            channel.receive(sequence, query)
            bridge.tick()
            self.assertEqual(bridge.status()["state"], "ready")
            self.assertEqual(bridge.pending, set(operations))
            self.assertFalse(channel.queue)
        channel.ack(0)
        bridge.tick()
        self.assertEqual(len(channel.queue), 1)
        self.assertEqual(wire.route(channel.next_wire(8, 2)[2:])[0], (20, 7))
        channel.ack(8)
        bridge.tick()
        self.assertEqual([bridge.poll(NAME, 0)["event"] for _ in operations],
                         [{"kind": "transportAck", "operationID": item} for item in operations])
        self.assertIsNone(bridge.poll(NAME, 0)["event"])

    def test_enospc_retains_guest_install_and_recovers_only_the_readback(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder).resolve()
            api = GuestAPI()
            ops, instance, operation_id = self.begin_install(api, folder)
            service = PeerService.__new__(PeerService)
            service.run, service.external, service.connection, service.operations = folder, None, object(), ops
            service.central = MagicMock(api=api)
            open_bridge = {"command": "external-open", "packageName": NAME, "installOperationID": operation_id}
            sync = os.fsync
            def insufficient_space(fd):
                if stat.S_ISDIR(os.fstat(fd).st_mode):
                    raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
                sync(fd)
            with patch("backend.src.virtual_peer.virtual_packages.os.fsync", side_effect=insufficient_space):
                api.receive(inventory((NAME, 17, FINGERPRINT)))
                ops.tick()
                sent = api.sent[:]
                completed = ops.operation_status(operation_id)
                self.assertEqual(completed["state"], "completed")
                self.assertEqual(completed["phase"], "readback-persistence-failed")
                self.assertTrue(completed["receipt"]["guestInstalled"])
                self.assertEqual(completed["receipt"]["operationID"], operation_id)
                self.assertEqual(completed["receipt"]["inventoryReadback"], {
                    "package_name": NAME, "version_code": 17, "actual_fingerprint": FINGERPRINT.hex()})
                self.assertEqual(completed["receipt"]["readbackPersistence"]["errno"], errno.ENOSPC)
                self.assertNotIn("readbackReceipt", completed["receipt"])
                with self.assertRaisesRegex(ValueError, "retry the confirmed"):
                    ops.start_inventory(expected_session_id=api.session, expected_generation=api.generation)
                with self.assertRaisesRegex(ValueError, "must be persisted"):
                    service._dispatch_external(open_bridge)
                self.assertEqual(api.sent, sent)
            completed = ops.operation_status(operation_id)
            runtime_packages.verify_quickapp_readback(folder, completed, profile_id=PROFILE, instance_id=instance)
            self.assertEqual(api.sent, sent)
            self.assertNotIn("readbackPersistence", completed["receipt"])
            self.assertEqual(len(list(folder.iterdir())), 1)
            self.assertEqual(service._dispatch_external(open_bridge)["state"], "ready")

    def test_pending_readback_blocks_both_bridge_modes_before_handoff(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder).resolve()
            api = GuestAPI()
            save = MagicMock(side_effect=OSError(errno.ENOSPC, "full"))
            ops, _, operation_id = self.begin_install(api, folder, save=save)
            api.receive(inventory((NAME, 17, FINGERPRINT)))
            ops.tick()
            service = PeerService.__new__(PeerService)
            service.external, service.connection, service.operations = None, object(), ops
            service.controller, service.central, service.protocol = MagicMock(), MagicMock(api=api), MagicMock()
            raw_open = {"command": "external-open"}
            scoped_open = {**raw_open, "packageName": NAME, "installOperationID": operation_id}
            with patch("backend.src.virtual_peer.service.ExternalCentral") as bridge:
                for request in (raw_open, scoped_open, {"command": "external-close"}, {"command": "external-reconnect"}):
                    with self.assertRaisesRegex(ValueError, "must be persisted"):
                        service._dispatch_external(request)
                self.assertIsNone(service.external)
                self.assertIs(service.operations, ops)
                save.assert_called_once()
                bridge.assert_not_called()
                service.controller.disconnect_local.assert_not_called()
                service.central.business.invalidate.assert_not_called()
                save.side_effect = lambda instance, receipt: save_quickapp_readback(folder, instance, receipt)
                ops.operation_status(operation_id)
                service.controller.connected = False
                service.private_state = {"binding": None}
                service.connection_timeout, service.clock = 30, lambda: 0
                service._dispatch_external(raw_open)
                bridge.assert_called_once()

    def test_builtin_reconnect_retains_pending_install_for_original_operation_query(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder).resolve()
            api = GuestAPI()
            save = MagicMock(side_effect=OSError(errno.ENOSPC, "full"))
            ops, instance, operation_id = self.begin_install(api, folder, save=save)
            api.receive(inventory((NAME, 17, FINGERPRINT)))
            ops.tick()
            sent_before = api.sent[:]
            next_api = GuestAPI()
            next_api.generation = api.generation + 1
            old = MagicMock(api=api, state="failed")
            service = PeerService.__new__(PeerService)
            service.run, service.replay = folder, {}
            service.external, service.connection, service.operations = None, object(), ops
            service.controller, service.central, service.protocol = MagicMock(connected=False), old, MagicMock()
            service.private_state = {"binding": {}, "instanceID": instance, "profileID": PROFILE}
            service.clock = lambda: 0
            service._central = MagicMock(return_value=MagicMock(api=next_api))
            service.status = lambda: service.operations.status()

            def call(command, link, **fields):
                arguments = runtime_peer.validate_arguments(command, {
                    "expected_session_id": link.session, "expected_generation": link.generation, **fields})
                return json.loads(service.process_request(json.dumps(arguments).encode()))

            after_reconnect = call("guest-connect", api)
            self.assertTrue(after_reconnect["ok"], after_reconnect)
            self.assertEqual(after_reconnect["result"]["operation"]["operationID"], operation_id)
            self.assertTrue(service.operations.readback_pending)
            self.assertIs(service.operations.api, next_api)
            stale = call("guest-operation", api, operationID=operation_id)
            self.assertEqual(stale["error"]["code"], "stale_session")
            unrelated = call("guest-operation", next_api, operationID=str(uuid.uuid4()))
            self.assertFalse(unrelated["ok"])
            save.assert_called_once()
            open_bridge = {"command": "external-open", "packageName": NAME, "installOperationID": operation_id}
            with self.assertRaisesRegex(ValueError, "must be persisted"):
                service._dispatch_external(open_bridge)

            pending = service.operations.last_receipt(operation_id)
            self.assertEqual(pending["readbackPersistence"]["errno"], errno.ENOSPC)
            self.assertEqual(pending["inventoryReadback"], {
                "package_name": NAME, "version_code": 17, "actual_fingerprint": FINGERPRINT.hex()})
            with patch("backend.src.virtual_peer.service.save_quickapp_readback", side_effect=OSError(errno.ENOSPC, "full")):
                retry = call("guest-operation", next_api, operationID=operation_id)
            self.assertTrue(retry["ok"], retry)
            self.assertEqual(retry["result"]["receipt"], pending)
            self.assertTrue(service.operations.readback_pending)
            completed = call("guest-operation", next_api, operationID=operation_id)
            self.assertTrue(completed["ok"], completed)
            self.assertFalse(service.operations.readback_pending)
            runtime_packages.verify_quickapp_readback(folder, completed["result"], profile_id=PROFILE, instance_id=instance)
            proof = completed["result"]["receipt"]["readbackReceipt"]
            self.assertEqual((proof["sessionID"], proof["generation"]), (api.session, api.generation))
            self.assertEqual({key: proof[key] for key in pending["inventoryReadback"]}, pending["inventoryReadback"])
            with self.assertRaisesRegex(ValueError, "generation changed"):
                service._dispatch_external(open_bridge)
            self.assertEqual(api.sent, sent_before)
            self.assertEqual(next_api.sent, [])

    def test_queries_before_first_wire_send_share_one_queued_announcement(self):
        with patch("backend.src.virtual_peer.business_session.AESModes") as aes:
            aes.return_value.ctr.side_effect = lambda _key, _iv, data: data
            channel = BusinessChannel()
        channel.confirm_from_guest(0, bytes(16), bytes(16), 1024)
        bridge = PackageBridge(channel.api, {"package_name": NAME, "actual_fingerprint": FINGERPRINT.hex(),
                                             "sessionID": channel.session_id, "generation": 0})
        bridge.announce_ready()
        basic = wire.blob(1, NAME) + wire.blob(2, FINGERPRINT)
        query = b"\x01\x02" + wire.envelope(20, 6, 22, wire.blob(5, basic))
        for sequence in range(10, 17):
            channel.receive(sequence, query)
            bridge.tick()
        for _ in range(7):
            bridge.send(NAME, 0, b"ping")
        routes = [wire.route(channel.next_wire(sequence, 0)[2:])[0] for sequence in range(8)]
        self.assertEqual(routes, [(20, 7)] + [(20, 8)] * 7)


class PeerShutdownTests(unittest.TestCase):
    def test_shutdown_accepts_hci_write_errors_and_drains_tail_before_close(self):
        for write_error, close_read in ((BrokenPipeError, b""), (ConnectionResetError, ConnectionResetError())):
            for shutdown in (True, False):
                with self.subTest(write_error=write_error, shutdown=shutdown):
                    service = PeerService.__new__(PeerService)
                    service.shutting_down, service.hci_closed, service.stop = (threading.Event() for _ in range(3))
                    service.hci_lifecycle = threading.Lock()
                    service.hci_write_closed = False
                    service.connection, service.central, service.operations = MagicMock(), MagicMock(), MagicMock()
                    connection = service.connection
                    connection.send.side_effect = write_error()
                    connection.recv.side_effect = [b"tail", close_read]
                    service.tx = bytearray(b"pending")
                    service.failure, service.external, service.last_log_state = None, None, None
                    service.clients, service.clock, service.selector = {}, lambda: 0, MagicMock()
                    service._record_diagnostic, service._log, service.protocol = MagicMock(), MagicMock(), MagicMock()
                    service._phase, service.controller = lambda: "authenticated", SimpleNamespace(generation=3)
                    service.central.state, service.central.auth_stage = "business", "confirmed"
                    service.central.authenticated = True
                    service.central.auth_events = deque()
                    service.central.tick.return_value = []
                    service.operations.status.return_value = {"operation": None}
                    service.protocol.feed.return_value = [b"tail response"]
                    selected = [(SimpleNamespace(fileobj=connection, data="hci"), 1)]
                    def select(_timeout):
                        if service.connection is None:
                            service.stop.set()
                            return []
                        return selected
                    service.selector.select.side_effect = select
                    if shutdown:
                        service.begin_shutdown()
                    service._run()
                    if shutdown:
                        self.assertIsNone(service.failure)
                        service.protocol.feed.assert_called_once_with(b"tail")
                        service.central._fail.assert_not_called()
                        self.assertFalse(service.tx)
                    else:
                        self.assertEqual(service.failure, "virtual-peer-service-failed")
                        service.protocol.feed.assert_not_called()
                    self.assertEqual(service.hci_closed.is_set(), shutdown)

    def test_close_waits_for_reader_eof_and_reports_missing_eof_on_timeout(self):
        for send_eof in (True, False):
            reader, writer = socket.socketpair()
            with self.subTest(send_eof=send_eof), reader, writer, \
                    ThreadPoolExecutor(max_workers=1) as calls:
                service = PeerService.__new__(PeerService)
                service.shutting_down, service.hci_closed, service.stop, service.core_ready = (
                    threading.Event() for _ in range(4))
                service.core_ready.set()
                service.core_pid = os.getpid()
                service.hci_lifecycle = threading.Lock()
                service.closed = False
                service.connection, service.close_result = None, None
                service.clients, service.owned, service.listeners, service.tx = {}, {}, [], bytearray()
                service.selector = selectors.DefaultSelector()
                service._log = MagicMock()
                service.central, service.protocol = MagicMock(), MagicMock()
                observed, waiting = threading.Event(), threading.Event()
                service.protocol.feed.side_effect = lambda _data: observed.set() or []
                service._register_hci(reader, service.core_pid)
                def read_tail():
                    while not service.stop.is_set() and not service.hci_closed.is_set():
                        for key, _mask in service.selector.select(.01):
                            service._read_hci(key.fileobj)
                service.thread = threading.Thread(target=read_tail, daemon=True)
                service.thread.start()
                service.begin_shutdown()
                wait_for_eof = service.hci_closed.wait
                def notify_wait(timeout):
                    waiting.set()
                    return wait_for_eof(timeout)
                with patch.object(service.hci_closed, "wait", side_effect=notify_wait):
                    closing = calls.submit(service.close, drain_timeout=2 if send_eof else .1)
                    self.assertTrue(waiting.wait(1))
                    writer.sendall(b"queued tail")
                    self.assertTrue(observed.wait(1))
                    if send_eof:
                        self.assertFalse(closing.done())
                        writer.shutdown(socket.SHUT_WR)
                    expected = "eof" if send_eof else "timeout"
                    self.assertEqual(closing.result(timeout=3), expected)
                self.assertEqual(service.close(), expected)
                self.assertFalse(service.thread.is_alive())
                self.assertEqual(service.hci_closed.is_set(), send_eof)
