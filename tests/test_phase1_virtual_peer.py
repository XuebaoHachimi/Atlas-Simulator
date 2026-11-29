import binascii
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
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
from backend.src.virtual_peer import state, wire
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

    def receive(self, payload):
        self.events.append(SessionEvent(self.session, self.generation, "business_message", 1, 2, payload))


def inventory(*entries):
    items = b"".join(wire.blob(1, wire.blob(1, name) + wire.blob(2, fingerprint) + wire.integer(3, version))
                     for name, version, fingerprint in entries)
    return wire.envelope(20, 0, 22, wire.blob(1, items))


class Phase1VolumeTests(unittest.TestCase):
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
        catalog = json.loads((ROOT / "engine/catalog.json").read_text())
        recipe = next(item["recipe"] for item in catalog["profiles"] if item["id"] == PROFILE)
        ap = bytearray(recipe["ap"]["size"])
        for offset, name, start, count in ((0x55a7c8, b"nand_data", 57600, 73472),
                                           (0x567c28, b"flash_config", 992, 32)):
            ap[offset:offset+len(name)] = name
            struct.pack_into("<3I", ap, offset+104, start, count, 0)
        for offset in (0x49bdb4, 0x49bea0, 0x49bf78):
            struct.pack_into("<I", ap, offset, 0x287fe000)
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "ap"
            recipe["ap_path"] = str(source)
            source.write_bytes(ap)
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
    def begin_install(self, api, folder):
        instance = str(uuid.uuid4())
        ops = GuestOperations(api, instance_id=instance, profile_id=PROFILE,
                              save_readback=lambda instance, receipt: save_quickapp_readback(folder, instance, receipt))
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
            with self.assertRaisesRegex(ValueError, "owns guest connection"):
                service._dispatch({"command": "inventory"})
            route = {"bridgeID": opened["bridgeID"], "packageName": NAME, "generation": api.generation}
            def call(command, **fields):
                arguments = runtime_peer.validate_arguments(command, {**route, **fields})
                return service._dispatch_external(request(json.dumps(arguments).encode()))
            with self.assertRaisesRegex(ValueError, "Stale or foreign"):
                call("external-interconnect-send", packageName=OTHER, value=b"irrelevant".hex())
            sent = call("external-interconnect-send", value=b"request".hex())
            _, fields = wire.route(api.sent[-1][2])
            message = fields.message(22).message(9)
            self.assertEqual((message.message(1).text(1), message.message(1).data(2), message.data(2)),
                             (NAME, FINGERPRINT, b"request"))
            api.events.append(SessionEvent(api.session, api.generation, "transport_ack", request_id=sent["operationID"]))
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

    def test_existing_raw_external_control_requests_keep_their_shape(self):
        for command, arguments in (("external-open", {"connectionTimeoutSeconds": 25}),
                                   ("external-request", {"bridgeID": str(uuid.uuid4()), "operation": "write",
                                                         "key": "h9", "value": "1408", "offset": 0, "enabled": False})):
            value = runtime_peer.validate_arguments(command, arguments)
            self.assertEqual(request(json.dumps(value).encode()), value)
