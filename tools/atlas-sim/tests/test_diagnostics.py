from dataclasses import replace
import hashlib
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from support import fixture, simulator_at
from atlas_sim import AtlasError, Deadline, cli, diagnostics, readiness, write_json
from atlas_sim.env import Environment


class FirmwareDiagnosticsTests(unittest.TestCase):
    def setUp(self):
        temporary = fixture()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        self.sim = simulator_at(root)
        self.env = replace(self.sim.env, engine=root / "dist/Engine", engine_source="ATLAS_SIM_ENGINE")
        self.sim.env = self.env
        self.env.engine.mkdir(parents=True)
        (self.env.engine / "project").mkdir()
        self.qemu = self.env.engine / "qemu"
        self.qemu.write_bytes(b"offline core fixture")
        self.core_sha = hashlib.sha256(self.qemu.read_bytes()).hexdigest()
        self.ap = root / "ap.bin"
        self.ap.write_bytes(b"offline AP fixture")
        self.ap_sha = hashlib.sha256(self.ap.read_bytes()).hexdigest()
        self.profile = "miwear.watch.n67cn@3.1.175@a8274e4cb29c"
        self.layout = {"apSHA256": self.ap_sha, "offset": 512, "bytes": 512}
        self.manifest = {"entrypoints": {"project": "project", "qemu": "qemu"}, "profile": "local-assets"}
        for capability, row in (("norPersistence", self.layout), ("virtualPeer", {"apSHA256": self.ap_sha})):
            self.manifest[capability] = {"qemuSHA256": self.core_sha, "profiles": {self.profile: row}}
        self.manifest["nandPersistence"] = {"qemuSHA256": self.core_sha}
        self.engine = {"manifest": self.manifest, "files": {"qemu": {"sha256": self.core_sha}}, "sha256": "manifest fixture"}
        self.catalog = Mock()
        self.catalog.imported_id.return_value = True
        self.catalog.resolve_generic.return_value = {"profileID": self.profile, "storageKind": "yaffs",
            "recipe": {"id": self.profile, "ap": {"sha256": self.ap_sha}},
            "assets": {"ap": {"path": str(self.ap), "sha256": self.ap_sha}}}
        self.storage = Mock()
        self.storage.checked_capabilities.side_effect = lambda declaration, _: declaration
        self.storage._nor_capability.side_effect = lambda declaration, profile, *_: declaration["profiles"][profile]
        modules = {"bundled_runtime": Mock(_manifest=Mock(return_value=self.engine)), "instance_storage": self.storage,
                   "firmware_catalog": Mock(FirmwareCatalog=Mock(return_value=self.catalog))}
        patcher = patch.object(Environment, "module", side_effect=modules.__getitem__)
        patcher.start()
        self.addCleanup(patcher.stop)
        (self.env.engine / "project/multi_device.py").write_text(
            f"def board_profile(profile, resource_bytes, storage):\n"
            f"    assert storage == 'yaffs' and profile['ap_path'] == {str(self.ap)!r}\n"
            f"    return {{'nor_geometry': {dict(self.layout, profileID=self.profile)!r}}}\n")

    def test_exact_firmware_cli_returns_runner_verified_layout_and_preserves_catalog_keys(self):
        listing = {"ok": True, "version": 1, "presets": [], "items": [{"id": self.profile}], "runtime": {"ready": True}}
        args = cli.parser().parse_args(["firmware", "capabilities", self.profile])
        with patch.object(Environment, "call", return_value=listing):
            result = cli.run(self.sim, args)
        self.assertEqual(result["items"], listing["items"])
        self.assertEqual(result["engine"], str(self.env.engine))
        self.assertEqual(result["engine_source"], "ATLAS_SIM_ENGINE")
        row = result["firmware_capabilities"][self.profile]
        self.assertTrue(row["available"])
        self.assertEqual(row["apSHA256"]["actualSHA256"], self.ap_sha)
        self.assertEqual(row["norPersistence"]["layout"], self.layout)

    def test_missing_manifest_rows_use_the_runner_on_the_selected_ap(self):
        for capability in ("norPersistence", "virtualPeer"):
            self.manifest[capability]["profiles"].clear()
        row = diagnostics.FirmwareDiagnostics(self.env).profile(self.profile)
        self.assertTrue(row["available"])
        self.assertEqual(row["norPersistence"]["source"], "ap-derived")
        self.assertEqual(row["virtualPeer"]["source"], "ap-derived")

    def test_bad_ap_bytes_report_mismatch_for_both_capabilities(self):
        self.ap.write_bytes(b"changed bytes")
        row = diagnostics.FirmwareDiagnostics(self.env).profile(self.profile)
        self.assertFalse(row["apSHA256"]["matches"])
        self.assertEqual(row["apSHA256"]["expectedSHA256"], self.ap_sha)
        self.assertNotEqual(row["apSHA256"]["actualSHA256"], self.ap_sha)
        self.assertEqual(row["virtualPeer"]["code"], "ap_sha256_mismatch")
        self.assertEqual(row["norPersistence"]["code"], "ap_sha256_mismatch")

    def test_capability_diagnostics_distinguish_missing_manifest_entry_and_bad_runner_layout(self):
        self.manifest.pop("virtualPeer")
        self.manifest["norPersistence"]["profiles"][self.profile] = {**self.layout, "offset": 1024}
        row = diagnostics.FirmwareDiagnostics(self.env).profile(self.profile)
        self.assertFalse(row["available"])
        self.assertEqual(row["virtualPeer"]["code"], "capability_missing")
        self.assertEqual(row["norPersistence"]["code"], "nor_layout_mismatch")

    def test_actual_qemu_digest_is_checked_even_when_manifest_claims_match(self):
        self.qemu.write_bytes(b"different core")
        row = diagnostics.FirmwareDiagnostics(self.env).profile(self.profile)
        self.assertTrue(row["apSHA256"]["matches"])
        self.assertEqual(row["virtualPeer"]["code"], "qemu_sha256_mismatch")
        self.assertEqual(row["norPersistence"]["code"], "qemu_sha256_mismatch")

    def test_borrowed_session_reports_its_prepared_engine_and_binding(self):
        session = self.env.engine.parent / "session"
        session.mkdir(mode=0o700)
        identity = {"engineManifestSHA256": self.engine["sha256"], "runtimeCapabilities": self.manifest,
                    "ap": {"path": str(self.ap), "sha256": self.ap_sha},
                    "instanceStorage": {"available": True, "virtualPeerEnabled": False, "norPersistent": True,
                                        "virtualPeerReason": "session uses an external controller"}}
        write_json(session / "backend-plan.json", {"approvalDigest": "approval", "profileID": self.profile,
                   "spec": {"engine_root": str(self.env.engine)}, "identity": identity})
        caller = replace(self.env, engine=self.env.engine.parent / "different selection")
        state = {"profileID": self.profile, "approvalDigest": "approval", "guestConnectSupported": False}
        item = {"id": "fixture", "borrowed": True, "verified_app": True, "session": str(session)}
        report = diagnostics.session_firmware(caller, item, state)
        self.assertEqual(report["engine"], str(self.env.engine))
        self.assertEqual(report["engine_source"], "app-session")
        self.assertTrue(report["apSHA256"]["matches"])
        self.assertEqual(report["firmware_capabilities"]["virtualPeer"]["reason"], "session uses an external controller")
        self.assertTrue(report["firmware_capabilities"]["norPersistence"]["available"])

    def test_temporary_session_reports_engine_nor_but_has_no_instance_storage(self):
        session = self.env.engine.parent / "temporary-session"
        session.mkdir(mode=0o700)
        identity = {"engineManifestSHA256": self.engine["sha256"], "runtimeCapabilities": self.manifest,
                    "ap": {"path": str(self.ap), "sha256": self.ap_sha}}
        write_json(session / "backend-plan.json", {"approvalDigest": "approval", "profileID": self.profile,
                   "spec": {"engine_root": str(self.env.engine)}, "identity": identity})
        state = {"profileID": self.profile, "approvalDigest": "approval", "guestConnectSupported": False}
        item = {"id": "fixture", "borrowed": False, "session": str(session), "environment": self.env.pins()}
        report = diagnostics.session_firmware(self.env, item, state)["firmware_capabilities"]
        self.assertFalse(report["available"])
        self.assertFalse(report["norPersistence"]["available"])
        self.assertFalse(report["norPersistence"]["bound"])
        self.assertEqual(report["norPersistence"]["reason"], "未绑定实例存储")
        self.assertTrue(report["norPersistence"]["engine"]["available"])


class ReadinessTests(unittest.TestCase):
    def test_peer_readiness_rejects_host_generation_change_even_on_ready_reply(self):
        host = {"generation": 2, "hostProcessRunning": True, "guestConnectSupported": True, "profileID": "exact"}
        peer = {"profileID": "exact", "generation": 1, "connectAvailable": True}
        client = Mock()
        client.request.side_effect = [peer, {**host, "generation": 3}]
        with self.assertRaises(AtlasError) as caught:
            readiness.wait_peer(client, host, Deadline(1))
        self.assertEqual(caught.exception.code, "stale_generation")

    def test_observe_reports_a_frame_and_pairing_requirement_independently(self):
        host = {"generation": 2, "hostProcessRunning": True, "guestConnectSupported": True}
        peer = {"generation": 1, "authPhase": "awaiting_guest_confirmation", "guestConfirmationPending": True}
        client = Mock()
        client.request.side_effect = [peer, host]
        with patch("atlas_sim.vision.stable_frame", return_value=(12,)):
            layers = readiness.observe(Mock(), client, host, {})
        self.assertEqual(layers["control"]["state"], "ready")
        self.assertEqual(layers["first_frame"], {"state": "ready", "sequence": 12})
        self.assertEqual(layers["bluetooth"]["state"], "confirmation_required")
