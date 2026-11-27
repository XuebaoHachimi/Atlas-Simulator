"""Named snapshots preserve complete committed storage across cleanup and restore."""
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import uuid
from unittest import mock

RUNTIME = Path(__file__).resolve().parents[1] / "Sources/AzkiSimulator/Runtime"
sys.path.insert(0, str(RUNTIME))

from azki_simulator import instance_storage as storage, xring_storage
from azki_simulator.maintenance import reset_instance
from azki_simulator.storage_maintenance import maintain, report

MODEL = "miwear.watch.q66nfc"
DATA_FORMAT = "yaffs2-inband-2048"


class SnapshotContracts(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="ar-snap-", dir="/private/tmp")
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.library = self.base / "library"
        self.identifier = str(uuid.uuid4())
        self.instance = self.library / "instances" / self.identifier
        self.instance.mkdir(mode=0o700, parents=True)
        self.root = self.instance / "storage"
        self.folder = self.instance / "snapshots"
        self.head_path = self.root / "head.json"
        storage.InstanceStorage.create(self.root, MODEL).close()

    def snapshot(self, op, name=None, **kwargs):
        return storage.named_snapshot(self.library, self.identifier, op, name=name, **kwargs)

    def stage(self, parent, operation):
        folder = parent / f".{operation}-{uuid.uuid4().hex}"
        folder.mkdir(mode=0o700)
        (folder / "nand-data.bin").write_bytes(b"partial clone")
        return folder

    def commit(self, marker, *, nor=False, virtual_state=None, retire=False):
        profile = storage.NOR_PROFILE if nor else "q66@4.100.071"
        fw = storage.Firmware(MODEL, profile, 0, storage.BLOCK, DATA_FORMAT,
                              nor_offset=storage.LEGACY_NOR_LAYOUT["offset"] if nor else 0,
                              nor_bytes=storage.LEGACY_NOR_LAYOUT["bytes"] if nor else 0)
        with closing(storage.InstanceStorage(self.root)) as store:
            store.begin(fw, virtual_state=virtual_state)
            for name in ("nand-data.bin", "nand-spare.bin", "nor-config.bin") if nor else ("nand-data.bin",):
                with (store.active / name).open("r+b") as stream:
                    stream.write(marker)
            store.finish(success=True)
            path, manifest, current = store.head()
            if retire:
                store.retire_previous((path, {**manifest, "sessionWorkDisk": True}, current))
            return path

    def test_complete_snapshot_survives_retirement_and_deep_clean(self):
        virtual = {"schema": 1, "origin": "synthetic-virtual-instance", "instanceID": self.identifier,
                   "profileID": storage.NOR_PROFILE, "apSHA256": storage.NOR_AP_SHA256, "identityVersion": 1,
                   "identity": {"serial": "ATLAS-SYNTHETIC", "address": "02:AA:BB:CC:DD:EE",
                                "did": "9900000000001", "model": MODEL},
                   "psk": "a" * 32, "p256Private": "04" + "b" * 192, "binding": None}
        first = self.commit(b"fresh", nor=True, virtual_state=virtual)
        active_nor = self.snapshot("save", "ActiveNOR")["snapshot"]
        self.assertIn("nor-config.bin", active_nor["files"])
        second = self.commit(b"saved", retire=True)
        extra = second / "future-state.bin"
        extra.write_bytes(b"owned additional revision file")
        extra.chmod(0o600)
        self.assertFalse(first.exists())

        with mock.patch.object(storage, "_clone_file", wraps=storage._clone_file) as clone:
            saved = self.snapshot("save", "Baseline_1.0")["snapshot"]
        self.assertGreaterEqual(clone.call_count, len(saved["files"]))
        expected = {"revision.json", "nand-data.bin", "nand-spare.bin", "nor-config.dormant.bin",
                    storage.VIRTUAL_STATE, extra.name}
        self.assertEqual(set(saved["files"]), expected)
        self.assertEqual(saved["instanceID"], self.identifier)
        self.assertEqual(saved["profileID"], "q66@4.100.071")
        self.assertEqual(saved["model"], MODEL)
        self.assertEqual(saved["revisionID"], second.name)
        self.assertTrue(saved["createdAt"].endswith("+00:00"))
        package = self.folder / "Baseline_1.0"
        for name, record in saved["files"].items():
            data = (package / name).read_bytes()
            self.assertEqual(record, {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()})
            self.assertNotEqual((package / name).stat().st_ino, (second / name).stat().st_ino)

        third = self.commit(b"other", retire=True)
        self.assertFalse(second.exists())
        reset_instance(self.library, self.identifier)
        maintenance = maintain(self.library, keep=1, clean_sessions=False)
        self.assertEqual(maintenance["errors"], [])
        stats = report(self.library, tmp_root=self.base)
        self.assertEqual(stats["snapshotCount"], 2)
        self.assertGreaterEqual(stats["snapshotBytes"], sum(record["bytes"] for record in saved["files"].values()))
        self.assertEqual(self.snapshot("list")["snapshots"], [active_nor, saved])

        result = self.snapshot("restore", "Baseline_1.0")
        with closing(storage.InstanceStorage(self.root)) as store:
            restored, manifest, _ = store.head()
        self.assertEqual(restored.name, result["revisionID"])
        self.assertNotIn(restored.name, (first.name, second.name, third.name))
        self.assertEqual(manifest["previous"], third.name)
        self.assertEqual(manifest["restoredFrom"], second.name)
        for name in expected - {"revision.json"}:
            self.assertEqual((restored / name).read_bytes(), (package / name).read_bytes())
            self.assertNotEqual((restored / name).stat().st_ino, (package / name).stat().st_ino)
        self.assertEqual(storage._virtual_read(restored / storage.VIRTUAL_STATE, instance_id=self.identifier)[0], virtual)

        self.assertTrue(self.snapshot("delete", "Baseline_1.0")["deleted"])
        self.assertFalse(package.exists())
        self.assertTrue(restored.is_dir())

    def test_same_name_force_and_strict_name_through_cli(self):
        command = [sys.executable, "-B", str(RUNTIME / "azki-simulator.py")]
        options = ["--engine-root", str(self.base / "Engine"), "--library-root", str(self.library),
                   "--instance-id", self.identifier]

        def invoke(action, *args, code=0):
            result = subprocess.run([*command, "instance-snapshot-" + action, *options, *args],
                                    capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, code, result.stdout + result.stderr)
            return json.loads(result.stdout)

        self.assertEqual(invoke("list")["snapshots"], [])
        first = self.commit(b"first")
        self.assertEqual(invoke("save", "--name", "Keep-1")["snapshot"]["revisionID"], first.name)
        second = self.commit(b"second")
        error = invoke("save", "--name", "Keep-1", code=1)
        self.assertIn("--force", error["error"]["message"])
        current = invoke("save", "--name", "Keep-1", "--force")["snapshot"]
        self.assertEqual(current["revisionID"], second.name)
        self.assertEqual(invoke("list")["snapshots"], [current])
        self.assertNotEqual(invoke("restore", "--name", "Keep-1")["revisionID"], second.name)
        for invalid in (".hidden", "../escape", "with space", "a" * 65, "a\n"):
            self.assertFalse(invoke("delete", "--name", invalid, code=1)["ok"])
        self.assertTrue(invoke("delete", "--name", "Keep-1")["deleted"])

    def test_save_restore_refuse_pending_or_held_storage_lock(self):
        self.commit(b"old")
        self.snapshot("save", "Checkpoint")
        old_head = self.head_path.read_bytes()
        with closing(storage.InstanceStorage(self.root)):
            for operation in ("save", "restore"):
                with self.assertRaisesRegex(ValueError, "正在使用"):
                    self.snapshot(operation, "Checkpoint")
        with closing(storage.InstanceStorage(self.root)) as store:
            store.begin(storage.Firmware(MODEL, "q66@4.100.071", 0, storage.BLOCK, DATA_FORMAT))
        for operation in ("save", "restore"):
            with self.assertRaisesRegex(ValueError, "pending.json"):
                self.snapshot(operation, "Checkpoint")
        self.assertEqual(self.head_path.read_bytes(), old_head)
        self.assertTrue((self.root / "pending.json").is_file())

    def test_restore_rejects_modified_missing_and_foreign_files_before_publication(self):
        self.commit(b"old")
        saved = self.snapshot("save", "Checkpoint")["snapshot"]
        package = self.folder / "Checkpoint"
        image = package / "nand-data.bin"
        original = image.read_bytes()
        old_head = self.head_path.read_bytes()
        before = list((self.root / "revisions").iterdir())
        image.write_bytes(b"x" + original[1:])
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            self.snapshot("restore", "Checkpoint")
        image.unlink()
        with self.assertRaisesRegex(ValueError, "清单"):
            self.snapshot("restore", "Checkpoint")
        image.write_bytes(original)
        image.chmod(0o600)
        storage._atomic_json(package / "snapshot.json", {**saved, "instanceID": str(uuid.uuid4())})
        with self.assertRaisesRegex(ValueError, "与实例不匹配"):
            self.snapshot("restore", "Checkpoint")
        self.assertEqual(self.head_path.read_bytes(), old_head)
        self.assertEqual(list((self.root / "revisions").iterdir()), before)
        self.assertEqual(self.snapshot("list")["invalidSnapshots"], ["Checkpoint"])

    def test_restore_rolls_back_after_head_swap_sync_failure(self):
        self.commit(b"older")
        self.snapshot("save", "Checkpoint")
        self.commit(b"newer")
        head = self.head_path.read_bytes()
        revisions = set((self.root / "revisions").iterdir())
        sync_dir = storage._sync_dir

        def fail_new_head(path):
            if path == self.root and self.head_path.read_bytes() != head:
                raise OSError("injected HEAD fsync failure")
            sync_dir(path)

        with mock.patch.object(storage, "_sync_dir", side_effect=fail_new_head):
            with self.assertRaisesRegex(OSError, "HEAD fsync failure"):
                self.snapshot("restore", "Checkpoint")
        self.assertEqual(self.head_path.read_bytes(), head)
        self.assertEqual(set((self.root / "revisions").iterdir()), revisions)
        self.assertEqual(list(self.root.glob(".json-*")), [])

    def test_reaps_stages_left_by_interrupted_snapshot_processes(self):
        self.commit(b"original")
        checkpoint = self.snapshot("save", "Checkpoint")["snapshot"]
        head = self.head_path.read_bytes()
        program = """
import os
from pathlib import Path
import sys
sys.path.insert(0, sys.argv[1])
from azki_simulator import instance_storage as storage

copy_file = storage._copy_snapshot_file
def interrupted_copy(source, target):
    copy_file(source, target)
    os._exit(73)

storage._copy_snapshot_file = interrupted_copy
storage.named_snapshot(Path(sys.argv[2]), sys.argv[3], sys.argv[4], name=sys.argv[5])
"""
        for operation, parent, name in (("save", self.folder, "Interrupted"),
                                        ("restore", self.root / "revisions", "Checkpoint")):
            with self.subTest(operation=operation):
                process = subprocess.run(
                    [sys.executable, "-B", "-c", program, str(RUNTIME), str(self.library),
                     self.identifier, operation, name], capture_output=True, text=True, check=False)
                self.assertEqual(process.returncode, 73, process.stderr)
                stages = list(parent.glob(f".{operation}-*"))
                self.assertEqual(len(stages), 1)
                self.assertTrue(list(stages[0].iterdir()))
                self.assertEqual(self.snapshot("list")["snapshots"], [checkpoint])
                self.assertFalse(stages[0].exists())
                self.assertEqual(self.head_path.read_bytes(), head)

    def test_stage_cleanup_is_skipped_with_a_held_lock_or_pending_transaction(self):
        self.commit(b"original")
        checkpoint = self.snapshot("save", "Checkpoint")["snapshot"]
        saved = self.stage(self.folder, "save")
        restored = self.stage(self.root / "revisions", "restore")
        with closing(storage.InstanceStorage(self.root)) as store:
            with self.assertRaisesRegex(ValueError, "正在使用"):
                self.snapshot("list")
            self.assertTrue(saved.is_dir() and restored.is_dir())
            store.begin(storage.Firmware(MODEL, "q66@4.100.071", 0, storage.BLOCK, DATA_FORMAT))
        self.assertEqual(self.snapshot("list")["snapshots"], [checkpoint])
        self.assertTrue(saved.is_dir() and restored.is_dir())

    def test_reset_reaps_only_private_stages_in_their_expected_directories(self):
        self.commit(b"original")
        checkpoint = self.snapshot("save", "Checkpoint")["snapshot"]
        revisions = self.root / "revisions"
        head = self.head_path.read_bytes()
        valid = [self.stage(self.folder, "save"), self.stage(revisions, "restore")]
        outside = self.stage(self.base, "save")
        misplaced = self.stage(revisions, "save")
        renamed = self.folder / ".save-user-data"
        renamed.mkdir(mode=0o700)
        linked = self.folder / f".save-{uuid.uuid4().hex}"
        linked.symlink_to(outside, target_is_directory=True)
        unsafe = self.stage(revisions, "restore")
        (unsafe / "link").symlink_to(outside / "nand-data.bin")

        result = reset_instance(self.library, self.identifier)
        self.assertCountEqual(result["removed"], [str(path.relative_to(self.instance)) for path in valid])
        self.assertTrue(all(not path.exists() for path in valid))
        self.assertTrue(all(path.exists() for path in (outside, misplaced, renamed, linked, unsafe)))
        self.assertTrue(linked.is_symlink())
        self.assertEqual((outside / "nand-data.bin").read_bytes(), b"partial clone")
        self.assertEqual((unsafe / "nand-data.bin").read_bytes(), b"partial clone")
        self.assertEqual(self.head_path.read_bytes(), head)
        self.assertEqual(self.snapshot("list")["snapshots"], [checkpoint])

    def test_xring_emmc_save_restore_through_sparse_copy_fallback(self):
        identifier = str(uuid.uuid4())
        instance = self.library / "instances" / identifier
        instance.mkdir(mode=0o700)
        root = instance / "storage"
        # The existing XRing tests cover the production 4 GiB geometry. A small
        # image here exercises the same snapshot code and sparse-copy fallback.
        size = 256 * 1024
        with mock.patch.object(xring_storage, "EMMC_BYTES", size), mock.patch.object(storage, "_clone_file", return_value=False):
            with closing(storage.InstanceStorage.create(root, xring_storage.MODEL)) as store:
                store.begin(storage.Firmware(xring_storage.MODEL, "miwear.watch.o62m@1.0",
                                              0, size, xring_storage.KIND))
                with (store.active / "emmc.img").open("r+b") as image:
                    image.seek(size - 4)
                    image.write(b"tail")
                store.finish(success=True)
            snapshot = storage.named_snapshot(self.library, identifier, "save", name="Media")["snapshot"]
            self.assertEqual(set(snapshot["files"]), {"emmc.img", "revision.json"})
            self.assertEqual(snapshot["files"]["emmc.img"]["bytes"], size)
            result = storage.named_snapshot(self.library, identifier, "restore", name="Media")
            with closing(storage.InstanceStorage(root)) as store:
                revision, manifest, _ = store.head()
                self.assertEqual(revision.name, result["revisionID"])
                self.assertTrue(manifest["committed"])
                with (revision / "emmc.img").open("rb") as image:
                    image.seek(size - 4)
                    self.assertEqual(image.read(), b"tail")
