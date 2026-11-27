from dataclasses import replace
import fcntl
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import threading
import time
import unittest
from unittest.mock import MagicMock, patch
import uuid

from support import fixture, make_session, simulator_at

from atlas_sim import AtlasError, write_json
from atlas_sim import cli, params
from atlas_sim.app_store import APPLE_EPOCH, BINDING, MAX_BYTES, AppStore, FILENAME, _Transaction
from atlas_sim.ownership import InstanceOccupancy, _identity
from atlas_sim.session import Simulator, process_identity

PROFILE = "miwear.watch.q66@1.2.0"
OTHER_PROFILE = "miwear.watch.q66@1.2.1"
MODEL = PROFILE.split("@")[0]
COMMAND = Path(__file__).resolve().parents[1] / "bin/atlas-sim"


class AppFixture(unittest.TestCase):
    def setUp(self):
        temp = fixture()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.sim = simulator_at(self.root)
        self.store = self.sim.app_store
        tmp = patch("atlas_sim.session.TMP_ROOT", self.root)
        tmp.start()
        self.addCleanup(tmp.stop)

    def record(self, name="客厅 手环", *, bind=True, **fields):
        identifier = str(uuid.uuid4())
        row = {"name": name, "model": MODEL, "selectedProfileID": PROFILE, "createdAt": 813025123.9876543, **fields}
        owner = self.sim.instances if bind else self.store
        with owner.locked(create=True) as store:
            store.apply({identifier: row})
        return identifier

    def invoke(self, *args):
        return self.invoke_on(self.sim, *args)

    @staticmethod
    def invoke_on(sim, *args):
        parsed = cli.parser().parse_args(cli._global_options(list(args)))
        return cli.run(sim, parsed)

    def real_cli(self, *args, separate_home=False, library=None):
        environ = {**os.environ, "ATLAS_SIM_APP_INSTANCES": str(self.store.root),
                   "ATLAS_SIM_ENGINE": str(self.root / "fake-engine"),
                   "ATLAS_SIM_HOME": str(self.root / "second-registry" if separate_home else self.sim.env.home),
                   "ATLAS_SIM_LIBRARY": str(library or self.sim.env.library), "ATLAS_SIM_RUNTIME": str(self.sim.env.runtime)}
        result = subprocess.run([str(COMMAND), "--json", *args], env=environ, capture_output=True, text=True, timeout=5)
        return result.returncode, json.loads(result.stdout)


class AppStoreTests(AppFixture):
    def test_records_round_trip_every_optional_field_without_clobbering(self):
        identity = {"serial": "AZKI-112233", "address": "02:11:22:33:44:55"}
        key = self.record(skipOOBE=False, selectedProfileID=None, bluetoothMode="esp32",
                          esp32Port="/dev/cu.usbserial-123", virtualIdentity=identity)
        other = self.record(name="并存 实例", selectedProfileID=None)
        before = self.store.read()
        self.assertEqual(before[key], {
            "id": key.upper(), "name": "客厅 手环", "model": MODEL, "selectedProfileID": None,
            "createdAt": 813025123.9876543, "skipOOBE": False, "bluetoothMode": "esp32",
            "esp32Port": "/dev/cu.usbserial-123", "virtualIdentity": identity})
        with self.store.locked() as transaction:
            transaction.apply({key.upper(): {"name": "书房 手环"}})
        after = self.store.read()
        self.assertEqual(after, {key: {**before[key], "name": "书房 手环"}, other: before[other]})
        self.assertEqual(stat.S_IMODE(self.store.root.stat().st_mode), 0o700)
        for name in (FILENAME, ".instances.lock"):
            self.assertEqual(stat.S_IMODE((self.store.root / name).stat().st_mode), 0o600)
        for location in (self.store.root, self.store.root / FILENAME):
            with patch.dict(os.environ, {"ATLAS_SIM_APP_INSTANCES": str(location)}):
                self.assertEqual(AppStore().read(), after)

    def test_missing_store_is_empty_and_read_does_not_create_it(self):
        self.assertEqual(self.store.read(), {})
        self.assertFalse(self.store.root.exists())

    def test_selected_profile_may_be_omitted_or_null_but_never_empty(self):
        key = self.record(selectedProfileID=None)
        omitted = str(uuid.uuid4())
        with self.store.locked() as tx:
            tx.apply({omitted: {"name": "未选固件", "model": MODEL, "createdAt": 813025123.123}})
        records = self.store.read()
        self.assertIsNone(records[key]["selectedProfileID"])
        self.assertNotIn("selectedProfileID", records[omitted])
        filename = self.store.root / FILENAME
        previous = filename.read_bytes()
        with self.assertRaisesRegex(AtlasError, "Invalid selected firmware"):
            with self.store.locked() as tx:
                tx.apply({key: {"selectedProfileID": ""}})
        self.assertEqual(filename.read_bytes(), previous)
        document = json.loads(previous)
        document["records"][0]["selectedProfileID"] = ""
        write_json(filename, document)
        malformed = filename.read_bytes()
        with self.assertRaisesRegex(AtlasError, "Invalid selected firmware"):
            self.store.read()
        self.assertEqual(filename.read_bytes(), malformed)

    def test_refuses_intermediate_links_and_insecure_roots(self):
        target = self.root / "target"
        target.mkdir(mode=0o700)
        link = self.root / "alias"
        link.symlink_to(target)
        with self.assertRaises((AtlasError, OSError)):
            with AppStore(link / "Instances").locked(create=True):
                self.fail("the symlink must not be followed")
        self.assertEqual(list(target.iterdir()), [])
        self.store.root.mkdir(mode=0o755)
        with self.assertRaises(AtlasError):
            self.store.read()

    def test_refuses_hardlinked_records_and_replaced_lock(self):
        self.record()
        filename = self.store.root / FILENAME
        os.link(filename, self.root / "second-link")
        with self.assertRaises(AtlasError):
            self.store.read()
        (self.root / "second-link").unlink()
        with self.assertRaisesRegex(AtlasError, "Lock changed"):
            with self.store.locked():
                target = self.store.root / ".instances.lock"
                target.unlink()
                target.touch(mode=0o600)

    def test_bounds_and_field_validation_preserve_previous_document(self):
        identifier = self.record()
        target = self.store.root / FILENAME
        before = target.read_bytes()
        for name in ("a/b", "a\\b", "a:b", "a\x1fb", "a\u200db", "界" * 43, " "):
            with self.subTest(name=name), self.assertRaises(AtlasError):
                with self.store.locked() as tx:
                    tx.apply({identifier: {"name": name}})
        row = self.store.read()[identifier]
        with self.assertRaises(AtlasError):
            with self.store.locked() as tx:
                tx.apply({str(uuid.uuid4()): row for _ in range(129)})
        self.assertEqual(target.read_bytes(), before)
        target.write_bytes(b"x" * (MAX_BYTES + 1))
        with self.assertRaises(AtlasError):
            self.store.read()
        self.assertEqual(target.stat().st_size, MAX_BYTES + 1)

    def test_full_stamp_detects_same_inode_same_size_edit(self):
        identifier = self.record(name="first")
        target = self.store.root / FILENAME
        previous = target.stat()
        duplicate = target.read_bytes().replace(b"first", b"other")
        with self.assertRaisesRegex(AtlasError, "changed before publication"):
            with self.store.locked() as tx:
                target.write_bytes(duplicate)
                os.utime(target, ns=(previous.st_atime_ns, previous.st_mtime_ns))
                tx.apply({identifier: {"name": "another"}})
        self.assertEqual(target.read_bytes(), duplicate)
        self.assertEqual(list(self.store.root.glob(".instances-*.tmp")), [])

    def test_first_publish_never_replaces_a_racing_file(self):
        from atlas_sim import app_store

        original = app_store._exclusive_publish
        target = self.store.root / FILENAME

        def published_first(root, name, filename):
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(b'{"version":1,"records":[]}')
            original(root, name, filename)

        with patch.object(app_store, "_exclusive_publish", side_effect=published_first):
            with self.assertRaises(FileExistsError):
                self.record(bind=False)
        self.assertEqual(self.store.read(), {})
        self.assertEqual(list(self.store.root.glob(".instances-*.tmp")), [])

    def test_cross_process_read_modify_write_keeps_both_additions(self):
        identifier = self.record(name="原始 设备")
        first, second = str(uuid.uuid4()), str(uuid.uuid4())
        module = str(COMMAND.parents[1])
        script = """
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from atlas_sim.app_store import AppStore
Path(sys.argv[5]).touch()
with AppStore(sys.argv[2]).locked(create=True) as transaction:
    transaction.apply({sys.argv[3]: {"name": "子进程 设备", "model": "miwear.watch.q66", "createdAt": 813025123.123},
                       sys.argv[4]: {"skipOOBE": False}})
"""
        ready = self.root / "ready"
        with self.store.locked() as tx:
            proc = subprocess.Popen([sys.executable, "-B", "-c", script, module, str(self.store.root), second,
                                     identifier, str(ready)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                until = time.monotonic() + .7
                while not ready.exists() and time.monotonic() < until:
                    time.sleep(.01)
                self.assertTrue(ready.exists())
                tx.apply({first: {"name": "父进程 设备", "model": MODEL, "createdAt": 813025123.234},
                          identifier: {"name": "并发改名"}})
            except BaseException:
                proc.kill()
                proc.communicate()
                raise
        _, failure = proc.communicate(timeout=5)
        self.assertEqual(proc.returncode, 0, failure.decode())
        records = self.store.read()
        self.assertEqual(set(records), {identifier, first, second})
        self.assertEqual((records[identifier]["name"], records[identifier]["skipOOBE"]), ("并发改名", False))

    def test_lock_contention_has_a_bounded_retry(self):
        self.record()
        with self.store.locked():
            start = time.monotonic()
            with self.assertRaises(AtlasError) as error:
                self.store.read()
            self.assertEqual(error.exception.code, "app_store_busy")
            self.assertGreaterEqual(time.monotonic() - start, .95)
        self.assertEqual(len(self.store.read()), 1)


class SynchronizationTests(AppFixture):
    def test_app_binding_is_shared_across_independent_homes_and_protects_library_a(self):
        code, created = self.real_cli("instance", "create", "cross-home", "--profile", PROFILE)
        self.assertEqual(code, 0, created)
        identifier = created["uuid"]
        library_b = self.root / "library-b"
        occupied = InstanceOccupancy(self.sim.env.library, identifier)
        with occupied.lock(create=True):
            write_json(occupied.storage / "pending.json", {"sessionRoot": "/live"})
        marker = self.store.root / BINDING
        self.assertEqual(stat.S_IMODE(marker.stat().st_mode), 0o600)
        self.assertEqual(json.loads(marker.read_bytes()), {"version": 1, "library_root": str(self.sim.env.library)})
        before = (self.store.root / FILENAME).read_bytes()
        for command in (("instance", "list"), ("instance", "sync"), ("instance", "create", "other", "--profile", PROFILE),
                        ("instance", "delete", identifier)):
            with self.subTest(command=command):
                code, result = self.real_cli(*command, separate_home=True, library=library_b)
                self.assertEqual((code, result["error"]["code"]), (1, "app_scope_mismatch"))
        code, listing = self.real_cli("instance", "list", separate_home=True)
        self.assertEqual((code, listing["instances"][0]["uuid"]), (0, identifier))
        self.assertFalse(library_b.exists())
        self.assertTrue((occupied.storage / "pending.json").exists())
        self.assertEqual((self.store.root / FILENAME).read_bytes(), before)

    def test_unbound_nonempty_custom_store_cannot_be_claimed_by_a_fresh_home(self):
        identifier = self.record(bind=False)
        original = (self.store.root / FILENAME).read_bytes()
        for command in (("instance", "sync"), ("instance", "delete", identifier)):
            with self.subTest(command=command):
                code, result = self.real_cli(*command, separate_home=True, library=self.root / "unrelated")
                self.assertEqual((code, result["error"]["code"]), (1, "app_scope_unverified"))
        self.assertFalse((self.store.root / BINDING).exists())
        self.assertEqual((self.store.root / FILENAME).read_bytes(), original)

    def test_insecure_binding_blocks_deletion_without_changing_the_table(self):
        identifier = self.record()
        original = (self.store.root / FILENAME).read_bytes()
        marker = self.store.root / BINDING
        marker.chmod(0o644)
        with self.assertRaises(AtlasError) as error:
            self.invoke("instance", "delete", identifier)
        self.assertEqual(error.exception.code, "unsafe_app_store")
        marker.chmod(0o600)
        saved = self.store.root / ".binding-original"
        marker.rename(saved)
        marker.symlink_to(saved)
        with self.assertRaises(AtlasError) as error:
            self.invoke("instance", "delete", identifier)
        self.assertEqual(error.exception.code, "unsafe_app_store")
        self.assertEqual((self.store.root / FILENAME).read_bytes(), original)
        self.assertFalse(self.sim.env.library.exists())

    def test_native_development_layout_can_adopt_an_existing_table(self):
        dev = self.root / "native-development"
        app = AppStore(dev / "Instances")
        env = replace(self.sim.env, library=dev / "FirmwareLibrary")
        sim = Simulator(env, app)
        identifier = str(uuid.uuid4())
        with app.locked(create=True) as tx:
            tx.apply({identifier: {"name": "已有设备", "model": MODEL, "createdAt": 813025123.123}})
        self.assertEqual(self.invoke_on(sim, "instance", "list")["instances"][0]["uuid"], identifier)
        self.assertEqual(json.loads((app.root / BINDING).read_bytes())["library_root"], str(env.library))

    def test_list_create_and_sync_merge_both_directions(self):
        app_id = self.record()
        local = self.invoke("instance", "create", "local-band", "--profile", PROFILE, "--no-sync-app")
        before = {row["uuid"]: row for row in self.invoke("instance", "list")["instances"]}
        self.assertEqual((before[app_id]["source"], before[app_id]["display_name"]), ("app", "客厅 手环"))
        self.assertEqual(before[local["uuid"]]["source"], "cli")
        self.assertNotIn(local["uuid"], self.store.read())
        synced = self.invoke("instance", "sync")["instances"]
        self.assertEqual({row["source"] for row in synced}, {"synced"})
        self.assertEqual(self.sim.instances.state(self.sim.registry.read())["synced_app_ids"], [app_id, local["uuid"]])
        self.assertEqual(self.sim.registry.instance(app_id)["display_name"], "客厅 手环")
        with self.store.locked() as store:
            store.apply({app_id: {"name": "电视柜 手环", "bluetoothMode": "esp32", "selectedProfileID": None}})
        entry = self.invoke("instance", "show", app_id.upper())
        self.assertEqual((entry["display_name"], entry["bluetooth_mode"], entry["selected_profile"]),
                         ("电视柜 手环", "esp32", None))
        self.assertEqual(self.sim.registry.instance(app_id)["display_name"], "客厅 手环")
        self.invoke("instance", "sync")
        self.assertEqual(self.sim.registry.instance(app_id)["display_name"], "电视柜 手环")

    def test_create_retries_after_publication_failure_with_same_uuid(self):
        with patch.object(_Transaction, "apply", side_effect=OSError("disk")):
            with self.assertRaises(OSError):
                self.invoke("instance", "create", "retry-band", "--profile", PROFILE)
        saved = self.sim.registry.instance("retry-band")
        created = self.invoke("instance", "create", "retry-band", "--profile", PROFILE)
        self.assertEqual(created["uuid"], saved["uuid"])
        record = self.store.read()[created["uuid"]]
        self.assertEqual(record["id"], created["uuid"].upper())
        self.assertAlmostEqual(record["createdAt"], time.time() - APPLE_EPOCH, delta=5)

    def test_keep_app_unlinks_alias_but_retains_app_and_disk(self):
        created = self.invoke("instance", "create", "band", "--profile", PROFILE)
        identifier = created["uuid"]
        disk = self.sim.env.library / "instances" / identifier
        disk.mkdir(parents=True, mode=0o700)
        (disk / "saved").write_text("keep")
        self.assertEqual(self.invoke("instance", "delete", "band", "--keep-app")["status"], "unlinked")
        self.assertEqual(self.sim.registry.read()["instances"], {})
        self.assertEqual(self.invoke("instance", "sync")["instances"][0]["source"], "app")
        self.assertEqual(self.sim.registry.read()["instances"], {})
        self.assertEqual((disk / "saved").read_text(), "keep")
        self.assertIn(identifier, self.store.read())

    def test_delete_removes_disk_and_sync_does_not_restore_deleted_ids(self):
        deleted = self.record(name="待删除 手环")
        retained = self.record(name="保留 手环")
        record = self.store.read()[deleted]
        disk = self.sim.env.library / "instances" / deleted
        disk.mkdir(parents=True, mode=0o700)
        (disk / "saved").write_text("content")
        self.assertEqual(self.invoke("instance", "delete", "待删除 手环")["instance_id"], deleted)
        self.assertFalse(disk.exists())
        self.assertEqual(set(self.store.read()), {retained})
        # A stale writer republishes an explicitly deleted ID.
        with self.store.locked() as tx:
            tx.apply({deleted: record})
        self.invoke("instance", "sync")
        self.assertEqual(set(self.store.read()), {retained})
        # Deleting a previously synchronized App-side record also removes its CLI alias.
        with self.store.locked() as tx:
            tx.apply({retained: None})
        self.assertEqual(self.invoke("instance", "sync")["instances"], [])
        self.assertEqual(self.store.read(), {})

    def test_failed_delete_can_retry_an_app_only_record_by_original_name(self):
        identifier = self.record(name="待重试 设备")
        with patch("atlas_sim.ownership._Locked.remove", side_effect=OSError("disk")):
            with self.assertRaises(OSError):
                self.invoke("instance", "delete", "待重试 设备")
        self.assertNotIn(identifier, self.store.read())
        self.assertTrue(self.sim.instances.state(self.sim.registry.read())["deleted_app_ids"][identifier]["pending"])
        self.assertEqual(self.invoke("instance", "delete", "待重试 设备")["status"], "deleted")
        self.assertFalse(self.sim.instances.state(self.sim.registry.read())["deleted_app_ids"][identifier]["pending"])

    def test_delete_by_name_never_prefers_a_new_instance_over_a_pending_delete(self):
        for legacy in (False, True):
            name = "旧版同名设备" if legacy else "同名设备"
            old = self.record(name=name)
            root = self.sim.env.library / "instances" / old
            with patch("atlas_sim.ownership._Locked.remove", side_effect=OSError("disk")):
                with self.assertRaisesRegex(OSError, "disk"):
                    self.invoke("instance", "delete", old)
            if legacy:
                # An interrupted pre-scope deletion already retired its disk.
                root.rename(root.with_name(".atlas-delete-" + old))
                with self.sim.registry.edit() as data:
                    scoped = self.sim.instances.state(data)["deleted_app_ids"]
                    data["deleted_app_ids"][old] = scoped.pop(old)
            new = self.record(name=name)
            before = (self.store.root / FILENAME).read_bytes()
            registry_before = self.sim.registry.file.read_bytes()
            with patch.object(InstanceOccupancy, "lease") as lease:
                for options in ((), ("--keep-app",)):
                    with self.subTest(legacy=legacy, options=options), self.assertRaises(AtlasError) as error:
                        self.invoke("instance", "delete", name, *options)
                    self.assertEqual(error.exception.code, "ambiguous_identity")
                    self.assertIn("UUID", str(error.exception))
                    self.assertEqual({row["uuid"] for row in error.exception.details["candidates"]}, {old, new})
                lease.assert_not_called()
            self.assertEqual((self.store.root / FILENAME).read_bytes(), before)
            self.assertEqual(self.sim.registry.file.read_bytes(), registry_before)
            self.assertEqual(self.invoke("instance", "delete", old.upper())["instance_id"], old)
            self.assertIn(new, self.store.read())
            self.assertFalse(self.sim.instances.state(self.sim.registry.read())["deleted_app_ids"][old]["pending"])

    def test_library_only_override_never_opens_production_store(self):
        prod_library = self.root / "production-library"
        env = {**os.environ, "ATLAS_SIM_HOME": str(self.sim.env.home), "ATLAS_SIM_LIBRARY": str(self.sim.env.library)}
        env.pop("ATLAS_SIM_APP_INSTANCES", None)
        with patch("atlas_sim.env.DEFAULT_LIBRARY", prod_library), \
             patch("atlas_sim.app_store.DEFAULT_ROOT", self.store.root), patch.dict(os.environ, env, clear=True):
            production = Simulator(replace(self.sim.env, library=prod_library))
            record = self.invoke_on(production, "instance", "create", "production", "--profile", PROFILE)
            before = (self.store.root / FILENAME).read_bytes()
            disk = InstanceOccupancy(prod_library, record["uuid"])
            with disk.lock(create=True):
                write_json(disk.storage / "pending.json", {"sessionRoot": "/live"})
            with patch.object(AppStore, "locked", side_effect=AssertionError("opened production App store")):
                isolated = Simulator()
                self.assertIsNone(isolated.app_store)
                self.assertEqual(self.invoke_on(isolated, "instance", "list")["instances"], [])
                with self.assertRaises(AtlasError) as error:
                    self.invoke_on(isolated, "instance", "delete", record["uuid"])
                self.assertEqual(error.exception.code, "instance_not_found")
                with self.assertRaises(AtlasError) as error:
                    self.invoke_on(isolated, "instance", "sync")
                self.assertEqual(error.exception.code, "app_store_disabled")
                local = self.invoke_on(isolated, "instance", "create", "local", "--profile", PROFILE)
                self.assertEqual(local["source"], "cli")
            self.assertEqual((self.store.root / FILENAME).read_bytes(), before)
            self.assertTrue((disk.storage / "pending.json").exists())
            self.assertEqual(production.registry.instance("production")["uuid"], record["uuid"])

    def test_sync_baseline_is_independent_when_switching_to_empty_or_other_tables(self):
        identifier = self.record(name="原有 名称")
        self.invoke("instance", "sync")
        original = self.sim.registry.instance(identifier)
        second_store = AppStore(self.root / "other-app")
        second = Simulator(self.sim.env, second_store)
        self.assertEqual(self.invoke_on(second, "instance", "sync")["instances"], [])
        self.assertEqual(self.sim.registry.instance(identifier), original)
        self.assertEqual(second_store.read(), {})
        other = self.invoke_on(second, "instance", "create", "other", "--profile", PROFILE)
        self.assertEqual(set(second_store.read()), {other["uuid"]})
        self.assertEqual([row["uuid"] for row in self.invoke("instance", "sync")["instances"]], [identifier])
        self.assertEqual(self.sim.instances.state(self.sim.registry.read())["synced_app_ids"], [identifier])
        self.assertEqual(second.instances.state(self.sim.registry.read())["synced_app_ids"], [other["uuid"]])
        with self.store.locked() as tx:
            tx.apply({identifier: None})
        self.assertEqual(self.invoke("instance", "sync")["instances"], [])
        self.assertEqual(second.registry.instance("other")["uuid"], other["uuid"])

    def test_existing_app_pair_refuses_delete_from_different_library(self):
        identifier = self.record()
        self.invoke("instance", "sync")
        occupied = InstanceOccupancy(self.sim.env.library, identifier)
        with occupied.lock(create=True):
            write_json(occupied.storage / "pending.json", {"sessionRoot": "/live"})
        wrong = Simulator(replace(self.sim.env, library=self.root / "other-library"), self.store)
        for simulator, code in ((wrong, "app_scope_mismatch"), (self.sim, "instance_busy")):
            with self.assertRaises(AtlasError) as error:
                self.invoke_on(simulator, "instance", "delete", identifier)
            self.assertEqual(error.exception.code, code)
        self.assertIn(identifier, self.store.read())
        self.assertFalse(wrong.env.library.exists())

    def test_conflicting_legacy_scope_cannot_publish_binding_for_an_empty_custom_table(self):
        with self.store.locked(create=True):
            write_json(self.store.root / FILENAME, {"version": 1, "records": []})
        marker = self.store.root / BINDING
        self.assertFalse(marker.exists())
        with self.sim.registry.edit() as data:
            self.sim.instances.state(data, write=True)
        registry_before = self.sim.registry.file.read_bytes()
        table_before = (self.store.root / FILENAME).read_bytes()
        library_b = self.root / "library-b"
        wrong = Simulator(replace(self.sim.env, library=library_b), self.store)
        with self.assertRaises(AtlasError) as error:
            self.invoke_on(wrong, "instance", "sync")
        self.assertEqual(error.exception.code, "app_scope_mismatch")
        self.assertFalse(marker.exists())
        self.assertEqual((self.store.root / FILENAME).read_bytes(), table_before)
        self.assertEqual(self.sim.registry.file.read_bytes(), registry_before)
        self.assertEqual(self.invoke("instance", "sync")["instances"], [])
        bound = marker.read_bytes()
        self.assertEqual(json.loads(bound)["library_root"], str(self.sim.env.library))
        with self.assertRaises(AtlasError) as error:
            self.invoke_on(wrong, "instance", "sync")
        self.assertEqual(error.exception.code, "app_scope_mismatch")
        self.assertEqual(marker.read_bytes(), bound)

    def test_legacy_no_sync_alias_requires_evidence_and_migrates_in_its_library(self):
        legacy = self.invoke("instance", "create", "legacy-local", "--profile", PROFILE, "--no-sync-app")
        identifier = legacy["uuid"]
        with self.sim.registry.edit() as data:
            del data["instances"]["legacy-local"]["library_root"]
        occupied = InstanceOccupancy(self.sim.env.library, identifier)
        with occupied.lock(create=True):
            write_json(occupied.storage / "instance.json", {"schema": 1, "model": MODEL, "id": uuid.uuid4().hex})
        other_env = replace(self.sim.env, library=self.root / "different-library")
        wrong = Simulator(other_env, AppStore(self.root / "other-instances"))
        # A leftover lock and empty instance directory are not provenance.
        with InstanceOccupancy(other_env.library, identifier).lock(create=True):
            pass
        with self.assertRaises(AtlasError) as error:
            self.invoke_on(wrong, "instance", "delete", "legacy-local")
        self.assertEqual(error.exception.code, "instance_scope_unverified")
        self.assertNotIn("library_root", self.sim.registry.instance("legacy-local"))
        self.assertEqual(self.invoke("instance", "show", "legacy-local")["library_root"], str(self.sim.env.library))
        self.assertEqual(self.sim.registry.instance("legacy-local")["library_root"], str(self.sim.env.library))
        self.assertEqual(self.invoke("instance", "delete", identifier)["status"], "deleted")
        self.assertFalse(occupied.root.exists())

    def test_legacy_pending_delete_resumes_and_migrates_prior_disk_retirement(self):
        identifier = self.record(name="旧删除重试")
        with self.store.locked() as tx:
            tx.apply({identifier: None})
        retired = self.sim.env.library / "instances" / (".atlas-delete-" + identifier)
        retired.mkdir(mode=0o700, parents=True)
        (retired / "saved").write_text("partial deletion")
        with self.sim.registry.edit() as data:
            data["deleted_app_ids"][identifier] = {"alias": "legacy-retired", "display_name": "旧删除重试", "pending": True}
        other = Simulator(replace(self.sim.env, library=self.root / "different-library"), AppStore(self.root / "other-app"))
        with self.assertRaises(AtlasError) as error:
            self.invoke_on(other, "instance", "delete", identifier)
        self.assertEqual(error.exception.code, "instance_scope_unverified")
        self.assertTrue(self.sim.registry.read()["deleted_app_ids"][identifier]["pending"])
        self.assertTrue(retired.exists())
        with patch("atlas_sim.ownership._Locked.remove", side_effect=OSError("retry disk")):
            with self.assertRaisesRegex(OSError, "retry disk"):
                self.invoke("instance", "delete", "旧删除重试")
        data = self.sim.registry.read()
        self.assertNotIn(identifier, data["deleted_app_ids"])
        self.assertTrue(self.sim.instances.state(data)["deleted_app_ids"][identifier]["pending"])
        self.assertEqual(self.invoke("instance", "delete", "legacy-retired")["status"], "deleted")
        self.assertFalse(retired.exists())
        self.assertFalse(self.sim.instances.state(self.sim.registry.read())["deleted_app_ids"][identifier]["pending"])

    def test_legacy_unscoped_baseline_does_not_delete_or_export_an_alias_into_an_empty_table(self):
        identity = self.sim.registry.create("legacy", PROFILE)["uuid"]
        with self.sim.registry.edit() as data:
            data["synced_app_ids"].append(identity)
        self.assertEqual(self.invoke("instance", "sync")["instances"], [])
        self.assertEqual(self.sim.registry.instance("legacy")["uuid"], identity)
        self.assertEqual(self.store.read(), {})

    def test_sync_rechecks_occupancy_before_deleting_republished_tombstone(self):
        identifier = self.record()
        original = self.store.read()[identifier]
        self.invoke("instance", "delete", identifier)
        with self.store.locked() as tx:
            tx.apply({identifier: original})
        occupancy = InstanceOccupancy(self.sim.env.library, identifier)
        with occupancy.lock(create=True):
            write_json(occupancy.storage / "pending.json", {"sessionRoot": "/live"})
        with self.assertRaises(AtlasError) as error:
            self.invoke("instance", "sync")
        self.assertEqual(error.exception.code, "instance_busy")
        self.assertEqual(self.store.read(), {identifier: original})


class OccupancyAndBootTests(AppFixture):
    def test_pending_and_runtime_flock_block_up_and_both_delete_modes(self):
        identifier = self.record()
        storage = self.sim.env.library / "instances" / identifier / "storage"
        storage.mkdir(parents=True, mode=0o700)
        lock = storage / ".lock"
        lock.touch(mode=0o600)
        pending = storage / "pending.json"
        for check in ("pending", "lock"):
            if check == "pending":
                write_json(pending, {"sessionRoot": "/private/tmp/azki-b-active/session"})
            with lock.open("rb") as stream:
                if check == "lock":
                    fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with patch("atlas_sim.env.Environment.call") as runtime:
                    for command in (("up", identifier), ("instance", "delete", identifier),
                                    ("instance", "delete", identifier, "--keep-app")):
                        with self.subTest(check=check, command=command), self.assertRaises(AtlasError) as err:
                            self.invoke(*command)
                        self.assertEqual(err.exception.code, "instance_busy")
                    runtime.assert_not_called()
            pending.unlink(missing_ok=True)
        self.assertIn(identifier, self.store.read())

    def test_cli_process_identity_matches_and_stale_identity_does_not_block(self):
        identifier = self.record()
        owner = InstanceOccupancy(self.sim.env.library, identifier)
        item = {"session": str(self.root / "nonexistent"), "id": str(uuid.uuid4()), "helper_pid": os.getpid(),
                "helper_identity": process_identity(os.getpid())}
        with owner.lock(create=True) as held:
            held.write(item)
        self.assertEqual(self.real_cli("up", identifier, separate_home=True)[1]["error"]["code"], "instance_busy")
        self.assertEqual(self.real_cli("instance", "delete", identifier)[1]["error"]["code"], "instance_busy")
        with owner.lock() as held:
            held.write({**item, "helper_identity": {"uid": os.getuid(), "launch": "old PID identity"}})
        self.assertEqual(self.invoke("instance", "delete", identifier)["status"], "deleted")

    def test_legacy_native_app_helper_pid_blocks_cli(self):
        identifier = self.record()
        occupancy = InstanceOccupancy(self.sim.env.library, identifier)
        with occupancy.lock(create=True):
            write_json(occupancy.root / ".owner.json", {
                "version": 1, "owner": "app", "instanceID": identifier, "library": str(self.sim.env.library),
                "session": None, "sessionID": None, "helperPID": os.getpid(), "updatedAt": time.time()})
        self.assertEqual(self.real_cli("up", identifier)[1]["error"]["code"], "instance_busy")
        self.assertEqual(self.real_cli("instance", "delete", identifier)[1]["error"]["code"], "instance_busy")

    def test_swift_app_reservation_blocks_up_and_delete_before_start_and_during_teardown(self):
        identifier = self.record()
        occupancy = InstanceOccupancy(self.sim.env.library, identifier)
        planned = self.root / "azki-b-planned" / "session"
        stopped = self.root / "azki-sim-stopped"
        descriptor = make_session(stopped)
        for window, session, session_id in (("before start", planned, None), ("teardown", stopped, descriptor["id"]),
                                            ("sessionless recovery", None, None)):
            with self.subTest(window=window), occupancy.lock(create=True):
                marker = {"version": 1, "owner": "app", "instanceID": identifier, "library": str(self.sim.env.library),
                          "session": str(session) if session else None, "sessionID": session_id, "helperPID": None,
                          "appPID": os.getpid(), "ownerPID": os.getpid(), "updatedAt": time.time()}
                write_json(occupancy.root / ".owner.json", marker)
            if session:
                self.assertFalse((session / "control.sock").exists())
            self.assertFalse((occupancy.storage / "pending.json").exists())
            for command in (("up", identifier), ("instance", "delete", identifier),
                            ("instance", "delete", identifier, "--keep-app")):
                with self.subTest(window=window, command=command):
                    code, result = self.real_cli(*command, separate_home=True)
                    self.assertEqual((code, result["error"]["code"]), (1, "instance_busy"))
            self.assertEqual(json.loads((occupancy.root / ".owner.json").read_bytes()), marker)
            self.assertIn(identifier, self.store.read())

    def test_app_identity_prevents_unidentified_pid_alias_from_bypassing_a_mismatch(self):
        identifier = self.record()
        occupancy = InstanceOccupancy(self.sim.env.library, identifier)
        identity = _identity(process_identity(os.getpid()))
        with occupancy.lock(create=True) as held:
            marker = {"version": 1, "owner": "app", "instanceID": identifier, "library": str(self.sim.env.library),
                      "session": None, "sessionID": None, "helperPID": None, "updatedAt": time.time(),
                      "appPID": os.getpid(), "ownerPID": os.getpid(), "appIdentity": identity}
            write_json(occupancy.root / ".owner.json", marker)
            with self.assertRaises(AtlasError) as error:
                held.require_idle(process_identity)
            self.assertEqual(error.exception.code, "instance_busy")
            marker["appIdentity"] = _identity({"uid": os.geteuid(), "launch": "previous process"})
            write_json(occupancy.root / ".owner.json", marker)
            held.require_idle(process_identity)

    def test_owner_pid_and_legacy_pid_still_block_without_a_helper(self):
        identifier = self.record()
        occupancy = InstanceOccupancy(self.sim.env.library, identifier)
        with occupancy.lock(create=True) as held:
            marker = {"version": 1, "owner": "app", "instanceID": identifier, "library": str(self.sim.env.library),
                      "session": None, "sessionID": None, "updatedAt": time.time()}
            for key in ("ownerPID", "pid"):
                with self.subTest(key=key):
                    write_json(occupancy.root / ".owner.json", {**marker, key: os.getpid()})
                    with self.assertRaises(AtlasError) as error:
                        held.require_idle(process_identity)
                    self.assertEqual(error.exception.code, "instance_busy")
                    write_json(occupancy.root / ".owner.json", {**marker, key: os.getpid(), "updatedAt": 1})
                    held.require_idle(process_identity)

    def test_launch_claim_blocks_other_process_until_prepare_unwinds(self):
        identifier = self.record()
        occupancy = InstanceOccupancy(self.sim.env.library, identifier)

        def runtime(action, *args, **kwargs):
            if action == "instance-parameters":
                return {"start_options": {"skipOOBE": True}}
            self.assertEqual(action, "prepare-bundled")
            owner = json.loads((occupancy.root / ".owner.json").read_bytes())
            self.assertEqual(owner["instanceID"], identifier)
            self.assertEqual(owner["owner"], "cli")
            self.assertIsNone(owner["sessionID"])
            self.assertIsNone(owner["helperPID"])
            self.assertEqual(owner["session"], str(Path(args[args.index("--session-root") + 1]) / "session"))
            for command in (("up", identifier), ("instance", "delete", identifier)):
                code, result = self.real_cli(*command, separate_home=True)
                self.assertEqual((code, result["error"]["code"]), (1, "instance_busy"))
            raise AtlasError("staged_stop", "finish the preparation test")

        with patch("atlas_sim.env.Environment.call", side_effect=runtime), self.assertRaisesRegex(AtlasError, "preparation test"):
            self.invoke("up", identifier)
        self.assertFalse((occupancy.root / ".owner.json").exists())
        self.assertEqual(self.sim.registry.read()["sessions"], {})

    def test_app_default_profile_and_per_field_boot_precedence(self):
        identity = {"serial": "FROM-APP", "address": "02:11:22:33:44:55"}
        identifier = self.record(skipOOBE=False, virtualIdentity=identity)
        selected = []
        instance_root = self.sim.env.library / "instances" / identifier
        external = instance_root / "external-settings.json"
        runtime_options = {"skipOOBE": True}

        def runtime(action, *args, **kwargs):
            if action == "instance-parameters":
                return {"start_options": runtime_options, "model": MODEL}
            selected.append(args)
            raise AtlasError("verified", "captured actual prepare parameters")

        with patch("atlas_sim.env.Environment.call", side_effect=runtime):
            with self.assertRaisesRegex(AtlasError, "captured"):
                self.invoke("up", identifier)
            write_json(external, {"schema": 1, "virtualIdentity": {
                "serial": "FROM-FILE", "address": "02:22:33:44:55:66"}})
            runtime_options["virtualIdentity"] = json.loads(external.read_text())["virtualIdentity"]
            with self.assertRaisesRegex(AtlasError, "captured"):
                self.invoke("up", identifier)
            write_json(external, {"schema": 1, "skipOOBE": True, "virtualIdentity": runtime_options["virtualIdentity"]})
            with self.assertRaisesRegex(AtlasError, "captured"):
                self.invoke("up", identifier, "--profile", OTHER_PROFILE)
            with self.assertRaisesRegex(AtlasError, "captured"):
                self.invoke("up", identifier, "--no-skip-oobe", "--virtual-serial", "FROM-CLI",
                            "--virtual-address", "02:33:44:55:66:77")
        self.assertEqual([args[args.index("--profile-id") + 1] for args in selected],
                         [PROFILE, PROFILE, OTHER_PROFILE, PROFILE])
        self.assertEqual(["--skip-oobe" in args for args in selected], [False, False, True, False])
        self.assertEqual([args[args.index("--virtual-serial") + 1] for args in selected],
                         ["FROM-APP", "FROM-FILE", "FROM-FILE", "FROM-CLI"])
        self.assertTrue(all(args[args.index("--instance-id") + 1] == identifier for args in selected))

    def test_unselected_app_profile_requires_explicit_profile_and_esp32_always_refuses(self):
        identifier = self.record(selectedProfileID=None)
        esp32 = self.record(bluetoothMode="esp32", esp32Port="/dev/cu.port")
        with patch("atlas_sim.env.Environment.call", side_effect=AtlasError("preflight", "resolved profile")) as runtime:
            for key, args, code in ((identifier, (), "profile_required"),
                                    (esp32, ("--profile", PROFILE), "esp32_mode")):
                with self.subTest(code=code), self.assertRaises(AtlasError) as err:
                    self.invoke("up", key, *args)
                self.assertEqual(err.exception.code, code)
            runtime.assert_not_called()
            with self.assertRaisesRegex(AtlasError, "resolved profile"):
                self.invoke("up", identifier, "--profile", OTHER_PROFILE)
            self.assertEqual(runtime.call_args.args, ("instance-parameters", "--instance-id", identifier,
                                                      "--profile-id", OTHER_PROFILE))

    def test_xring_ignores_inherited_identity_and_rejects_explicit_identity_before_claim(self):
        model = "miwear.watch.o62m"
        profile = model + "@1.0.0"
        identity = {"serial": "AZKI-SERIAL", "address": "02:11:22:33:44:55"}
        identifier = self.record(model=model, selectedProfileID=profile, virtualIdentity=identity, skipOOBE=False)
        occupancy = InstanceOccupancy(self.sim.env.library, identifier)
        with patch("atlas_sim.env.Environment.call") as runtime:
            for override in (("--virtual-serial", identity["serial"]), ("--virtual-address", identity["address"]),
                             ("--virtual-serial", identity["serial"], "--virtual-address", identity["address"])):
                with self.subTest(override=override), self.assertRaisesRegex(AtlasError, "XRing O62M"):
                    self.invoke("up", identifier, *override)
            runtime.assert_not_called()
        self.assertFalse(occupancy.root.exists())

        def runtime(action, *args, **kwargs):
            if action == "instance-parameters":
                return {"start_options": {"skipOOBE": True}, "model": model}
            self.assertEqual(action, "prepare-bundled")
            self.assertIn("--no-skip-oobe", args)
            self.assertNotIn("--virtual-serial", args)
            self.assertNotIn("--virtual-address", args)
            raise AtlasError("verified", "captured XRing arguments")

        with patch("atlas_sim.env.Environment.call", side_effect=runtime), self.assertRaisesRegex(AtlasError, "captured XRing"):
            self.invoke("up", identifier)

    def no_virtual_peer(self, identifier, profile, *, will_start):
        transaction = "r-" + identifier.replace("-", "")

        def runtime(action, *args, **kwargs):
            if action == "instance-parameters":
                return {"start_options": {"skipOOBE": True}, "model": MODEL}
            if action == "instance-storage-finish":
                session = Path(args[args.index("--session") + 1])
                receipt = {"ok": True, "version": 1, "instanceID": identifier, "transactionID": transaction,
                           "committed": False, "consistency": "previous-snapshot-preserved", "previousRevision": None,
                           "revision": None, "reason": "prepared-session-never-started"}
                write_json(session / "instance-storage-result.json", receipt)
                return receipt
            self.assertEqual(action, "prepare-bundled")
            self.assertIn("--virtual-serial", args)
            self.assertIn("--virtual-address", args)
            session = Path(args[args.index("--session-root") + 1]) / "session"
            descriptor = make_session(session)
            binding = {"available": True, "instanceID": identifier, "transactionID": transaction,
                       "profileID": profile, "libraryRoot": str(self.sim.env.library), "sessionRoot": str(session),
                       "previousRevision": None, "virtualPeerEnabled": False}
            digest = "a" * 64
            descriptor.update(approvalDigest=digest, skipOOBE=True, instanceStorage=binding, profileID=profile)
            write_json(session / "instance-storage.json", binding)
            write_json(session / "session.json", descriptor)
            if will_start:
                (session / "control.sock").touch()
            return {**descriptor, "identityDigest": digest, "executionApproved": True}

        return runtime

    def test_non_xring_without_virtual_peer_starts_with_inherited_app_identity(self):
        profile = MODEL + "@4.100.071"
        identity = {"serial": "FROM-APP", "address": "02:11:22:33:44:55"}
        identifier = self.record(selectedProfileID=profile, virtualIdentity=identity)
        with (
            patch("atlas_sim.env.Environment.call", side_effect=self.no_virtual_peer(identifier, profile, will_start=True)),
            patch("atlas_sim.session.subprocess.Popen", return_value=MagicMock(pid=41200)),
            patch("atlas_sim.session.reap_in_background"),
            patch("atlas_sim.session.process_identity", return_value=None),
            patch("atlas_sim.session._start", return_value={"generation": 17}) as start,
            patch("atlas_sim.vision.wait_stable_frame", return_value=5),
        ):
            self.assertEqual(self.invoke("up", identifier)["status"], "started")
        start.assert_called_once()
        self.assertEqual(self.store.read()[identifier]["virtualIdentity"], identity)

    def test_non_xring_without_virtual_peer_refuses_explicit_identity_and_rolls_back_preparation(self):
        profile = MODEL + "@4.100.071"
        identifier = self.record(selectedProfileID=profile)
        with (
            patch("atlas_sim.env.Environment.call",
                  side_effect=self.no_virtual_peer(identifier, profile, will_start=False)) as runtime,
            patch("atlas_sim.session.subprocess.Popen") as launch,
        ):
            with self.assertRaisesRegex(AtlasError, "does not support --virtual-serial") as error:
                self.invoke("up", identifier, "--virtual-serial", "MANUAL", "--virtual-address", "02:11:22:33:44:55")
        self.assertEqual(error.exception.code, "virtual_identity_unsupported")
        self.assertNotIn("cleanup_error", error.exception.details)
        self.assertEqual([call.args[0] for call in runtime.call_args_list],
                         ["instance-parameters", "prepare-bundled", "instance-storage-finish"])
        launch.assert_not_called()
        self.assertEqual(self.sim.registry.read()["sessions"], {})
        self.assertFalse((self.sim.env.library / "instances" / identifier / ".owner.json").exists())
        self.assertEqual(list(self.root.glob("atl-*")), [])

    def test_cross_model_override_refuses_before_claim_but_same_model_version_is_allowed(self):
        app_id = self.record(selectedProfileID=None)
        local = self.invoke("instance", "create", "local", "--profile", PROFILE, "--no-sync-app")
        wrong = "miwear.watch.q66tc@1.2.1"
        with patch("atlas_sim.env.Environment.call") as runtime, patch.object(InstanceOccupancy, "lease") as lease:
            for target in (app_id, local["uuid"]):
                with self.subTest(target=target), self.assertRaises(AtlasError) as error:
                    self.invoke("up", target, "--profile", wrong)
                self.assertEqual(error.exception.code, "profile_model_mismatch")
                self.assertEqual(error.exception.details["instance_model"], MODEL)
            lease.assert_not_called()
            runtime.assert_not_called()
        self.assertEqual(self.sim.registry.read()["sessions"], {})
        with patch("atlas_sim.env.Environment.call", side_effect=[
                {"start_options": {"skipOOBE": True}, "model": MODEL}, AtlasError("verified", "same model")]) as runtime:
            with self.assertRaisesRegex(AtlasError, "same model"):
                self.invoke("up", app_id, "--profile", OTHER_PROFILE)
        prepared = runtime.call_args.args
        self.assertEqual(prepared[0], "prepare-bundled")
        self.assertEqual(prepared[prepared.index("--profile-id") + 1], OTHER_PROFILE)


class GuiTests(AppFixture):
    def gui(self, tag, identifier, *, direct=False, binding=None, status=None, private=True, unlisted=False, bound=True):
        root = self.root / (("manual-" if unlisted else "azki-sim-" if direct else "azki-b-") + tag)
        if not direct:
            root.mkdir(mode=0o700)
        session = root if direct else root / "session"
        manifest = make_session(session)
        instance_storage = {"instanceID": identifier, "sessionRoot": str(session), "profileID": PROFILE,
                            "libraryRoot": str(self.sim.env.library)}
        instance_storage.update(binding or {})
        descriptor = {**manifest, "profileID": PROFILE}
        if bound:
            descriptor["instanceStorage"] = instance_storage
        write_json(session / "session.json", descriptor)
        if not private:
            root.chmod(0o755)
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        node = session / "control.sock"
        listener.bind(str(node))
        node.chmod(0o600)
        listener.listen()
        listener.settimeout(.05)
        state = {"id": manifest["id"], "profileID": PROFILE, "state": "running",
                 "hostProcessRunning": True, "generation": 21}
        state.update(status or {})
        received = []
        stopped = threading.Event()

        def serve():
            while not stopped.is_set():
                try:
                    connection, _ = listener.accept()
                except TimeoutError:
                    continue
                with connection, connection.makefile("rb") as stream:
                    connection.settimeout(.5)
                    line = stream.readline()
                    if line:
                        request = json.loads(line)
                        received.append(request["command"])
                        result = {"ok": True, "result": state if request["command"] == "status" else {"value": 46}}
                        try:
                            connection.sendall(json.dumps(result).encode() + b"\n")
                        except BrokenPipeError:
                            pass

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()

        def close():
            stopped.set()
            thread.join(timeout=1)
            listener.close()

        self.addCleanup(close)
        return session, manifest["id"], received

    def test_discovery_uses_exact_library_instance_session_and_profile(self):
        first = self.record(name="客厅 手环")
        second = self.record(name="书房 手环")
        other = str(uuid.uuid4())
        session, session_id, _ = self.gui("one", first)
        direct, direct_id, _ = self.gui("two", second, direct=True)
        _, orphan_id, _ = self.gui("orphan", other)
        self.gui("other-lib", first, binding={"libraryRoot": str(self.sim.env.library) + "-other"})
        self.gui("other-case", first, binding={"libraryRoot": str(self.sim.env.library).upper()})
        self.gui("replace", first, binding={"sessionRoot": str(session)})
        self.gui("wrong-uuid", first, status={"id": str(uuid.uuid4())})
        self.gui("wrong-profile", first, status={"profileID": OTHER_PROFILE})
        self.gui("stopped", first, status={"state": "stopped", "hostProcessRunning": False})
        self.gui("not-private", first, private=False)
        (self.root / "azki-b-link").symlink_to(session.parent)
        rows = {item["id"]: item for item in self.invoke("ps")["sessions"]}
        self.assertEqual(set(rows), {session_id, direct_id, orphan_id})
        self.assertEqual(tuple(rows[session_id][field] for field in ("owner", "borrowed", "instance_id", "display_name", "session")),
                         ("app", True, first, "客厅 手环", str(session)))
        self.assertEqual((rows[direct_id]["instance_id"], rows[direct_id]["session"]), (second, str(direct)))
        self.assertEqual((rows[orphan_id]["instance_id"], rows[orphan_id]["display_name"]), (other, None))
        with self.assertRaises(AtlasError):
            self.invoke("status", "不存在 手环")
        self.assertEqual(self.sim.registry.read()["sessions"], {})

    def test_same_uid_peer_is_required(self):
        identifier = self.record()
        _, _, received = self.gui("peer", identifier)
        with patch("atlas_sim.client.peer_identity", return_value=(os.getpid(), os.getuid() + 1)):
            self.assertEqual(self.invoke("ps")["sessions"], [])
        self.assertEqual(received, [])

    def test_ps_combines_owned_and_discovered_sessions(self):
        identifier = self.record()
        _, session_id, _ = self.gui("discover", identifier)
        owned = {"alias": "owned", "id": str(uuid.uuid4()), "borrowed": False,
                 "instance_id": None, "session": str(self.root / "owned")}
        self.sim.registry.claim_session(owned)
        rows = {item["id"]: item for item in self.invoke("ps")["sessions"]}
        self.assertEqual((rows[owned["id"]]["owner"], rows[owned["id"]]["display_name"]), ("cli", "owned"))
        self.assertEqual((rows[session_id]["owner"], rows[session_id]["borrowed"]), ("app", True))

    def test_discovered_gui_identity_overrides_an_owned_label_on_the_same_session(self):
        identifier = self.record()
        directory, session_id, received = self.gui("conflicting-owner", identifier)
        self.sim.registry.claim_session({"alias": "stale-owned-label", "id": session_id, "borrowed": False,
                                         "instance_id": identifier, "session": str(directory), "phase": "running"})
        sessions = self.invoke("ps")["sessions"]
        self.assertEqual([(item["id"], item["owner"]) for item in sessions], [(session_id, "app")])
        with self.assertRaises(AtlasError) as error:
            self.invoke("down", "stale-owned-label")
        self.assertEqual(error.exception.code, "borrowed_session")
        self.assertEqual(set(received), {"status"})

    def test_same_name_across_cli_and_gui_is_ambiguous_for_reads_and_lifecycle(self):
        identifier = self.record(name="desk")
        _, gui_id, received = self.gui("desk", identifier)
        cli_id = str(uuid.uuid4())
        self.sim.registry.claim_session({"alias": "desk", "id": cli_id, "borrowed": False, "instance_id": None,
                                         "session": str(self.root / "owned"), "phase": "stopped",
                                         "stopped": {"id": cli_id, "state": "stopped"}})
        for command in (("status", "desk"), ("down", "desk"), ("reboot", "desk"), ("attach", "desk"),
                        ("snapshot", "restore", "desk", "base"), ("instance", "delete", "desk"),
                        ("-s", "desk", "adc", "get")):
            with self.subTest(command=command), self.assertRaises(AtlasError) as error:
                self.invoke(*command)
            self.assertEqual(error.exception.code, "ambiguous_identity")
            self.assertEqual({item["id"] for item in error.exception.details["candidates"]}, {cli_id, gui_id})
        self.assertEqual(self.invoke("status", cli_id)["id"], cli_id)
        self.assertEqual(self.invoke("status", gui_id)["id"], gui_id)
        self.assertEqual(set(received), {"status"})

    def test_auto_attach_is_idempotent_and_coexists_with_synchronized_alias(self):
        identifier = self.record()
        self.invoke("instance", "sync")
        instance = self.sim.registry.instance(identifier)
        session, session_id, _ = self.gui("auto", identifier)
        first = self.invoke("attach", "--auto")["sessions"]
        self.assertEqual(first, self.invoke("attach", "--auto")["sessions"])
        self.assertEqual(first, [self.invoke("attach", "客厅 手环")])
        self.assertEqual(first, [self.invoke("attach", identifier.upper())])
        self.assertEqual(first, [self.invoke("attach", str(session.parent))])
        self.assertEqual(self.sim.registry.session(instance["alias"])["id"], session_id)
        self.assertEqual(self.sim.registry.instance(identifier)["uuid"], identifier)
        self.assertEqual(len(self.invoke("ps")["sessions"]), 1)
        self.assertEqual(self.invoke("status", "客厅 手环")["id"], session_id)

    def test_explicit_alias_can_share_instance_uuid_and_detach_removes_only_registration(self):
        identifier = self.record()
        self.invoke("instance", "sync")
        session, session_id, received = self.gui("detach", identifier)
        self.invoke("attach", str(session), "--alias", "gui")
        instance = self.sim.registry.instance(identifier)
        self.assertEqual(self.sim.registry.session(instance["alias"])["alias"], "gui")
        self.assertEqual(self.invoke("detach", "gui")["sessionID"], session_id)
        self.assertEqual(self.sim.registry.read()["sessions"], {})
        self.assertEqual(self.invoke("status", "客厅 手环")["session"]["id"], session_id)
        self.assertTrue(received)
        self.assertEqual(set(received), {"status"})

    def test_explicit_path_borrows_privately_without_discovery_or_matching_library(self):
        identifier = self.record()
        for tag, bound in (("foreign", True), ("legacy", False)):
            session, session_id, received = self.gui(tag, identifier, direct=True, unlisted=True, bound=bound,
                                                     binding={"libraryRoot": str(self.root / "other-library")})
            with self.subTest(tag=tag), patch.object(self.sim, "_discovered", side_effect=AssertionError("discovery called")):
                item = self.invoke("attach", str(session), "--alias", tag)
                self.assertTrue(item["borrowed"])
                self.assertIsNone(item["instance_id"])
                self.assertEqual(item["id"], session_id)
            self.assertEqual(self.invoke("status", tag)["id"], session_id)
            self.assertIn(session_id, {item["id"] for item in self.invoke("ps")["sessions"]})
            for command in (("down", tag), ("reboot", tag), ("instance", "delete", tag), ("snapshot", "restore", tag, "base")):
                with self.assertRaises(AtlasError) as error:
                    self.invoke(*command)
                self.assertEqual(error.exception.code, "borrowed_session")
            with self.assertRaises(AtlasError) as error:
                self.invoke("param", "list", "--instance", tag)
            self.assertEqual(error.exception.code, "persistent_required")
            self.assertEqual(self.invoke("detach", tag)["sessionID"], session_id)
            self.assertEqual(set(received), {"status"})
        with self.assertRaises(AtlasError) as error:
            self.invoke("attach", "客厅 手环")
        self.assertEqual(error.exception.code, "session_not_found")

    def test_explicit_path_authenticates_directory_socket_peer_and_session_id(self):
        identifier = self.record()
        private, _, received = self.gui("peer-test", identifier, direct=True, unlisted=True)
        public, _, _ = self.gui("public", identifier, direct=True, private=False, unlisted=True)
        mismatch, _, _ = self.gui("wrong-id", identifier, direct=True, unlisted=True, status={"id": str(uuid.uuid4())})
        for directory, expected in ((public, "unsafe_directory"), (mismatch, "invalid_response")):
            with self.subTest(directory=directory), self.assertRaises(AtlasError) as error:
                self.invoke("attach", str(directory))
            self.assertEqual(error.exception.code, expected)
        with patch("atlas_sim.client.peer_identity", return_value=(os.getpid(), os.getuid() + 1)):
            with self.assertRaises(AtlasError) as error:
                self.invoke("attach", str(private))
            self.assertEqual(error.exception.code, "peer_identity")
        self.assertEqual(received, [])
        self.assertEqual(self.sim.registry.read()["sessions"], {})

    def test_explicit_path_can_reborrow_the_same_registered_session_after_switching_libraries(self):
        identifier = self.record()
        directory, session_id, _ = self.gui("switch", identifier)
        attached = self.invoke("attach", "客厅 手环")
        self.assertEqual(attached["instance_id"], identifier)
        other = Simulator(replace(self.sim.env, library=self.root / "other-library"),
                          AppStore(self.root / "other-app"))
        borrowed = self.invoke_on(other, "attach", str(directory))
        self.assertEqual(borrowed["id"], session_id)
        self.assertIsNone(borrowed["instance_id"])
        self.assertEqual(self.invoke_on(other, "status", borrowed["alias"])["id"], session_id)
        with self.assertRaises(AtlasError) as error:
            self.invoke_on(other, "down", borrowed["alias"])
        self.assertEqual(error.exception.code, "borrowed_session")

    def test_restart_replaces_stale_borrowed_handle_without_retargeting_old_session_uuid(self):
        identifier = self.record()
        old, old_id, _ = self.gui("previous", identifier)
        self.invoke("attach", "--auto")
        (old / "control.sock").unlink()
        _, new_id, _ = self.gui("restarted", identifier)
        self.assertEqual(self.invoke("status", "客厅 手环")["id"], new_id)
        with self.assertRaises(AtlasError):
            self.invoke("status", old_id)
        self.assertEqual(self.invoke("attach", "--auto")["sessions"][0]["id"], new_id)
        self.assertEqual(self.sim.registry.session(identifier)["id"], new_id)

    def test_unregistered_borrowing_and_ownership_gates(self):
        identifier = self.record()
        session, session_id, received = self.gui("gate", identifier)
        self.assertEqual(self.invoke("status", "客厅 手环")["id"], session_id)
        self.assertEqual(self.invoke("-s", identifier, "adc", "get"), {"value": 46})
        for command in (("down", "客厅 手环"), ("reboot", identifier.upper()),
                        ("snapshot", "restore", identifier, "old"), ("instance", "delete", identifier),
                        ("instance", "delete", identifier, "--keep-app")):
            with self.subTest(command=command), self.assertRaisesRegex(AtlasError, "original App") as err:
                self.invoke(*command)
            self.assertEqual(err.exception.code, "borrowed_session")
        self.assertFalse(self.sim.registry.read()["sessions"])
        self.assertTrue((session / "control.sock").exists())
        self.assertEqual(set(received), {"status", "pmu-adc-get"})

    def test_borrowed_parameters_use_actual_profile_and_unpinned_environment(self):
        identifier = self.record(selectedProfileID=OTHER_PROFILE)
        directory, _, received = self.gui("param", identifier)
        with patch("atlas_sim.env.Environment.call", autospec=True, return_value={"start_options": {}}) as runtime:
            self.invoke("param", "set", "--instance", "客厅 手环", "boot.skipOOBE", "false")
            env, *args = runtime.call_args.args
            self.assertIs(env, self.sim.env)
            self.assertEqual(args, ["instance-parameters", "--instance-id", identifier, "--profile-id", PROFILE,
                                    "--session", str(directory), "--set", '{"boot.skipOOBE": false}'])
        self.assertEqual(params.parameters(self.sim, identifier, live=True), {"value": 46})
        self.assertIn("live-get", received)

    def test_control_listener_blocks_instance_even_without_valid_helper_pid(self):
        identifier = self.record()
        directory, session_id, _ = self.gui("socket-owner", identifier, binding={"libraryRoot": "/not-this-library"})
        occupancy = InstanceOccupancy(self.sim.env.library, identifier)
        with occupancy.lock(create=True) as held:
            held.write({"session": str(directory), "id": session_id})
        with self.assertRaises(AtlasError) as err:
            self.invoke("instance", "delete", identifier)
        self.assertEqual(err.exception.code, "instance_busy")
