import base64
import hashlib
import json
import os
from pathlib import Path
import socket
import struct
import threading
import time
import unittest
import uuid
from unittest.mock import MagicMock, patch
import zlib

from support import environment, fixture, make_session, private_file, simulator_at
from atlas_sim import AtlasError, Deadline, write_json
from atlas_sim import debug, logs, mcp_server, vision
from atlas_sim.client import Client


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = fixture()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name).resolve()
        self.session = self.base / "session"
        make_session(self.session)
        self.client = Client(self.session)
        self.run = self.session / "m-000000000000"
        self.run.mkdir(mode=0o700)
        self.state = {"runRoot": str(self.run), "generation": 12, "hostProcessRunning": True}

    def test_byte_zero_export_distinguishes_empty_and_missing(self):
        payload = b"boot-start\n" + b"x" * (logs.CHUNK * 9) + b"final-eof"
        private_file(self.run, "uart0.log", payload)
        private_file(self.run, "uart1.log", b"")
        out = self.base / "export"
        result = logs.export(self.client, self.state, out)
        self.assertTrue(result["complete"])
        self.assertEqual((out / "uart0.log").read_bytes(), payload)
        self.assertEqual(result["files"]["uart0.log"]["bytes"], len(payload))
        self.assertFalse(result["files"]["uart1.log"]["missing"])
        self.assertTrue(result["files"]["uart2.log"]["missing"])
        self.assertFalse((out / "uart2.log").exists())

    def test_run_root_and_regular_log_security(self):
        for invalid in (self.base, self.run / "nested", str(self.run) + "/"):
            with self.subTest(invalid=invalid), self.assertRaises(AtlasError):
                logs.read(self.client, {"runRoot": str(invalid)})
        outside = self.base / "outside"
        outside.write_bytes(b"outside")
        for kind in ("symlink", "hardlink", "fifo"):
            node = self.run / "uart0.log"
            if kind == "symlink":
                node.symlink_to(outside)
            elif kind == "hardlink":
                os.link(outside, node)
            else:
                os.mkfifo(node)
            with self.subTest(kind=kind), self.assertRaises((AtlasError, OSError)):
                logs.read(self.client, self.state)
            node.unlink()

    def test_wait_regex_across_chunks_and_file_reset(self):
        private_file(self.run, "uart0.log", b"." * (logs.CHUNK - 2) + b"BE" + b"GIN\nEND")
        self.assertEqual(logs.wait_log(self.client, self.state, r"BEGIN\n(END)")["groups"], ["END"])
        node = self.run / "uart0.log"
        node.write_bytes(b"obsolete prefix")
        for rotate in (False, True):
            def update():
                if rotate:
                    node.rename(self.run / "old.log")
                node.write_bytes(b"ready after reset")
            worker = threading.Timer(.02, update)
            worker.start()
            try:
                self.assertEqual(logs.wait_log(self.client, self.state, r"^ready", timeout=1)["match"], "ready")
            finally:
                worker.join()
            node.write_bytes(b"obsolete prefix")

    def test_legacy_broker_associates_distinct_uuid_and_falls_back_when_unverified(self):
        broker = self.session / "native-broker"
        broker.mkdir(mode=0o700)
        digest = "a" * 64
        write_json(self.session / "session.json", {**self.client.descriptor, "approvalDigest": digest})
        self.client = Client(self.session)
        broker_id = str(uuid.uuid4())
        self.assertNotEqual(broker_id, self.client.id)
        config = {"version": 1, "id": broker_id, "run": self.run.name, "approvalDigest": digest}
        state = {"version": 1, "id": broker_id, "run": self.run.name, "state": "running"}
        write_json(broker / "config.json", config)
        write_json(broker / "state.json", state)
        private_file(self.run, "uart0.log", b"legacy")
        self.assertEqual(logs.read(self.client, {})["source"], "broker_config")
        data = b"head"
        old = {"version": 2, "streamID": "1:2", "nextOffset": len(data), "skippedBytes": 0,
               "missing": False, "hasMore": False, "reset": True, "dataBase64": base64.b64encode(data).decode()}
        for mismatch in ("digest", "id", "run", "state-missing"):
            write_json(broker / "config.json", {**config, **({"approvalDigest": "b" * 64} if mismatch == "digest" else {})})
            write_json(broker / "state.json", {**state,
                **({"id": self.client.id} if mismatch == "id" else {}),
                **({"run": "m-111111111111"} if mismatch == "run" else {})})
            if mismatch == "state-missing":
                (broker / "state.json").unlink()
            with self.subTest(mismatch=mismatch), patch.object(self.client, "request", return_value=old):
                result = logs.read(self.client, {})
                self.assertEqual(result["source"], "bridge_limited")
                self.assertEqual(result["text"], "head")
                self.assertFalse(result["complete"])

    def test_status_distinguishes_explicit_null_run_root_from_old_missing_field(self):
        broker = self.session / "native-broker"
        broker.mkdir(mode=0o700)
        digest = "a" * 64
        write_json(self.session / "session.json", {**self.client.descriptor, "approvalDigest": digest})
        self.client = Client(self.session)
        broker_id = str(uuid.uuid4())
        write_json(broker / "config.json", {"version": 1, "id": broker_id, "run": self.run.name, "approvalDigest": digest})
        write_json(broker / "state.json", {"version": 1, "id": broker_id, "run": self.run.name, "state": "running"})
        private_file(self.run, "uart0.log", b"older direct log")
        sim = simulator_at(self.base)
        sim.registry.attach({"alias": "gui", "id": self.client.id, "borrowed": True,
                             "session": str(self.session), "phase": "attached"})
        raw = {"generation": 4, "hostProcessRunning": True}
        for extra, present, source, text in (({}, False, "broker_config", "older direct log"),
                                              ({"runRoot": None}, True, "bridge_limited", "live bridge")):
            with self.subTest(extra=extra), patch.object(sim, "client_for", return_value=self.client), \
                 patch.object(self.client, "request", side_effect=[{**raw, **extra}, {**raw, **extra}, {"text": "live bridge"}]):
                observed = sim.status("gui")
                self.assertIs(observed["run_root_present"], present)
                self.assertIsNone(observed["runRoot"])
                result = logs.read(self.client, observed)
                self.assertEqual((result["source"], result["text"]), (source, text))

    def test_legacy_text_wait_polls_unchanged_and_rolling_windows(self):
        def window(text):
            return {"name": "uart0.log", "text": text, "truncated": True}

        replies = [window("older window RE"), window("older window RE"), window("window READY later")]
        with patch.object(self.client, "request", side_effect=replies) as request:
            result = logs.wait_log(self.client, {"runRoot": None}, r"READY (later)", timeout=1)
        self.assertEqual(result["groups"], ["later"])
        self.assertFalse(result["complete"])
        self.assertFalse(result["missing_verified"])
        self.assertEqual(request.call_count, 3)
        self.assertEqual(request.call_args.args[1], {"name": "uart0.log"})

    def test_legacy_text_cursor_distinguishes_append_rotation_and_existing_empty(self):
        windows = [{"text": ""}, {"text": "", "truncated": False}, {"text": "first"},
                   {"text": "first added"}, {"text": "first added"}, {"text": "rotated"}]
        with patch.object(self.client, "request", side_effect=windows):
            cursor = logs.Cursor(self.client, "uart0.log", None)
            self.assertEqual(cursor.read(), (b"", True, False))
            self.assertTrue(cursor.missing)
            self.assertEqual(cursor.read(), (b"", True, False))
            self.assertFalse(cursor.missing)
            self.assertEqual(cursor.read(), (b"first", False, False))
            self.assertEqual(cursor.read(), (b" added", False, False))
            self.assertEqual(cursor.read(), (b"", False, False))
            self.assertEqual(cursor.read(), (b"rotated", True, False))
            self.assertFalse(cursor.complete)

    def test_archive_atomic_publish_rejects_unrelated_directory_and_generation(self):
        private_file(self.run, "uart0.log", b"archive source")
        destination = self.base / "unrelated"
        destination.mkdir(mode=0o700)
        private_file(destination, "uart0.log", b"unrelated data")
        with self.assertRaisesRegex(AtlasError, "Cannot verify log archive"):
            logs.export(self.client, self.state, destination)
        self.assertEqual((destination / "uart0.log").read_bytes(), b"unrelated data")
        self.assertEqual(set(p.name for p in destination.iterdir()), {"uart0.log"})
        target = self.base / "complete"
        report = logs.export(self.client, self.state, target)
        self.assertEqual(logs.export(self.client, self.state, target), report)
        with self.assertRaisesRegex(AtlasError, "session and generation"):
            logs.export(self.client, {**self.state, "generation": 13}, target)
        with self.assertRaisesRegex(AtlasError, "session and generation"):
            logs.export(self.client, {**self.state, "hostProcessRunning": False, "cleanup": "reaped"}, target)
        other = Client(self.session)
        other.id = str(uuid.uuid4())
        with self.assertRaisesRegex(AtlasError, "session and generation"):
            logs.export(other, self.state, target)

    def test_archive_copy_failure_never_publishes_partial_directory(self):
        private_file(self.run, "uart0.log", b"first log")
        (self.run / "uart1.log").symlink_to("uart0.log")
        target = self.base / "partial"
        with self.assertRaises((AtlasError, OSError)):
            logs.export(self.client, self.state, target)
        self.assertFalse(target.exists())
        self.assertEqual(list(self.base.glob(".atlas-logs-*")), [])

    def test_wait_log_empty_pattern_needs_an_existing_file(self):
        with self.assertRaises(AtlasError) as failure:
            logs.wait_log(self.client, self.state, "^$", timeout=.12)
        self.assertEqual(failure.exception.code, "timeout")
        worker = threading.Timer(.03, private_file, args=(self.run, "uart0.log", b""))
        worker.start()
        try:
            result = logs.wait_log(self.client, self.state, "^$", timeout=1)
        finally:
            worker.join()
        self.assertEqual(result["match"], "")
        self.assertIs(result["missing"], False)

    def test_mcp_log_preview_bounds_json_and_returns_complete_file(self):
        data = b"preview " * 80000
        private_file(self.run, "uart0.log", data)
        sim = MagicMock()
        sim.env = environment(self.base)
        sim.client_for.return_value = self.client
        sim.resolve_session.return_value = {"borrowed": True}
        sim.status_for.return_value = self.state
        reply = mcp_server.call_tool(sim, {"name": "logs", "arguments": {"name": "uart0.log"}})
        text = reply["content"][0]["text"]
        result = json.loads(text)
        self.assertLess(len(text), 5000)
        self.assertTrue(result["preview_truncated"])
        self.assertEqual(result["preview"], data[:4096].decode())
        self.assertEqual(result["bytes"], len(data))
        self.assertEqual(result["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(Path(result["path"]).read_bytes(), data)
        empty = logs.preview(self.client, self.state, sim.env.home, "uart1.log")
        self.assertTrue(empty["missing"])
        self.assertIsNone(empty["path"])

    def test_png_capture_uses_runtime_stable_reader_and_physical_mask(self):
        width, height = self.client.geometry
        pixels = b"\x22\x33\x44" * (width * height)
        header = struct.pack("<8s6I", b"Q66FRAME", 1, 2, width, height, width * 3, 2)
        private_file(self.session, "frame.raw", header + pixels)
        output = self.base / "frame.png"
        with patch.object(self.client, "request", return_value=self.state):
            shot = vision.capture(environment(self.base), self.client, output, mask=True)
        self.assertEqual(shot["sequence"], 2)
        self.assertEqual(shot["frame_sha256"], hashlib.sha256(pixels).hexdigest())
        self.assertEqual(shot["non_black_ratio"], 1)
        data = output.read_bytes()
        self.assertEqual(shot["png_sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(data[25], 6)
        frame = zlib.decompress(data[41:41 + struct.unpack_from(">I", data, 33)[0]])
        self.assertEqual(frame[:5], b"\x00" * 5)
        mid = 1 + 4 * (width // 2)
        self.assertEqual(frame[mid:mid + 4], b"\x22\x33\x44\xff")
        (self.session / "frame.raw").write_bytes(header[:12] + struct.pack("<I", 3) + header[16:] + pixels)
        with self.assertRaisesRegex(AtlasError, "updated"):
            vision.stable_frame(environment(self.base), self.client)

    def test_visible_change_ignores_round_corner_pixels(self):
        width, height = self.client.geometry
        pixels = bytes(width * height * 3)
        corner_change = b"\xff" + pixels[1:]
        middle = (height // 2 * width + width // 2) * 3
        center_change = pixels[:middle] + b"\xff" + pixels[middle + 1:]
        frames = [(i * 2, width, height, data) for i, data in enumerate((pixels, corner_change, center_change), 1)]
        with patch.object(self.client, "request", return_value=self.state), \
             patch("atlas_sim.vision.stable_frame", side_effect=frames):
            result = vision.wait_frame(environment(self.base), self.client, changed=True, timeout=1)
        self.assertEqual(result["sequence"], 6)

    def test_wait_frame_rejects_same_pixels_from_a_different_session_or_generation(self):
        width, height = self.client.geometry
        frame = (2, width, height, b"\x22\x33\x44" * (width * height))
        base = {"session_id": self.client.id, "generation": self.state["generation"], **vision.metrics(frame)}
        for other in ({"session_id": str(uuid.uuid4())}, {"generation": self.state["generation"] - 1}):
            with self.subTest(other=other), patch.object(self.client, "request", return_value=self.state), \
                 patch("atlas_sim.vision.stable_frame", return_value=frame) as read_frame:
                with self.assertRaises(AtlasError) as err:
                    vision.wait_frame(environment(self.base), self.client, baseline={**base, **other})
                self.assertEqual(err.exception.code, "stale_baseline")
                read_frame.assert_not_called()

    def test_boot_frame_rereads_after_transient_bridge_closure(self):
        env = environment(self.base)
        with patch.object(self.client, "request", side_effect=[AtlasError("bridge_closed", "one lost reply"), self.state]), \
             patch.object(vision, "stable_frame", side_effect=[(2,), (4,)]) as frame, patch("atlas_sim.time.sleep"):
            sequence = vision.wait_stable_frame(env, self.client, self.state["generation"], Deadline(2))
        self.assertEqual(sequence, 4)
        self.assertEqual(frame.call_count, 2)

    def test_boot_frame_stops_when_host_stops_or_advances_generation(self):
        env = environment(self.base)
        for changes in ({"hostProcessRunning": False}, {"generation": self.state["generation"] + 1}):
            with self.subTest(changes=changes), patch.object(self.client, "request", return_value={**self.state, **changes}), \
                 patch.object(vision, "stable_frame", return_value=(2,)) as frame:
                with self.assertRaises(AtlasError) as caught:
                    vision.wait_stable_frame(env, self.client, self.state["generation"], Deadline(2))
            self.assertEqual(caught.exception.code, "start_unconfirmed")
            frame.assert_called_once()

    def test_record_gif_and_black_mask(self):
        env = environment(self.base)
        width, height = self.client.geometry
        frame = (2, width, height, b"\xff" * (width * height * 3))
        with patch.object(self.client, "request", return_value=self.state), \
             patch("atlas_sim.vision.stable_frame", return_value=frame):
            result = vision.record(env, self.client, self.base / "clip", seconds=.04, fps=10,
                                   mask=True, keyframes_dir=self.base / "keyframes")
        gif = Path(result["path"]).read_bytes()
        self.assertTrue(gif.startswith(b"GIF89a"))
        self.assertTrue(gif.endswith(b";"))
        self.assertEqual(result["frames"], 1)
        self.assertEqual(result["keyframes"], 1)
        rgb = vision.masked(frame[3], width, height, transparent=False)
        self.assertEqual(rgb[:3], b"\x00" * 3)
        with patch("atlas_sim.env.Environment.tool", return_value=None), self.assertRaisesRegex(AtlasError, "requires ffmpeg"):
            vision.recording_options(env, self.base / "clip.mp4", 10)

    def test_background_record_stop_waits_for_container_finalization(self):
        width, height = self.client.geometry
        pixels = b"\x22\x33\x44" * (width * height)
        header = struct.pack("<8s6I", b"Q66FRAME", 1, 2, width, height, width * 3, 2)
        private_file(self.session, "frame.raw", header + pixels)
        simulator = simulator_at(self.base)
        simulator.registry.save_session({"alias": "band", "id": self.client.id, "session": str(self.session),
                                         "phase": "attached", "borrowed": True})
        shutdown = threading.Event()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            address = self.session / "control.sock"
            server.bind(str(address))
            address.chmod(0o600)
            server.listen()
            server.settimeout(.1)

            def serve():
                result = json.dumps({"ok": True, "result": {"id": self.client.id, **self.state}}).encode() + b"\n"
                while not shutdown.is_set():
                    try:
                        connection, _ = server.accept()
                    except socket.timeout:
                        continue
                    with connection, connection.makefile("rb") as stream:
                        if stream.readline():
                            connection.sendall(result)

            worker = threading.Thread(target=serve)
            worker.start()
            try:
                keyframes = self.base / "frames"
                started = vision.record_start(simulator, "band", self.base / "background.gif", fps=5,
                                              keyframes_dir=keyframes)
                self.assertEqual(started["status"], "accepted")
                end = time.monotonic() + 4
                while time.monotonic() < end and not (keyframes / "frame-000000.png").exists():
                    time.sleep(.02)
                stopped = vision.record_stop(simulator, started["record_id"], timeout=5)
                self.assertEqual(stopped["status"], "completed")
                self.assertEqual(stopped["generation"], self.state["generation"])
                self.assertTrue(Path(stopped["path"]).read_bytes().endswith(b";"))
            finally:
                shutdown.set()
                worker.join(2)

    def test_crash_report_marks_valid_cfsr_and_lua(self):
        private_file(self.run, "registers.txt", b"PC=08001001 LR: 0x08003efe\n")
        private_file(self.run, "scb.txt", b"CFSR: 0x00008000\nBFAR: 0x10000100")
        private_file(self.run, "uart0.log", b"before\nwatch/runtime/physical.lua:154: attempt to index nil\nafter")
        report = debug.crash_report(environment(self.base), self.client,
                                    {**self.state, "hostProcessRunning": False}, self.base / "crash")
        self.assertEqual(report["registers"]["PC"]["value"], "0x08001001")
        self.assertTrue(report["registers"]["BFAR"]["valid"])
        self.assertEqual(report["lua"][0]["line"], 2)
        self.assertTrue(report["logs"]["files"]["qemu.log"]["missing"])

    def test_fault_registers_take_precedence_and_exited_run_frame_is_validated(self):
        width, height = self.client.geometry
        header = struct.pack("<8s6I", b"Q66FRAME", 1, 16, width, height, width * 2, 1)
        pixels = b"\x00\xf8" * (width * height)
        private_file(self.run, "lcd-frame.raw", header + pixels + bytes(2 * 1024 * 1024 - len(pixels)))
        private_file(self.run, "fault-registers.txt", b"R14=08007777 R15=08009999")
        private_file(self.run, "fault-scb.txt", b"CFSR=0x00008200 BFAR=0x20001234")
        private_file(self.run, "registers.txt", b"R14=08001111 R15=08002222")
        private_file(self.run, "scb.txt", b"CFSR=0x00000000 BFAR=0x20005555")
        elf = self.base / "probe.elf"
        elf.write_bytes(b"\x7fELFdata")
        out = self.base / "fault-report"
        stopped = {**self.state, "hostProcessRunning": False, "cleanup": "reaped"}
        with patch("atlas_sim.env.Environment.tool", return_value="/local/addr2line"), \
             patch("atlas_sim.debug.subprocess.run", return_value=MagicMock(returncode=0, stdout="ok", stderr="")) as symbol:
            report = debug.crash_report(environment(self.base), self.client, stopped, out, elf=elf)
        self.assertEqual(report["diagnostics"]["fault-scb.txt"]["moment"], "fault")
        self.assertEqual(report["diagnostics"]["scb.txt"]["moment"], "exit")
        self.assertEqual(report["fault_registers"]["PC"]["value"], "0x08009999")
        self.assertEqual(report["exit_registers"]["PC"]["value"], "0x08002222")
        self.assertTrue(report["registers"]["BFAR"]["valid"])
        self.assertEqual(symbol.call_args.args[0][-2:], ["0x08009999", "0x08007777"])
        self.assertEqual(report["frame"]["sequence"], 16)
        self.assertEqual(report["frame"]["source"], "lcd-frame.raw")
        self.assertTrue((out / "frame.png").read_bytes().startswith(b"\x89PNG"))
        node = self.run / "lcd-frame.raw"
        node.write_bytes(header[:12] + struct.pack("<I", 17) + header[16:] + pixels)
        invalid = debug.crash_report(environment(self.base), self.client, stopped, self.base / "invalid")
        self.assertTrue(invalid["frame"]["missing"])

    def test_crash_report_preflights_identity_before_writing_any_existing_files(self):
        destination = self.base / "report"
        state = {**self.state, "hostProcessRunning": False, "cleanup": "reaped"}
        private_file(self.run, "registers.txt", b"PC=08000123")
        private_file(self.run, "uart0.log", b"preserve evidence")
        report = debug.crash_report(environment(self.base), self.client, state, destination)
        before = {str(file.relative_to(destination)): file.read_bytes()
                  for file in destination.rglob("*") if file.is_file()}
        other = Client(self.session)
        other.id = str(uuid.uuid4())
        with patch("atlas_sim.debug._collect_report") as collect:
            for client, changed in ((other, state), (self.client, {**state, "generation": state["generation"] + 1})):
                with self.subTest(generation=changed["generation"]), self.assertRaises(AtlasError) as err:
                    debug.crash_report(environment(self.base), client, changed, destination)
                self.assertEqual(err.exception.code, "crash_report_conflict")
            self.assertEqual(debug.crash_report(environment(self.base), self.client, state, destination), report)
            collect.assert_not_called()
        self.assertEqual({str(file.relative_to(destination)): file.read_bytes()
                          for file in destination.rglob("*") if file.is_file()}, before)

    def test_crash_report_reuse_checks_running_state_and_elf_request_and_bytes(self):
        destination = self.base / "report"
        state = {**self.state, "hostProcessRunning": False, "cleanup": "reaped"}
        env = environment(self.base)
        elf = self.base / "input.elf"
        elf.write_bytes(b"\x7fELForiginal")
        other = self.base / "other.elf"
        other.write_bytes(elf.read_bytes())
        report = debug.crash_report(env, self.client, state, destination, elf=elf)
        before = (destination / "manifest.json").read_bytes()
        with patch("atlas_sim.debug._collect_report") as capture:
            for changed, requested in (({**state, "hostProcessRunning": True}, elf), (state, other), (state, None)):
                with self.subTest(state=changed["hostProcessRunning"], elf=requested), self.assertRaises(AtlasError) as err:
                    debug.crash_report(env, self.client, changed, destination, elf=requested)
                self.assertEqual(err.exception.code, "crash_report_conflict")
            self.assertEqual(debug.crash_report(env, self.client, state, destination, elf=elf), report)
            elf.write_bytes(b"\x7fELFmodified")
            with self.assertRaisesRegex(AtlasError, "Requested ELF differs"):
                debug.crash_report(env, self.client, state, destination, elf=elf)
            capture.assert_not_called()
        self.assertEqual((destination / "manifest.json").read_bytes(), before)

    def test_crash_report_reuse_refuses_missing_or_tampered_referenced_files(self):
        destination = self.base / "report"
        state = {**self.state, "hostProcessRunning": False, "cleanup": "reaped"}
        env = environment(self.base)
        private_file(self.run, "fault-scb.txt", b"CFSR=0x00008200")
        private_file(self.run, "uart0.log", b"log")
        width, height = self.client.geometry
        frame = struct.pack("<8s6I", b"Q66FRAME", 1, 2, width, height, width * 2, 1) + bytes(width * height * 2)
        private_file(self.run, "lcd-frame.raw", frame)
        report = debug.crash_report(env, self.client, state, destination)
        manifest = (destination / "manifest.json").read_bytes()
        self.assertEqual(report["frame"]["sha256"], hashlib.sha256((destination / "frame.png").read_bytes()).hexdigest())
        self.assertEqual(report["diagnostics"]["fault-scb.txt"]["sha256"], hashlib.sha256(b"CFSR=0x00008200").hexdigest())
        with patch("atlas_sim.debug._collect_report") as capture:
            for name in ("frame.png", "fault-scb.txt", "logs/uart0.log", "logs/logs.json"):
                node = destination / name
                data = node.read_bytes()
                with self.subTest(name=name, change="missing"):
                    node.unlink()
                    with self.assertRaises(AtlasError) as err:
                        debug.crash_report(env, self.client, state, destination)
                    self.assertEqual(err.exception.code, "crash_report_conflict")
                    self.assertFalse(node.exists())
                with self.subTest(name=name, change="modified"):
                    # Keep the PNG signature intact to exercise the digest, not the format check.
                    altered = data + b"extra" if name == "frame.png" else b"tampered"
                    private_file(node.parent, node.name, altered)
                    with self.assertRaises(AtlasError) as err:
                        debug.crash_report(env, self.client, state, destination)
                    self.assertEqual(err.exception.code, "crash_report_conflict")
                    self.assertEqual(node.read_bytes(), altered)
                node.write_bytes(data)
            self.assertEqual(debug.crash_report(env, self.client, state, destination), report)
            capture.assert_not_called()
        self.assertEqual((destination / "manifest.json").read_bytes(), manifest)

    def test_crash_report_collects_everything_before_publishing_and_cleans_failed_stage(self):
        destination = self.base / "report"
        state = {**self.state, "hostProcessRunning": False, "cleanup": "reaped"}
        private_file(self.run, "registers.txt", b"PC=08000123")
        private_file(self.run, "uart0.log", b"log")
        width, height = self.client.geometry
        frame = struct.pack("<8s6I", b"Q66FRAME", 1, 2, width, height, width * 2, 1) + bytes(width * height * 2)
        private_file(self.run, "lcd-frame.raw", frame)

        def fail_late(client, status, stage):
            self.assertFalse(destination.exists())
            self.assertTrue((stage.parent / "registers.txt").is_file())
            self.assertTrue((stage.parent / "frame.png").is_file())
            raise AtlasError("archive_failure", "controlled failure late in collection")

        with patch("atlas_sim.logs.export", side_effect=fail_late), self.assertRaisesRegex(AtlasError, "late in collection"):
            debug.crash_report(environment(self.base), self.client, state, destination)
        self.assertFalse(destination.exists())
        self.assertEqual(list(self.base.glob(".atlas-crash-*")), [])
        publish = logs.publish_directory

        def check_atomic(source, target):
            if target == destination:
                self.assertFalse(destination.exists())
                self.assertTrue((source / "manifest.json").is_file())
                self.assertTrue((source / "frame.png").is_file())
                self.assertTrue((source / "registers.txt").is_file())
                self.assertTrue((source / "logs/uart0.log").is_file())
            publish(source, target)

        with patch("atlas_sim.logs.publish_directory", side_effect=check_atomic):
            report = debug.crash_report(environment(self.base), self.client, state, destination)
        self.assertEqual(report["frame"]["path"], str(destination / "frame.png"))
        self.assertEqual(report["logs"], logs.verify_archive(destination / "logs", self.client.id, state["generation"], final=True))
        self.assertEqual(list(self.base.glob(".atlas-crash-*")), [])

    def test_scb_summary_uses_a_single_sample_and_preserves_raw_snapshots(self):
        stopped = {**self.state, "hostProcessRunning": False, "cleanup": "reaped"}
        private_file(self.run, "scb.txt", b"CFSR=0x00008000 BFAR=0x20000022")
        cases = (
            (b"CFSR=0x00008200", "exit", "0x00008000", "0x20000022", True),
            (b"BFAR=0x20000011", "exit", "0x00008000", "0x20000022", True),
            (b"CFSR=0x00000200 BFAR=0x20000011", "fault", "0x00000200", "0x20000011", False),
        )
        for index, (fault, sample, cfsr, bfar, valid) in enumerate(cases):
            (self.run / "fault-scb.txt").write_bytes(fault)
            dest = self.base / f"pair-{index}"
            report = debug.crash_report(environment(self.base), self.client, stopped, dest)
            with self.subTest(sample=sample, fault=fault):
                self.assertEqual(report["scb_sample"], sample)
                self.assertEqual(report["registers"]["CFSR"]["value"], cfsr)
                self.assertEqual(report["registers"]["BFAR"]["value"], bfar)
                self.assertIs(report["registers"]["BFAR"]["valid"], valid)
                self.assertEqual(report["registers"]["CFSR"]["source"], report["registers"]["BFAR"]["source"])
                self.assertEqual((dest / "fault-scb.txt").read_bytes(), fault)
                self.assertEqual(report["exit_registers"]["BFAR"]["value"], "0x20000022")

    def test_eleven_word_fault_scb_keeps_cfsr_when_exit_sample_is_unavailable(self):
        state = {**self.state, "hostProcessRunning": False, "cleanup": "reaped"}
        fault = (b"00000000e000ed00: 0x00000000 0x00000000 0x00000000 0x00000000\n"
                 b"00000000e000ed10: 0x00000000 0x00000000 0x00000000 0x00000000\n"
                 b"00000000e000ed20: 0x00000000 0x00000000 0x00008200\n")
        private_file(self.run, "fault-scb.txt", fault)
        for index, exit_snapshot in enumerate((None, b"CFSR=0x00000400", b"BFAR=0x20001234")):
            if exit_snapshot is not None:
                (self.run / "scb.txt").write_bytes(exit_snapshot)
            destination = self.base / f"incomplete-exit-{index}"
            report = debug.crash_report(environment(self.base), self.client, state, destination)
            with self.subTest(exit_snapshot=exit_snapshot):
                self.assertEqual(report["scb_sample"], "fault")
                self.assertEqual(report["registers"]["CFSR"],
                                 {"value": "0x00008200", "valid": True, "source": "fault-scb.txt"})
                self.assertEqual(report["registers"]["BFAR"], {"value": None, "valid": False, "source": None})
                self.assertEqual((destination / "fault-scb.txt").read_bytes(), fault)

    def test_qemu_scb_memory_dump_uses_cortex_m_word_addresses(self):
        fields = debug._registers({"scb.txt":
            "00000000e000ed20: 0x000000a0 0x00000000 0x00008200 0x00000000\n"
            "00000000e000ed30: 0x00000000 0x00000000 0x20000108 0x00000000"})
        self.assertEqual(fields["CFSR"]["value"], "0x00008200")
        self.assertEqual(fields["BFAR"], {"valid": True, "value": "0x20000108", "source": "scb.txt"})
