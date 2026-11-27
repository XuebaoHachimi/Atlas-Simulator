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
from unittest.mock import patch
import zlib

from support import environment, fixture, make_session, private_file
from atlas_sim import AtlasError
from atlas_sim import debug, logs, vision
from atlas_sim.client import Client
from atlas_sim.session import Simulator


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

    def test_legacy_broker_path_and_bridge_limit(self):
        from atlas_sim import write_json

        broker = self.session / "native-broker"
        broker.mkdir(mode=0o700)
        write_json(broker / "config.json", {"id": self.client.id, "run": self.run.name})
        private_file(self.run, "uart0.log", b"legacy")
        self.assertEqual(logs.read(self.client, {})["source"], "broker_config")
        (broker / "config.json").unlink()
        data = b"head"
        old = {"version": 2, "streamID": "1:2", "nextOffset": len(data), "skippedBytes": 0,
               "missing": False, "hasMore": False, "reset": True, "dataBase64": base64.b64encode(data).decode()}
        with patch.object(self.client, "request", return_value=old):
            result = logs.read(self.client, {})
        self.assertEqual(result["text"], "head")
        self.assertFalse(result["complete"])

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
        simulator = Simulator(environment(self.base))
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

    def test_qemu_scb_memory_dump_uses_cortex_m_word_addresses(self):
        fields = debug._registers({"scb.txt":
            "00000000e000ed20: 0x000000a0 0x00000000 0x00008200 0x00000000\n"
            "00000000e000ed30: 0x00000000 0x00000000 0x20000108 0x00000000"})
        self.assertEqual(fields["CFSR"]["value"], "0x00008200")
        self.assertEqual(fields["BFAR"], {"valid": True, "value": "0x20000108", "source": "scb.txt"})
