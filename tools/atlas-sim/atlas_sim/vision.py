"""Stable framebuffer capture, visual waits, and local recording."""
from functools import lru_cache
import hashlib
import math
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time
import uuid
import zlib

from . import AtlasError, Deadline, atomic_output, local_json, path, reap_in_background, write_json
from .client import is_uuid

RADII = {(192, 490): 96, (212, 520): 106, (336, 480): 66, (432, 514): 96, (466, 466): 233}


@lru_cache(maxsize=len(RADII))
def spans(width, height):
    radius = RADII[(width, height)]
    result = []
    for row in range(height):
        dy = max(radius - (row + .5), row + .5 - (height - radius), 0)
        inset = max(0, math.ceil(radius - math.sqrt(radius ** 2 - dy ** 2) - .5))
        result.append((inset, width - inset))
    return result


def visible(rgb, width, height):
    return b"".join(rgb[(row * width + left) * 3:(row * width + right) * 3]
                    for row, (left, right) in enumerate(spans(width, height)))


def masked(rgb, width, height, *, transparent):
    if transparent:
        channels = 4
        expanded = bytearray(b"\xff" * (width * height * channels))
        for index in range(3):
            expanded[index::4] = rgb[index::3]
    else:
        channels = 3
        expanded = bytearray(rgb)
    for row, (left, right) in enumerate(spans(width, height)):
        start = row * width * channels
        end = start + width * channels
        expanded[start:start + left * channels] = bytes(left * channels)
        expanded[start + right * channels:end] = bytes((width - right) * channels)
    return bytes(expanded)


def png(width, height, pixels, *, alpha=False):
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    stride = width * (4 if alpha else 3)
    scan = b"".join(b"\x00" + pixels[offset:offset + stride] for offset in range(0, len(pixels), stride))
    header = struct.pack(">2I5B", width, height, 8, 6 if alpha else 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", zlib.compress(scan)) + chunk(b"IEND", b"")


def identity(client, timeout=None):
    state = client.request("status", timeout=timeout)
    generation = state.get("generation")
    if type(generation) is not int or generation < 0:
        raise AtlasError("generation_unavailable", "Runtime frame generation is unavailable")
    return client.id, generation, state.get("hostProcessRunning") is True


def stable_frame(env, client):
    try:
        return env.module("bridge").read_frame(client.root, client.geometry)
    except (OSError, ValueError) as error:
        code = getattr(error, "code", None)
        if code is None:
            code = "frame_not_ready" if isinstance(error, FileNotFoundError) else "frame_read_error"
        raise AtlasError(code, str(error)) from error


def wait_stable_frame(env, client, generation, deadline):
    """Wait for the first well-formed frame, which may still be all black."""
    while True:
        try:
            frame = stable_frame(env, client)
        except AtlasError as error:
            if error.code != "frame_not_ready":
                raise
            frame = None
        try:
            confirmed = identity(client, deadline.check())
        except AtlasError as error:
            if error.code not in {"bridge_closed", "bridge_io", "timeout"} or not deadline.remaining():
                raise
            deadline.pause(.1)
            continue
        if confirmed != (client.id, generation, True):
            raise AtlasError("start_unconfirmed", "Guest stopped or changed before the framebuffer became ready")
        if frame is not None:
            return frame[0]
        deadline.pause(.1)


def metrics(frame):
    sequence, width, height, rgb = frame
    pixels = visible(rgb, width, height)
    digest = hashlib.sha256(pixels).hexdigest()
    non_black = sum(bool(red or green or blue) for red, green, blue in struct.iter_unpack("BBB", pixels))
    return {"width": width, "height": height, "sequence": sequence,
            "frame_sha256": hashlib.sha256(rgb).hexdigest(), "visible_pixel_sha256": digest,
            "non_black_ratio": non_black / (len(pixels) // 3)}


def save_capture(frame, output, *, mask=False, black=False):
    _, width, height, rgb = frame
    pixels = masked(rgb, width, height, transparent=not black) if mask else rgb
    encoded = png(width, height, pixels, alpha=mask and not black)
    receipt = {"path": str(path(output)), "png_sha256": hashlib.sha256(encoded).hexdigest()}
    with atomic_output(output) as stream:
        stream.write(encoded)
    return receipt


def capture(env, client, output, *, mask=False, timeout=10):
    deadline = Deadline(timeout)
    sid, generation, _ = identity(client, deadline.check())
    frame = stable_frame(env, client)
    if identity(client, deadline.check())[:2] != (sid, generation):
        raise AtlasError("stale_generation", "Session generation changed during screenshot")
    return {**save_capture(frame, output, mask=mask), "session_id": sid, "generation": generation, **metrics(frame)}


def wait_frame(env, client, *, changed=False, baseline=None, timeout=30, output=None, mask=False):
    deadline = Deadline(timeout)
    if baseline is not None and (not isinstance(baseline, dict)
            or not is_uuid(baseline.get("session_id")) or type(baseline.get("generation")) is not int
            or not isinstance(baseline.get("visible_pixel_sha256"), str)):
        raise AtlasError("invalid_baseline", "Baseline must be a screenshot or wait-frame result", exit_code=2)
    changed = changed or baseline is not None
    binding = None if baseline is None else (baseline["session_id"], baseline["generation"])
    before = None if baseline is None else baseline["visible_pixel_sha256"]
    while True:
        sid, generation, running = identity(client, deadline.check())
        if binding is not None and binding != (sid, generation):
            raise AtlasError("stale_baseline", "Frame baseline belongs to a different session or generation")
        if not running:
            raise AtlasError("session_stopped", "Session stopped before the requested frame")
        try:
            frame = stable_frame(env, client)
        except AtlasError as error:
            if error.code != "frame_not_ready":
                raise
        else:
            result = metrics(frame)
            after = result["visible_pixel_sha256"]
            if identity(client, deadline.check()) == (sid, generation, True):
                if changed and before is None:
                    binding, before = (sid, generation), after
                elif (changed and after != before) or (not changed and result["non_black_ratio"] > 0):
                    result.update(status="changed" if changed else "non_black", session_id=sid, generation=generation)
                    if output:
                        result.update(save_capture(frame, output, mask=mask))
                    return result
        deadline.pause(.1)


_RED = bytes((n >> 5) << 5 for n in range(256))
_GREEN = bytes((n >> 5) << 2 for n in range(256))
_BLUE = bytes(n >> 6 for n in range(256))


class GIF:
    """Streaming GIF89a with a fixed RGB332 palette and bounded LZW blocks."""
    def __init__(self, stream, width, height, fps):
        self.stream = stream
        self.size = struct.pack("<HH", width, height)
        self.delay = struct.pack("<H", max(1, round(100 / fps)))
        palette = bytes(v for n in range(256) for v in
                        (round((n >> 5) * 255 / 7), round(((n >> 2) & 7) * 255 / 7), (n & 3) * 85))
        stream.write(b"GIF89a" + self.size + b"\xf7\x00\x00" + palette +
                     b"\x21\xff\x0bNETSCAPE2.0\x03\x01\x00\x00\x00")

    def write(self, rgb):
        indices = bytes(red | green | blue for red, green, blue in zip(
            rgb[::3].translate(_RED), rgb[1::3].translate(_GREEN), rgb[2::3].translate(_BLUE)))
        # Reset before the decoder would increase its code size above 9 bits.
        codes = [256]
        for offset in range(0, len(indices), 200):
            if offset:
                codes.append(256)
            codes.extend(indices[offset:offset + 200])
        codes.append(257)
        buffer = bytearray()
        bits = word = 0
        for code in codes:
            word |= code << bits
            bits += 9
            while bits >= 8:
                buffer.append(word & 255)
                bits -= 8
                word >>= 8
        if bits:
            buffer.append(word)
        self.stream.write(b"\x21\xf9\x04\x04" + self.delay + b"\x00\x00" +
                          b"\x2c\x00\x00\x00\x00" + self.size + b"\x00\x08")
        for offset in range(0, len(buffer), 255):
            block = buffer[offset:offset + 255]
            self.stream.write(bytes([len(block)]) + block)
        self.stream.write(b"\x00")

    def finish(self):
        self.stream.write(b"\x3b")


def recording_options(env, output, fps, seconds=None):
    output = path(output)
    if not output.suffix:
        output = output.with_suffix(".gif")
    format = output.suffix.lower()
    if format not in (".mp4", ".gif"):
        raise AtlasError("invalid_format", "Recording supports .mp4 and .gif", exit_code=2)
    if type(fps) is not int or not 1 <= fps <= 30:
        raise AtlasError("invalid_fps", "FPS must be an integer in 1–30", exit_code=2)
    if seconds is not None:
        Deadline(seconds)
    ffmpeg = env.tool("ffmpeg") if format == ".mp4" else None
    if format == ".mp4" and not ffmpeg:
        raise AtlasError("encoder_unavailable", "MP4 recording requires ffmpeg")
    return output, ffmpeg


def _record_frames(env, client, output, write, *, seconds, fps, mask, keyframes_dir, binding, stop):
    start = time.monotonic()
    setup = Deadline(10)
    interval = 1 / fps
    index = keyframes = 0
    previous = None
    due = start
    while True:
        if stop() or (seconds is not None and index and due >= start + seconds):
            break
        remaining = due - time.monotonic()
        if remaining > 0:
            time.sleep(remaining)
        if stop():
            break
        if identity(client) != (*binding, True):
            raise AtlasError("stale_generation", "Recording is bound to the original running session generation")
        try:
            frame = stable_frame(env, client)
        except AtlasError as error:
            if error.code != "frame_not_ready" or index or not setup.remaining():
                raise
            due = time.monotonic() + .1
            continue
        if identity(client) != (*binding, True):
            raise AtlasError("stale_generation", "Frame changed session generation during recording")
        _, width, height, rgb = frame
        if keyframes_dir:
            digest = hashlib.sha256(visible(rgb, width, height)).digest()
            if digest != previous:
                file = path(keyframes_dir) / f"frame-{index:06}.png"
                save_capture(frame, file, mask=mask, black=True)
                keyframes += 1
                previous = digest
        write(masked(rgb, width, height, transparent=False) if mask else rgb)
        if not index:
            start = due
        index += 1
        due = start + index * interval
        if seconds is None and due < time.monotonic() - interval:
            due = time.monotonic()
            start = due - index * interval
    if not index:
        raise AtlasError("record_empty", "Recording stopped before its first frame")
    return {"status": "completed", "path": str(output), "frames": index, "keyframes": keyframes,
            "fps": fps, "session_id": binding[0], "generation": binding[1]}


def record(env, client, output, *, seconds=None, fps=10, mask=False, keyframes_dir=None,
           binding=None, stop=lambda: False):
    output, ffmpeg = recording_options(env, output, fps, seconds)
    if binding is None:
        binding = identity(client)[:2]
    options = dict(seconds=seconds, fps=fps, mask=mask, keyframes_dir=keyframes_dir, binding=binding, stop=stop)
    width, height = client.geometry
    if not ffmpeg:
        with atomic_output(output) as stream:
            gif = GIF(stream, width, height, fps)
            result = _record_frames(env, client, output, gif.write, **options)
            gif.finish()
        return result
    output.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix="." + output.stem + "-", suffix=".mp4", dir=output.parent)
    os.close(fd)
    try:
        with tempfile.TemporaryFile() as errors:
            process = subprocess.Popen([ffmpeg, "-hide_banner", "-loglevel", "error", "-y",
                "-f", "rawvideo", "-pix_fmt", "rgb24", "-s", f"{width}x{height}", "-r", str(fps),
                "-i", "pipe:0", "-an", "-c:v", "libx264", "-pix_fmt", "yuv420p",
                "-movflags", "+faststart", temp], stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL, stderr=errors)
            try:
                result = _record_frames(env, client, output, process.stdin.write, **options)
                process.stdin.close()
                if process.wait(timeout=30):
                    raise BrokenPipeError("ffmpeg encoder failed")
            except (BrokenPipeError, subprocess.TimeoutExpired) as error:
                errors.seek(0)
                raise AtlasError("encoder_failed", errors.read(2048).decode(errors="replace") or str(error)) from error
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()
                try:
                    process.stdin.close()
                except BrokenPipeError:
                    pass
        with open(temp, "rb") as stream:
            os.fsync(stream.fileno())
        os.replace(temp, output)
        return result
    finally:
        Path(temp).unlink(missing_ok=True)


def record_start(simulator, target, output, *, fps=10, mask=False, keyframes_dir=None):
    from .session import process_identity

    item = simulator.resolve_session(target)
    with simulator.registry.lock("lifecycle:" + item["alias"]):
        current = item if item["borrowed"] else simulator.registry.session(item["alias"])
        if current.get("id") != item.get("id"):
            raise AtlasError("stale_generation", "Session was replaced")
        client = simulator.client_for(current)
        sid, generation, running = identity(client)
        if not running:
            raise AtlasError("session_stopped", "Recording requires a running session")
        env = simulator.env.pinned(item["environment"]) if not item["borrowed"] else simulator.env
        output, _ = recording_options(env, output, fps)
        record_id = str(uuid.uuid4())
        job = simulator.env.home / ("record-" + record_id)
        spec = {"item": current, "binding": [sid, generation], "output": str(output),
                "fps": fps, "mask": mask, "keyframes_dir": str(path(keyframes_dir)) if keyframes_dir else None,
                "environment": env.pins()}
        child_env = {**os.environ, "ATLAS_SIM_HOME": str(simulator.env.home)}
        launcher = ("import runpy, sys; sys.path.insert(0, sys.argv.pop(1)); "
                    "runpy.run_module('atlas_sim.vision', run_name='__main__')")
        with simulator.registry.edit() as data:
            for entry in data["records"].values():
                receipt = Path(entry["job"], "result.json")
                if entry["path"] != str(output) or receipt.exists():
                    continue
                current = process_identity(entry["pid"])
                if current is not None and current == entry["worker_identity"]:
                    raise AtlasError("record_busy", "That recording output is already in use")
                if not receipt.exists():
                    write_json(receipt, _worker_failure(receipt.parent).result())
            job.mkdir(mode=0o700)
            write_json(job / "spec.json", spec)
            with (job / "worker.log").open("xb") as log:
                child = subprocess.Popen([sys.executable, "-I", "-S", "-B", "-c", launcher,
                                          str(Path(__file__).resolve().parents[1]), str(job)],
                                         stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                         env=child_env, start_new_session=True)
            reap_in_background(child)
            result = {"status": "accepted", "record_id": record_id, "path": str(output),
                      "session_id": sid, "generation": generation, "job": str(job),
                      "pid": child.pid, "worker_identity": process_identity(child.pid)}
            data["records"][record_id] = result
        return result


def _worker_failure(job):
    return AtlasError("record_worker_failed", f"Worker exited without a result; see {job / 'worker.log'}")


def record_stop(simulator, record_id=None, *, timeout=50):
    from .session import process_identity

    records = simulator.registry.read()["records"]
    if record_id is None:
        active = [key for key, value in records.items() if not Path(value["job"], "result.json").exists()]
        choices = active or list(records)
        if len(choices) == 1:
            record_id = choices[0]
    if record_id not in records:
        raise AtlasError("record_not_found", "Select a recording by record ID")
    item = records[record_id]
    job = Path(item["job"])
    deadline = Deadline(timeout)
    write_json(job / "stop.json", {"stop": True})
    while True:
        try:
            result = local_json(job, "result.json")
        except FileNotFoundError:
            current = process_identity(item["pid"])
            if current is None or current != item["worker_identity"]:
                try:
                    result = local_json(job, "result.json")
                except FileNotFoundError:
                    result = _worker_failure(job).result()
                    write_json(job / "result.json", result)
            else:
                deadline.pause(.05)
                continue
        if result.get("ok") is False:
            error = result["error"]
            raise AtlasError(error["code"], error["message"], record_id=record_id, **{
                key: value for key, value in result.items() if key not in ("ok", "error")})
        return {**result, "record_id": record_id}


def _worker(job):
    from .env import Environment
    from .session import Simulator

    try:
        spec = local_json(job, "spec.json")
        simulator = Simulator(Environment.discover().pinned(spec["environment"]))
        client = simulator.client_for(spec["item"])
        result = record(simulator.env, client, spec["output"],
                        fps=spec["fps"], mask=spec["mask"], keyframes_dir=spec["keyframes_dir"],
                        binding=tuple(spec["binding"]), stop=lambda: (job / "stop.json").exists())
    except (AtlasError, OSError, ValueError) as error:
        result = error.result() if isinstance(error, AtlasError) else AtlasError("record_failed", str(error)).result()
    write_json(job / "result.json", result)
    return 1 if result.get("ok") is False else 0


if __name__ == "__main__":
    raise SystemExit(_worker(Path(sys.argv[1])))
