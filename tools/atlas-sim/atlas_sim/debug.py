"""Local GDB endpoint metadata and crash evidence collection."""
import errno
import hashlib
import os
import re
import subprocess
import struct
import tempfile
from pathlib import Path

from . import AtlasError, atomic_output, local_json, open_regular, path, private_dir, write_json
from . import logs, vision

REGISTERS = ("BFAR", "CFSR", "PC", "LR")
_DIAGNOSTICS = {"fault": ("fault-registers.txt", "fault-scb.txt"), "exit": ("registers.txt", "scb.txt")}
_PNG = b"\x89PNG\r\n\x1a\n"
_REGISTER = re.compile(r"\b(BFAR|CFSR|PC|LR|R15|R14)\b\s*(?:[:=]\s*)?(?:0x)?([0-9a-f]{1,8})\b", re.I)
_SCB_WORDS = re.compile(r"^\s*([0-9a-f]{8,16}):((?:\s+0x[0-9a-f]{8})+)\s*$", re.I | re.M)
_SCB_ADDRESS = {0xE000ED28: "CFSR", 0xE000ED38: "BFAR"}
_STACK = re.compile(r"\b0x[0-9a-f]{6,8}\b", re.I)
_LUA = re.compile(r"\.lua:\d+|stack traceback|lua(?: error| panic)|attempt to (?:index|call)", re.I)


def gdb(simulator, target=None):
    status = simulator.status(target)
    info = status.get("debugger")
    if info is None:
        return {"status": "unavailable", "debugger": None}
    if (not isinstance(info, dict) or info.get("host") != "127.0.0.1"
            or type(info.get("port")) is not int or not 1 <= info["port"] <= 65535):
        raise AtlasError("invalid_gdb_endpoint", "Runtime did not report a loopback GDB endpoint")
    return {"status": "ready", "debugger": info, "command": f"target remote 127.0.0.1:{info['port']}"}


def _read_diagnostic(fd, name, destination):
    limit = 4 << 20
    if fd is None:
        return None, {"missing": True, "missing_verified": False, "bytes": 0}
    try:
        with os.fdopen(open_regular(name, fd), "rb") as stream:
            data = stream.read(limit + 1)
    except FileNotFoundError:
        return None, {"missing": True, "missing_verified": True, "bytes": 0}
    payload = data[:limit]
    with atomic_output(destination) as stream:
        stream.write(payload)
    return payload.decode(errors="replace"), {"missing": False, "bytes": len(payload),
                                               "sha256": hashlib.sha256(payload).hexdigest(),
                                               "truncated": len(data) > limit}


def _registers(texts):
    fields = {name: {"valid": False, "value": None, "source": None} for name in REGISTERS}
    for name, text in texts.items():
        for register, value in _REGISTER.findall(text or ""):
            register = {"R15": "PC", "R14": "LR"}.get(register.upper(), register.upper())
            fields[register] = {"valid": True, "value": f"0x{int(value, 16):08x}", "source": name}
    scb = next((name for name in texts if name.endswith("scb.txt")), "scb.txt")
    for address, words in _SCB_WORDS.findall(texts.get(scb) or ""):
        base = int(address, 16)
        for index, value in enumerate(words.lower().split()):
            register = _SCB_ADDRESS.get(base + index * 4)
            if register and not fields[register]["valid"]:
                fields[register] = {"valid": True, "value": value, "source": scb}
    # BFAR is meaningful only if the Cortex-M CFSR BFARVALID bit is set.
    fields["BFAR"]["valid"] = bool(fields["BFAR"]["valid"] and fields["CFSR"]["valid"]
                                   and int(fields["CFSR"]["value"], 16) & (1 << 15))
    return fields


def _lua_context(directory, archived):
    findings = []
    stack_addresses = set()
    for name in ("uart0.log", "uart1.log", "uart2.log"):
        if archived["files"][name]["missing"]:
            continue
        from collections import deque

        with (directory / name).open(encoding="utf-8", errors="replace") as stream:
            preceding = deque(maxlen=3)
            active = []
            for number, line in enumerate(stream, 1):
                line = line.rstrip()[:1500]
                for hit in active:
                    hit["context"].append(line)
                active = [hit for hit in active if len(hit["context"]) < hit["context_end"]]
                if _LUA.search(line) and len(findings) < 100:
                    context = [*preceding, line]
                    hit = {"file": name, "line": number, "context": context, "context_end": len(context) + 3}
                    findings.append(hit)
                    active.append(hit)
                if active or re.search(r"stack|backtrace|fault", line, re.I):
                    stack_addresses.update(_STACK.findall(line))
                preceding.append(line)
    for hit in findings:
        del hit["context_end"]
    return findings, sorted(stack_addresses)


def _symbols(env, elf, addresses):
    if elf is None:
        return {"status": "not_requested"}
    elf = path(elf)
    executable = env.tool("arm-none-eabi-addr2line", "llvm-addr2line")
    result = {"elf": str(elf), "elf_sha256": None, "tool": executable, "addresses": addresses}
    try:
        with os.fdopen(open_regular(elf, owned=False), "rb") as stream:
            magic = stream.read(4)
            digest = hashlib.sha256(magic)
            while data := stream.read(65536):
                digest.update(data)
        result["elf_sha256"] = digest.hexdigest()
    except (AtlasError, OSError) as error:
        return {**result, "status": "missing" if isinstance(error, FileNotFoundError) else "failed", "error": str(error)}
    if magic != b"\x7fELF":
        return {**result, "status": "invalid_elf"}
    result["status"] = "unavailable" if not executable else "no_addresses"
    if executable and addresses:
        try:
            process = subprocess.run([executable, "-a", "-f", "-C", "-e", str(elf), *addresses],
                                     capture_output=True, text=True, timeout=20)
            result.update(status="completed" if process.returncode == 0 else "failed",
                          output=process.stdout, error=process.stderr[:2000])
        except (OSError, subprocess.TimeoutExpired) as error:
            result.update(status="failed", error=str(error))
    return result


def _run_frame(env, client, fd):
    """Read a stable final Q66FRAME from the pinned run, including fixed buffers."""
    if fd is None:
        raise AtlasError("run_root_unavailable", "Cannot verify the retained run directory")
    reader = env.module("bridge")
    for name in ("lcd-frame.raw", "frame.raw"):
        try:
            frame_fd = open_regular(name, fd, private=True)
        except FileNotFoundError:
            continue
        with os.fdopen(frame_fd, "rb", buffering=0):
            header = os.pread(frame_fd, 32, 0)
            if len(header) != 32:
                raise AtlasError("invalid_frame", "Retained frame header is incomplete")
            _, _, _, width, height, stride, fmt = struct.unpack("<8s6I", header)
            channels = {1: 2, 2: 3}.get(fmt)
            if ((width, height) != client.geometry or channels is None or stride != width * channels
                    or os.fstat(frame_fd).st_size not in (32 + stride * height, 32 + 1024 * 1024 * channels)):
                raise AtlasError("invalid_frame", "Retained frame does not match the approved geometry and buffer layout")
            payload = os.pread(frame_fd, stride * height, 32)
            if header != os.pread(frame_fd, 32, 0):
                raise AtlasError("frame_not_ready", "Retained frame changed while reading")
            try:
                return reader.decode_frame(header, payload, client.geometry), name
            except ValueError as error:
                raise AtlasError(getattr(error, "code", "invalid_frame"), str(error)) from error
    raise AtlasError("frame_missing", "Run directory contains no retained framebuffer")


def _save_retained_frame(env, client, state, output, fd, *, mask):
    frame, filename = _run_frame(env, client, fd)
    return {"source": filename, "path": vision.save_capture(frame, output, mask=mask),
            "session_id": client.id, "generation": state.get("generation"), **vision.metrics(frame)}


def capture_retained_frame(env, client, state, output, *, mask=False):
    with logs.run_directory(client, state) as (_, fd, _):
        return _save_retained_frame(env, client, state, output, fd, mask=mask)


def artifact_digest(name, directory_fd=None, *, png=False, private=True):
    """Hash a stable file and confirm the path still names the opened inode."""
    def identity(info):
        return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns

    digest = hashlib.sha256()
    size = 0
    with os.fdopen(open_regular(name, directory_fd, owned=private, private=private), "rb") as stream:
        before = identity(os.fstat(stream.fileno()))
        if png:
            header = stream.read(len(_PNG))
            if header != _PNG:
                raise ValueError("File is not a PNG")
            digest.update(header)
            size += len(header)
        while data := stream.read(65536):
            digest.update(data)
            size += len(data)
        if (size != before[2] or before != identity(os.fstat(stream.fileno()))
                or before != identity(os.stat(name, dir_fd=directory_fd, follow_symlinks=False))):
            raise ValueError(f"File changed while hashing: {name}")
    return {"bytes": size, "sha256": digest.hexdigest()}


def _verify_report_file(fd, name, record, *, png=False):
    if type(record.get("missing")) is not bool:
        raise ValueError(f"Missing artifact status for {name}")
    if record["missing"]:
        try:
            os.stat(name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            return
        raise ValueError(f"Unexpected artifact marked missing: {name}")
    digest = artifact_digest(name, fd, png=png)
    if digest != {key: record.get(key) for key in ("bytes", "sha256")}:
        raise ValueError(f"Artifact differs from its manifest: {name}")


def _existing_report(destination, session_id, state, elf):
    try:
        report = local_json(destination, "manifest.json", 16 << 20, private=True)
        generation = state["generation"]
        if (report.get("path") != str(destination) or report.get("status") != "collected"
                or report.get("session_id") != session_id or type(report.get("generation")) is not int
                or report["generation"] != generation):
            raise ValueError("Existing report belongs to a different session or generation")
        running = state.get("hostProcessRunning")
        if type(running) is not bool or report["session_status"].get("hostProcessRunning") is not running:
            raise ValueError("Existing report was collected at a different running/stopped state")
        symbols = report["symbolization"]
        requested_elf = str(path(elf)) if elf is not None else None
        if symbols.get("elf") != requested_elf:
            raise ValueError("Existing report has a different ELF request")
        if requested_elf is not None and artifact_digest(requested_elf, private=False)["sha256"] != symbols.get("elf_sha256"):
            raise ValueError("Requested ELF differs from the file used in the existing report")
        with private_dir(destination) as fd:
            frame = report["frame"]
            if frame.get("missing") is False and frame.get("path") != str(destination / "frame.png"):
                raise ValueError("Existing frame path differs from the report destination")
            _verify_report_file(fd, "frame.png", frame, png=True)
            diagnostics = report["diagnostics"]
            names = {name for sample in _DIAGNOSTICS.values() for name in sample}
            if set(diagnostics) != names:
                raise ValueError("Existing diagnostics inventory differs from the expected files")
            for name in names:
                _verify_report_file(fd, name, diagnostics[name])
        archive = report["logs"]
        if not isinstance(archive, dict):
            raise ValueError("Existing report has no log archive receipt")
        logs.verify_archive(destination / "logs", session_id, generation, expected=archive)
    except (AtlasError, OSError, ValueError, TypeError, KeyError, AttributeError) as error:
        raise AtlasError("crash_report_conflict", f"Cannot reuse crash report {destination}: {error}") from error
    return report


def crash_report(env, client, state, destination, *, elf=None):
    destination = logs.destination_path(destination)
    if destination.resolve().is_relative_to(client.root.parent if client.expected_pid is not None else client.root):
        raise AtlasError("invalid_output", "Write crash evidence outside the session directory", exit_code=2)
    generation = state.get("generation")
    if type(generation) is not int:
        raise AtlasError("generation_unavailable", "Crash report requires a verified session generation")
    if os.path.lexists(destination):
        return _existing_report(destination, client.id, state, elf)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".atlas-crash-", dir=destination.parent) as directory:
        staged = Path(directory)
        report = _collect_report(env, client, state, staged, destination, elf)
        write_json(staged / "manifest.json", report)
        try:
            logs.publish_directory(staged, destination)
        except OSError as error:
            if error.errno in (errno.EEXIST, errno.ENOTEMPTY):
                return _existing_report(destination, client.id, state, elf)
            raise
        return report


def _collect_report(env, client, state, staged, destination, elf):
    report = {"status": "collected", "path": str(destination), "session_id": client.id,
              "generation": state["generation"], "session_status": state}
    running = state.get("hostProcessRunning") is True
    if running:
        try:
            captured = vision.capture(env, client, staged / "frame.png", mask=True)
        except AtlasError as error:
            report["frame"] = {"missing": True, "reason": error.code}
        else:
            if captured["generation"] != state["generation"]:
                raise AtlasError("stale_generation", "Session changed before collecting the crash report")
            report["frame"] = {"missing": False, **captured}
    texts = {"fault": {}, "exit": {}}
    report["diagnostics"] = {}
    with logs.run_directory(client, state) as (_, fd, source):
        if not running:
            try:
                frame = _save_retained_frame(env, client, state, staged / "frame.png", fd, mask=True)
                report["frame"] = {"missing": False, **frame}
            except (AtlasError, OSError) as error:
                report["frame"] = {"missing": True, "reason": getattr(error, "code", "unsafe_frame")}
        for moment, names in _DIAGNOSTICS.items():
            for name in names:
                text, evidence = _read_diagnostic(fd, name, staged / name)
                texts[moment][name] = text
                report["diagnostics"][name] = {"moment": moment, **evidence}
    if not report["frame"]["missing"]:
        report["frame"].update(path=str(destination / "frame.png"),
                               **artifact_digest(staged / "frame.png", png=True))
    report["diagnostic_source"] = source
    fault, at_exit = _registers(texts["fault"]), _registers(texts["exit"])
    report["fault_registers"], report["exit_registers"] = fault, at_exit
    # BFARVALID applies to the BFAR from the same sample. An incomplete
    # exit sample cannot replace a useful fault CFSR with no register value.
    fault_pair = fault["CFSR"]["valid"] and fault["BFAR"]["value"] is not None
    exit_pair = at_exit["CFSR"]["valid"] and at_exit["BFAR"]["value"] is not None
    scb_sample = "fault" if (fault_pair or (fault["CFSR"]["valid"] and not exit_pair)) else "exit"
    scb = fault if scb_sample == "fault" else at_exit
    report["scb_sample"] = scb_sample
    report["registers"] = {name: scb[name] for name in ("CFSR", "BFAR")}
    report["registers"].update({name: fault[name] if fault[name]["valid"] else at_exit[name] for name in ("PC", "LR")})
    archived_dir = staged / "logs"
    archived = logs.export(client, state, archived_dir)
    lua, stack = _lua_context(archived_dir, archived)
    # The log archive moves with the package. Store its published path in
    # both manifests before publishing the outer directory.
    archived["path"] = str(destination / "logs")
    write_json(archived_dir / "logs.json", archived)
    report["logs"] = archived
    report["lua"] = lua
    addresses = [value["value"] for register, value in report["registers"].items()
                 if register in {"PC", "LR"} and value["valid"]]
    for snapshots in texts.values():
        for text in snapshots.values():
            for line in (text or "").splitlines():
                if re.search(r"stack|backtrace|fault", line, re.I):
                    stack.extend(_STACK.findall(line))
    addresses = list(dict.fromkeys(addresses + stack))[:128]
    report["symbolization"] = _symbols(env, elf, addresses)
    return report
