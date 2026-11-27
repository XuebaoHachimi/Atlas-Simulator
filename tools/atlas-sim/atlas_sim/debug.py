"""Local GDB endpoint metadata and crash evidence collection."""
import hashlib
import os
import re
import subprocess

from . import AtlasError, atomic_output, open_regular, path, write_json
from . import logs, vision

REGISTERS = ("BFAR", "CFSR", "PC", "LR")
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
    with atomic_output(destination) as stream:
        stream.write(data[:limit])
    return data[:limit].decode(errors="replace"), {"missing": False, "bytes": min(len(data), limit),
                                                   "truncated": len(data) > limit}


def _registers(texts):
    fields = {name: {"valid": False, "value": None, "source": None} for name in REGISTERS}
    for name, text in texts.items():
        for register, value in _REGISTER.findall(text or ""):
            register = {"R15": "PC", "R14": "LR"}.get(register.upper(), register.upper())
            fields[register] = {"valid": True, "value": f"0x{int(value, 16):08x}", "source": name}
    for address, words in _SCB_WORDS.findall(texts.get("scb.txt") or ""):
        base = int(address, 16)
        for index, value in enumerate(words.lower().split()):
            register = _SCB_ADDRESS.get(base + index * 4)
            if register and not fields[register]["valid"]:
                fields[register] = {"valid": True, "value": value, "source": "scb.txt"}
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


def crash_report(env, client, state, destination, *, elf=None):
    destination = path(destination)
    if destination.resolve().is_relative_to(client.root.parent if client.expected_pid is not None else client.root):
        raise AtlasError("invalid_output", "Write crash evidence outside the session directory", exit_code=2)
    destination.mkdir(parents=True, exist_ok=True)
    report = {"status": "collected", "path": str(destination), "session_id": client.id,
              "generation": state.get("generation"), "session_status": state}
    if state.get("hostProcessRunning") is True:
        try:
            report["frame"] = {"missing": False, **vision.capture(env, client, destination / "frame.png", mask=True)}
        except AtlasError as error:
            report["frame"] = {"missing": True, "reason": error.code}
    else:
        report["frame"] = {"missing": True, "reason": "session_not_running"}
    texts = {}
    report["diagnostics"] = {}
    with logs.run_directory(client, state) as (_, fd, source):
        for name in ("registers.txt", "scb.txt"):
            texts[name], report["diagnostics"][name] = _read_diagnostic(fd, name, destination / name)
    report["diagnostic_source"] = source
    report["registers"] = _registers(texts)
    archived_dir = destination / "logs"
    archived = logs.export(client, state, archived_dir)
    report["logs"] = archived
    lua, stack = _lua_context(archived_dir, archived)
    report["lua"] = lua
    addresses = [value["value"] for register, value in report["registers"].items()
                 if register in {"PC", "LR"} and value["valid"]]
    for text in texts.values():
        for line in (text or "").splitlines():
            if re.search(r"stack|backtrace", line, re.I):
                stack.extend(_STACK.findall(line))
    addresses = list(dict.fromkeys(addresses + stack))[:128]
    report["symbolization"] = _symbols(env, elf, addresses)
    write_json(destination / "manifest.json", report)
    return report
