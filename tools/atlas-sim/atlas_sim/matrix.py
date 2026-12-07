"""Serial Atlas Hub acceptance with exact firmware and host build identities."""
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import re
import time
import uuid

from . import DIR_FLAGS, AtlasError, Deadline, atomic_output, open_regular, path, private_dir, write_json
from . import diagnostics, gestures, logs, packages, vision
from .client import is_uuid
from .session import TMP_ROOT

GEOMETRY = {"p67": (336, 480), "n67": (336, 480), "n66": (192, 490), "o66": (212, 520), "q66": (212, 520)}
TARGETS = {
    "p67": ("3.101.043", "519307675665e4866d722a8119a98589c397b614ac3294cb87bfc86de45756ec", 5, "861620000101"),
    "n67": ("3.1.175", "4f43b325addd6d9e6e7c7e2a4d00ffe3f23d5fb1560d8fe503544002ac1f516b", 6, "861620000102"),
    "n66": ("3.1.32", "9c02dab4020b2cc9666ee7d34cf27d311b76aadcec519a38361bbcbd94c53264", 8, "861620000103"),
    "o66": ("3.1.28", "fb726472416e99ba11d1c20ce8f0d4f0831a6e9a673d63bb5918e2c3921d8845", 9, "861620000104"),
    "q66": ("4.100.139", "31ce82257f7c127950dc5070b86316730cf468a41f0d004559e41e7d923b2c74", 10, "861620000105"),
}
MIN_FREE = 4 << 30
ROW_RESERVE = 2 << 30
STEPS = {"guest_pair", "pkg_install", "pkg_select", "pkg_list", "tap", "swipe", "screenshot", "wait_frame", "wait_log"}
_FIELDS = {
    "guest_pair": (set(), {"confirm", "settle"}),
    "pkg_install": ({"file"}, {"select", "identifier"}),
    "pkg_select": ({"identifier"}, set()),
    "pkg_list": (set(), {"kind"}),
    "tap": ({"x", "y"}, {"pct"}),
    "swipe": ({"x1", "y1", "x2", "y2"}, {"ms", "pct"}),
    "screenshot": (set(), {"mask"}),
    "wait_frame": (set(), {"changed", "mask"}),
    "wait_log": ({"regex"}, {"name"}),
}


def _check_step(step, base):
    if not isinstance(step, dict) or step.get("action") not in STEPS:
        raise AtlasError("invalid_recipe", f"Unknown matrix step: {step!r}", exit_code=2)
    action = step["action"]
    need, optional = _FIELDS[action]
    keys = set(step) - {"action", "required", "timeout"}
    if not need <= keys <= need | optional or type(step.get("required", True)) is not bool:
        raise AtlasError("invalid_recipe", f"Invalid {action} arguments: {sorted(keys)}", exit_code=2)
    Deadline(step.get("timeout", 60))
    if "confirm" in step:
        point = step["confirm"]
        if type(point) is not list or len(point) != 2 or any(type(value) is not int or value < 0 for value in point):
            raise AtlasError("invalid_recipe", "guest_pair.confirm must contain two pixel coordinates")
    if "settle" in step and (type(step["settle"]) is not int or not 0 <= step["settle"] < step.get("timeout", 60)):
        raise AtlasError("invalid_recipe", "guest_pair.settle must be shorter than the step timeout")
    for key in ("select", "pct", "mask", "changed"):
        if key in step and type(step[key]) is not bool:
            raise AtlasError("invalid_recipe", f"{action}.{key} must be boolean", exit_code=2)
    if action == "pkg_install":
        if not isinstance(step["file"], str):
            raise AtlasError("invalid_recipe", "Package path must be a string", exit_code=2)
        source = base / step["file"]
        with os.fdopen(open_regular(source, owned=False), "rb") as file:
            if not 0 < os.fstat(file.fileno()).st_size <= packages.MAX_BYTES:
                raise AtlasError("invalid_recipe", f"Package size is invalid: {source}", exit_code=2)
        return {**step, "file": str(source)}
    if action == "wait_log":
        if step.get("name", "uart0.log") not in logs.NAMES or not isinstance(step["regex"], str):
            raise AtlasError("invalid_recipe", "Invalid log name or regex", exit_code=2)
        try:
            re.compile(step["regex"])
        except re.error as error:
            raise AtlasError("invalid_recipe", str(error), exit_code=2) from error
    return step


def _engine_storage(env):
    storage = env.module("instance_storage")
    engine = env.module("bundled_runtime")._manifest(env.engine)
    manifest = engine["manifest"]
    core_hash = engine["files"][manifest["entrypoints"]["qemu"]]["sha256"]
    return storage, core_hash, storage.checked_capabilities(manifest, core_hash)


def _warm_storage(simulator, profiles):
    """Prepare the Runtime's shared directory and one erased template per size."""
    env = simulator.env
    for directory in (env.library / "instances", env.library / ".storage/erased"):
        directory.mkdir(mode=0o700, exist_ok=True)
        with private_dir(directory):
            pass
    storage, core_hash, capabilities = _engine_storage(env)
    if not storage.clonefile_supported(env.library):
        return
    minative = env.module("minative")
    sizes = set()
    for resolved in profiles:
        profile, assets = resolved["recipe"], resolved["assets"]
        board = minative._json(path(assets["board"]["path"])) if "board" in assets else None
        plan = {"profileID": resolved["profileID"], "identity": {
            "profile": profile, "ap": assets["ap"], "qemu": {"sha256": core_hash},
            "runtimeCapabilities": capabilities, "board": board}}
        firmware = storage._firmware(plan, capabilities["nandPersistence"])
        sizes.update(image[1] for image in firmware.images)
    for size in sorted(sizes):
        storage.erased_template(env.library, size)


def _disk_space(library, output, *, reserve=0):
    free = {"library": shutil.disk_usage(library).free, "output": shutil.disk_usage(output).free,
            "working": shutil.disk_usage(TMP_ROOT).free}
    if min(free.values()) <= MIN_FREE + reserve:
        raise AtlasError("matrix_disk_space", "Insufficient space above the 4 GiB free-space floor",
                         freeBytes=free, minimumBytes=MIN_FREE, reserveBytes=reserve)
    return free


def _sha256(source, limit):
    with os.fdopen(open_regular(source, owned=False), "rb") as stream:
        size = os.fstat(stream.fileno()).st_size
        if not 1 <= size <= limit:
            raise AtlasError("profile_mismatch", f"Invalid byte count for {source}")
        digest = hashlib.sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
        return digest.hexdigest()


def _exact_row(row, resolved):
    firmware, digest, build, _ = TARGETS[row["model"]]
    expected = {"firmware": firmware, "ap_sha256": digest, "build_id": build}
    ap = resolved["assets"]["ap"]
    if (any(row.get(key) != value for key, value in expected.items())
            or type(row.get("build_id")) is not int
            or resolved["profileID"] != row["profile"]
            or resolved["recipe"].get("version") != firmware
            or resolved["recipe"]["ap"].get("sha256") != digest
            or ap.get("sha256") != digest
            or _sha256(path(ap["path"]), 64 << 20) != digest):
        raise AtlasError("profile_mismatch", f"Expected Atlas Hub {row['model']} {firmware}, AP {digest}, host build {build}")


def _read_metadata(source):
    with os.fdopen(open_regular(source, owned=False), "rb") as stream:
        raw = stream.read((1 << 20) + 1)
    if len(raw) > 1 << 20:
        raise AtlasError("invalid_recipe", f"Host metadata exceeds 1 MiB: {source}")
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise AtlasError("invalid_recipe", f"Host metadata must be an object: {source}")
    return value, hashlib.sha256(raw).hexdigest()


def _check_host(row, source, inspected, base):
    firmware, digest, build, face = TARGETS[row["model"]]
    config, config_digest = _read_metadata(base / row["host_profile"])
    manifest, _ = _read_metadata(base / row["host_manifest"])
    manager_digest = inspected.get("sha256")
    expected = {"model_id": row["model"], "firmware": firmware, "ap_sha256": digest,
                "build_id": build, "face_id": face}
    if (any(config.get(key) != value for key, value in expected.items())
            or type(config.get("build_id")) is not int
            or manifest.get("target") != row["model"] or manifest.get("faceId") != face
            or manifest.get("profile_sha256") != config_digest
            or inspected.get("metadata", {}).get("faceID") != face
            or not isinstance(manager_digest, str) or re.fullmatch("[0-9a-f]{64}", manager_digest) is None
            or manifest["artifacts"]["manager"]["sha256"] != manager_digest
            or inspected.get("bytes") != manifest["artifacts"]["manager"]["bytes"]):
        raise AtlasError("host_build_mismatch", f"Manager {source} does not match {row['model']} host build {build}")
    return manager_digest


def preflight(simulator, recipe):
    recipe = path(recipe)
    config = json.loads(recipe.read_text())
    if (not isinstance(config, dict) or config.get("version") != 2
            or not isinstance(config.get("devices"), list) or len(config["devices"]) != len(GEOMETRY)):
        raise AtlasError("invalid_recipe", "Expected a version 2 recipe with exactly five devices", exit_code=2)
    env = simulator.env
    selected = tuple(dict.fromkeys(row["profile"] for row in config["devices"]
                                   if isinstance(row, dict) and isinstance(row.get("profile"), str) and row["profile"]))
    doctor = env.doctor()
    if any(not available for name, available in doctor["checks"].items() if name != "library"):
        raise AtlasError("matrix_environment", "Engine, Runtime or Python is unavailable", doctor=doctor,
                         firmware_capabilities=diagnostics.firmware_report(env, (), selected))
    try:
        env.library.mkdir(mode=0o700, parents=True, exist_ok=True)
        with private_dir(env.library):
            pass
        library = simulator.firmware("capabilities", profiles=selected)
    except (AtlasError, OSError, ValueError) as error:
        raise AtlasError("matrix_environment", str(error),
                         firmware_capabilities=diagnostics.firmware_report(env, (), selected)) from error
    reports = library.get("firmware_capabilities", {})
    runtime = library.get("runtime", {})
    if runtime.get("ready") is not True:
        raise AtlasError("matrix_environment", "Runtime did not validate the shared library and engine", runtime=runtime,
                         firmware_capabilities=reports)
    try:
        module = env.module("firmware_catalog")
        catalog = module.FirmwareCatalog(env.firmware_catalog, env.library,
                                         distribution="public" if runtime.get("profile") == "public" else "local")
    except (AtlasError, OSError, ValueError) as error:
        raise AtlasError("matrix_environment", str(error), firmware_capabilities=reports) from error
    models, profiles, errors, resolved_profiles = [], [], [], []
    for row in config["devices"]:
        try:
            if not isinstance(row, dict):
                raise AtlasError("invalid_recipe", "Device entry must be an object")
            model, profile = row.get("model"), row.get("profile")
            if model not in GEOMETRY or not isinstance(profile, str) or not profile:
                raise AtlasError("invalid_recipe", "Every row requires an Atlas Hub model and an exact profile ID")
            if model in models or profile in profiles:
                raise AtlasError("invalid_recipe", "Model and profile entries must be unique")
            models.append(model)
            profiles.append(profile)
            checked = reports.get(profile)
            if not checked or checked.get("profileID") != profile:
                raise AtlasError("matrix_storage", f"No diagnostics for exact profile {profile}")
            ap = checked["apSHA256"]
            if ap.get("matches") is not True or ap.get("actualSHA256") != row.get("ap_sha256"):
                raise AtlasError("profile_mismatch", f"Measured AP SHA-256 does not match the matrix recipe for {profile}")
            for name in diagnostics.CAPABILITIES:
                capability = checked[name]
                if capability.get("available") is not True:
                    raise AtlasError(capability.get("code", "matrix_storage"), f"{profile} {name}: {capability.get('reason', 'unavailable')}")
            resolved = catalog.resolve_generic(profile) if catalog.imported_id(profile) else catalog.resolve_profile(profile)
            item = resolved["item"]
            actual = item.get("device") or item.get("model")
            matching_model = (isinstance(actual, str) and
                              (re.fullmatch(r"miwear\.watch\." + model + r"[a-z]*", actual)
                               or (model == "q66" and actual == "q66")))
            if not matching_model or (item.get("width"), item.get("height")) != GEOMETRY[model]:
                raise AtlasError("profile_mismatch", f"{profile} cannot represent {model}")
            _exact_row(row, resolved)
            steps = row.get("steps")
            if not isinstance(steps, list) or not steps:
                raise AtlasError("invalid_recipe", "Device requires at least one business step")
            row["steps"] = [_check_step(step, recipe.parent) for step in steps]
            installs = 0
            for step in row["steps"]:
                if step["action"] == "guest_pair" and "confirm" in step:
                    if any(pixel >= limit for pixel, limit in zip(step["confirm"], GEOMETRY[model])):
                        raise AtlasError("invalid_recipe", f"Pairing confirmation for {model} is outside its display")
                if step["action"] == "pkg_install":
                    report = packages.inspect(env, step["file"], profile)
                    if report.get("format") == "watchface_bin_candidate":
                        if not step.get("required", True):
                            raise AtlasError("invalid_recipe", f"{model} manager installation must be required")
                        step["expected_sha256"] = _check_host(row, step["file"], report, recipe.parent)
                        installs += 1
            if installs != 1:
                raise AtlasError("invalid_recipe", f"{model} requires exactly one verified Atlas Hub manager BIN")
            for key, default in (("timeout", 240), ("boot_timeout", 100), ("cleanup_timeout", 60)):
                Deadline(row.get(key, config.get(key, default)))
            resolved_profiles.append(resolved)
        except (AtlasError, OSError, ValueError, KeyError, TypeError) as error:
            errors.append({"model": row.get("model") if isinstance(row, dict) else None,
                           "profile": row.get("profile") if isinstance(row, dict) else None,
                           "code": getattr(error, "code", "preflight_failed"), "message": str(error)})
    if errors:
        raise AtlasError("matrix_preflight", "Matrix preflight failed; no instances were launched", failures=errors,
                         firmware_capabilities=reports)
    config["resolved_profiles"] = resolved_profiles
    config["firmware_capabilities"] = reports
    return config


def _action(simulator, session, step, timeout, output):
    client = simulator.client_for(session)
    env = simulator.env
    kwargs = {key: value for key, value in step.items() if key not in {"action", "required", "timeout"}}
    action = step["action"]
    if action == "guest_pair":
        point = kwargs.get("confirm")
        deadline = Deadline(timeout)
        if kwargs.get("settle"):
            deadline.pause(kwargs["settle"])
        confirm = (lambda generation: gestures.tap(client, *point, expected_generation=generation,
                                                    timeout=min(10, deadline.check()))) if point else None
        try:
            return packages.connect(client, timeout=deadline.check(), confirm=confirm)
        except AtlasError as error:
            receipt = error.details.get("receipt") or {}
            if receipt.get("failurePhase") != "gatt" or receipt.get("failureCode") != "gatt_timeout":
                raise
            # The guest may have advertised before its business service was
            # ready. This retry is limited to discovery, before any BindInfo.
            deadline.pause(1)
            return packages.connect(client, timeout=deadline.check(), confirm=confirm)
    if action == "pkg_install":
        source = kwargs.pop("file")
        result = packages.install(env, client, source, timeout=timeout, **kwargs)
        expected = kwargs.get("expected_sha256")
        if result.get("status") != "completed" or (expected is not None and result.get("sha256") != expected):
            raise AtlasError("install_unverified", "Package installation is unconfirmed", receipt=result)
        return result
    if action == "pkg_select":
        return packages.select(client, timeout=timeout, **kwargs)
    if action == "pkg_list":
        return packages.inventory(client, kwargs.get("kind", "watchface"), timeout=timeout)
    if action == "wait_frame":
        return vision.wait_frame(env, client, timeout=timeout, output=output, **kwargs)
    if action == "screenshot":
        return vision.capture(env, client, output, timeout=timeout, **kwargs)
    if action == "wait_log":
        return logs.wait_log(client, simulator.status_for(session, timeout), timeout=timeout, **kwargs)
    return getattr(gestures, action)(client, timeout=timeout, **kwargs)


def _error(exception):
    if isinstance(exception, AtlasError):
        return exception.result()
    return AtlasError("matrix_step_failed", str(exception)).result()


def _device_evidence(env, config, profile):
    return {**env.engine_selection(), "firmware_capabilities": config.get("firmware_capabilities", {}).get(profile)}


def _row(simulator, config, device, directory, run_id, *, directory_fd=None):
    model = device["model"]
    name = "matrix-" + run_id + "-" + model
    result = {key: device[key] for key in ("model", "profile", "firmware", "ap_sha256", "build_id")}
    result.update(_device_evidence(simulator.env, config, device["profile"]), alias=name, steps=[], reclaimed=True)
    if directory_fd is None:
        directory.mkdir(mode=0o700)

    def step(label, call, required=True):
        start = time.monotonic()
        try:
            receipt = call()
            item = {"ok": True, "receipt": receipt}
        except Exception as error:
            item = _error(error)
        result["steps"].append({"step": label, "required": required, **item,
                                "seconds": round(time.monotonic() - start, 3)})
        return item["ok"]

    def option(key, default):
        return device.get(key, config.get(key, default))

    def remember_session(session):
        nonlocal original_session
        if (not isinstance(session, dict) or session.get("instance_id") != result["instance_id"]
                or session.get("borrowed") is True or not is_uuid(session.get("id"))
                or not isinstance(session.get("session"), str) or not Path(session["session"]).is_absolute()):
            raise AtlasError("session_unverified", "Matrix boot did not return the owned session identity")
        original_session = dict(session)
        result.update(session_id=session["id"], session_directory=session["session"])

    def boot():
        launch_token = uuid.uuid4().hex
        try:
            receipt = simulator.up(result["instance_id"], timeout=min(deadline.check(), option("boot_timeout", 100)),
                                   launch_token=launch_token, on_prepared=remember_session)
        except AtlasError as error:
            if error.details.get("launch_token") == launch_token:
                remember_session(error.details.get("session"))
            raise
        remember_session(receipt["session"])
        return receipt

    def active_session(*, allow_absent=False):
        sessions = [item for item in simulator.registry.read()["sessions"].values()
                    if item.get("instance_id") == result["instance_id"]]
        if not sessions and allow_absent:
            return None
        if (len(sessions) != 1 or original_session is None
                or _session_identity(sessions[0]) != _session_identity(original_session)):
            raise AtlasError("session_replaced", "Matrix instance no longer owns the session returned by up")
        return original_session

    def settle():
        if active_session(allow_absent=original_session is None) is not None:
            stopped = step("stop_commit", lambda: _cleanup(
                simulator, original_session, directory, option("cleanup_timeout", 60)))
            if not stopped and result["steps"][-1]["error"]["code"] in {"session_not_found", "session_replaced"}:
                return
            if active_session(allow_absent=True) is not None:
                step("stop_discard", lambda: simulator.down(
                    original_session["session"], expected_session=_session_identity(original_session),
                    discard=True, timeout=option("cleanup_timeout", 60)))
                if active_session(allow_absent=True) is not None:
                    return
        result["reclaimed"] = step("reclaim_instance", lambda: _reclaim(simulator, result["instance_id"]))

    deadline = Deadline(option("timeout", 240))
    created = False
    original_session = None
    try:
        result["freeBeforeBytes"] = _disk_space(simulator.env.library, directory, reserve=ROW_RESERVE)
        instance = simulator.instances.create(name, device["profile"], sync=False)
        created = True
        result["reclaimed"] = False
        result["instance_id"] = instance["uuid"]
        booted = step("up", boot)
        if booted:
            control = step("control", lambda: _control(simulator, active_session(), model, deadline))
            first_frame = step("first_frame", lambda: vision.wait_frame(
                simulator.env, simulator.client_for(active_session()), timeout=deadline.check(),
                output=directory / "first-frame.png", mask=True))
        else:
            control = first_frame = False
        blocked = not (control and first_frame)
        for index, spec in enumerate(device["steps"], 1):
            manager_install = "expected_sha256" in spec
            required = manager_install or spec.get("required", True)
            if blocked:
                result["steps"].append({"step": spec["action"], "required": required, "ok": False,
                                        "status": "skipped", "reason": "prerequisite_failed"})
                continue
            passed = step(spec["action"], lambda: _action(simulator, active_session(), spec,
                          min(deadline.check(), spec.get("timeout", 60)), directory / f"step-{index:02d}.png"), required)
            if manager_install and passed:
                result["manager_sha256"] = result["steps"][-1]["receipt"]["sha256"]
            blocked = required and not passed
    except Exception as error:
        result["steps"].append({"step": "orchestration", "required": True, **_error(error)})
    finally:
        if created:
            try:
                settle()
            except (AtlasError, OSError) as error:
                result["steps"].append({"step": "cleanup_identity", "required": True, **_error(error)})
        disk_after = step("disk_space", lambda: _disk_space(simulator.env.library, directory))
        result["diskVerified"] = "freeBeforeBytes" in result and disk_after
        result["ok"] = result["reclaimed"] and "manager_sha256" in result and all(
            item["ok"] for item in result["steps"] if item["required"])
        write_json(directory / "device.json", result, dir_fd=directory_fd)
    return result


def _session_identity(session):
    return session.get("id"), session.get("session")


def _control(simulator, session, model, deadline):
    state = simulator.status_for(session, deadline.check())
    client = simulator.client_for(session)
    if state.get("hostProcessRunning") is not True or client.geometry != GEOMETRY[model]:
        raise AtlasError("control_unverified", "Control channel or display geometry did not match", receipt=state)
    return state


def _cleanup(simulator, session, directory, timeout):
    deadline = Deadline(timeout)
    arguments = {"commit": True, "export_logs": directory / "logs", "expected_session": _session_identity(session)}
    try:
        result = simulator.down(session["session"], timeout=deadline.check(), **arguments)
    except AtlasError as error:
        if error.code == "archive_unavailable":
            # A helper that never started has no log generation. Settle its
            # original storage transaction before the row attempts discard.
            del arguments["export_logs"]
        elif error.code != "bundled_input_error" or error.details.get("cleanup") != "reaped":
            raise
        # Also retry once after a reaped process's APFS writeback settles.
        result = simulator.down(session["session"], timeout=deadline.check(), **arguments)
    if result.get("status") == "not_started":
        return result
    if result.get("committed") is not True or result.get("cleanup") != "reaped":
        raise AtlasError("cleanup_unverified", "Stop/commit receipt did not pass", receipt=result)
    return result


def _reclaim(simulator, instance_id):
    result = simulator.delete_instance(instance_id)
    if (result.get("status") != "deleted" or result.get("instance_id") != instance_id
            or (simulator.env.library / "instances" / instance_id).exists()):
        raise AtlasError("cleanup_unverified", "Matrix instance working files were not reclaimed", receipt=result)
    return result


def _report(directory, config, rows, issue=None, checked=None, *, directory_fd, evidence=None):
    value = {"ok": issue is None and all(row["ok"] for row in rows), "version": 2,
             "status": "preflight_failed" if issue else "preflight_passed" if checked is not None else "completed",
             "path": str(directory),
             "recipe": str(config), "devices": rows, **(evidence or {})}
    if checked is not None:
        value["preflight"] = checked
    if issue:
        value["preflight"] = issue
    write_json(directory / "summary.json", value, dir_fd=directory_fd)
    lines = ["# Atlas Hub 模拟器验收", "", "**结果** " + ("通过" if value["ok"] else "失败"), ""]
    if evidence:
        lines += [f"引擎 `{value['engine']}`（`{value['engine_source']}`）", ""]
        for profile, diagnostic in value["firmware_capabilities"].items():
            ap = diagnostic["apSHA256"]
            digest = ap.get("actualSHA256") or ap.get("reason") or "未取得实测摘要"
            lines.append(f"- `{profile}` AP SHA-256 `{digest}`")
            for name in diagnostics.CAPABILITIES:
                capability = diagnostic[name]
                reason = (f"可用（{capability.get('source', '已校验')}）" if capability["available"]
                          else f"{capability['code']} · {capability['reason']}")
                lines.append(f"  - `{name}` {reason}")
        lines.append("")
    if issue:
        lines.append(issue["error"]["message"])
        lines.extend(f"- {item['model']} ({item['profile']}) {item['message']}" for item in issue.get("failures", []))
    elif checked is not None:
        lines += [f"- {row['model']} {row['firmware']} · build {row['build_id']} · `{row['ap_sha256']}`"
                  for row in checked["devices"]]
    else:
        lines += ["| 机型 | 结果 | 步骤 |", "| --- | --- | --- |"]
        for row in rows:
            steps = "、".join(item["step"] + ("✓" if item["ok"] else "✗") for item in row["steps"])
            if not steps:
                steps = row["error"]["message"].replace("|", "\\|").replace("\n", " ")
            lines.append(f"| [{row['model']}]({row['model']}/device.json) | {'通过' if row['ok'] else '失败'} | {steps} |")
    with atomic_output(directory / "report.md", dir_fd=directory_fd) as stream:
        stream.write(("\n".join(lines) + "\n").encode())
    return value


@contextmanager
def _lock_output(output):
    # Lock the directory inode so alternate paths share the reservation, with
    # no marker in the report directory or state left behind on process exit.
    directory = output.resolve(strict=True)
    fd = os.open(directory, DIR_FLAGS)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        identity = os.fstat(fd)
        if not os.path.samestat(identity, directory.lstat()) or not os.path.samestat(identity, output.stat()):
            raise AtlasError("matrix_output_changed", "Matrix output directory changed while waiting for its lock")
        yield directory, fd
    finally:
        os.close(fd)


def run(simulator, recipe, output, *, jobs=1, preflight_only=False):
    if type(jobs) is not int or jobs != 1:
        raise AtlasError("invalid_jobs", "Atlas Hub acceptance requires --jobs 1", exit_code=2)
    output = path(output)
    output.mkdir(parents=True, exist_ok=True)
    with simulator.registry.library_lock("matrix-run"), _lock_output(output) as (output, output_fd):
        if os.listdir(output_fd):
            raise AtlasError("matrix_output_exists", "Matrix output must be an empty directory")
        evidence = {**simulator.env.engine_selection(), "firmware_capabilities": {}}
        try:
            config = preflight(simulator, recipe)
            evidence["firmware_capabilities"] = config.get("firmware_capabilities", {})
            free = _disk_space(simulator.env.library, output, reserve=ROW_RESERVE)
            if preflight_only:
                verified = [{key: row[key] for key in ("model", "profile", "firmware", "ap_sha256", "build_id")}
                            for row in config["devices"]]
                return _report(output, recipe, [], checked={"devices": verified, "freeBytes": free},
                               directory_fd=output_fd, evidence=evidence)
            _warm_storage(simulator, config["resolved_profiles"])
        except (AtlasError, OSError, ValueError, TypeError) as error:
            issue = _error(error)
            evidence["firmware_capabilities"] = issue.get("firmware_capabilities", evidence["firmware_capabilities"])
            return _report(output, recipe, [], issue, directory_fd=output_fd, evidence=evidence)
        rows = []
        run_id = uuid.uuid4().hex[:10]
        stop = False
        for row in config["devices"]:
            model = row["model"]
            directory = output / model
            os.mkdir(model, mode=0o700, dir_fd=output_fd)
            row_fd = os.open(model, DIR_FLAGS, dir_fd=output_fd)
            try:
                try:
                    if stop:
                        raise AtlasError("matrix_blocked", "Prior row did not verify cleanup or free space")
                    if not os.path.samestat(os.fstat(row_fd), directory.lstat()):
                        raise AtlasError("matrix_output_changed", "Matrix row path no longer matches the locked output")
                    result = _row(simulator, config, row, directory, run_id, directory_fd=row_fd)
                    stop = not (result["reclaimed"] and result["diskVerified"])
                except Exception as error:
                    stop = True
                    result = {"model": model, **_device_evidence(simulator.env, config, row.get("profile")),
                              **_error(error), "steps": []}
                    write_json(directory / "device.json", result, dir_fd=row_fd)
            finally:
                os.close(row_fd)
            rows.append(result)
        return _report(output, recipe, rows, directory_fd=output_fd, evidence=evidence)
