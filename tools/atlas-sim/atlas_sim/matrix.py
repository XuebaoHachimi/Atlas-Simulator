"""Parallel, independently reported Atlas Hub deployment verification."""
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import os
import re
import time
import uuid

from . import AtlasError, Deadline, atomic_output, open_regular, path, private_dir, write_json
from . import gestures, logs, packages, vision

GEOMETRY = {"p67": (336, 480), "n67": (336, 480), "n66": (192, 490), "o66": (212, 520), "q66": (212, 520)}
STEPS = {"pkg_install", "pkg_select", "pkg_list", "tap", "swipe", "screenshot", "wait_frame", "wait_log"}
_FIELDS = {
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


def _warm_storage(simulator, profiles):
    """Prepare the Runtime's shared directory and one erased template per size."""
    env = simulator.env
    with simulator.registry.lock("matrix-library:" + str(env.library)):
        for directory in (env.library, env.library / "instances", env.library / ".storage",
                          env.library / ".storage/erased"):
            directory.mkdir(mode=0o700, exist_ok=True)
            with private_dir(directory):
                pass
        storage = env.module("instance_storage")
        if not storage.clonefile_supported(env.library):
            return
        engine = env.module("bundled_runtime")._manifest(env.engine)
        manifest = engine["manifest"]
        core_hash = engine["files"][manifest["entrypoints"]["qemu"]]["sha256"]
        capabilities = storage.checked_capabilities(manifest, core_hash)
        if "nandPersistence" not in capabilities:
            raise AtlasError("matrix_storage", "Runtime lacks persistent NAND support")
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


def preflight(simulator, recipe):
    recipe = path(recipe)
    config = json.loads(recipe.read_text())
    if (not isinstance(config, dict) or config.get("version") != 1
            or not isinstance(config.get("devices"), list) or len(config["devices"]) != len(GEOMETRY)):
        raise AtlasError("invalid_recipe", "Expected a version 1 recipe with exactly five devices", exit_code=2)
    env = simulator.env
    doctor = env.doctor()
    if any(not available for name, available in doctor["checks"].items() if name != "library"):
        raise AtlasError("matrix_environment", "Engine, Runtime or Python is unavailable", doctor=doctor)
    env.library.mkdir(mode=0o700, parents=True, exist_ok=True)
    with private_dir(env.library):
        pass
    library = simulator.firmware()
    runtime = library.get("runtime", {})
    if runtime.get("ready") is not True:
        raise AtlasError("matrix_environment", "Runtime did not validate the shared library and engine", runtime=runtime)
    module = env.module("firmware_catalog")
    catalog = module.FirmwareCatalog(env.engine.parent / "Firmware", env.library,
                                     distribution="public" if runtime.get("profile") == "public" else "local")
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
            resolved = catalog.resolve_generic(profile) if catalog.imported_id(profile) else catalog.resolve_profile(profile)
            item = resolved["item"]
            actual = item.get("device") or item.get("model")
            matching_model = (isinstance(actual, str) and
                              (re.fullmatch(r"miwear\.watch\." + model + r"[a-z]*", actual)
                               or (model == "q66" and actual == "q66")))
            if not matching_model or (item.get("width"), item.get("height")) != GEOMETRY[model]:
                raise AtlasError("profile_mismatch", f"{profile} cannot represent {model}")
            steps = row.get("steps")
            if not isinstance(steps, list) or not steps:
                raise AtlasError("invalid_recipe", "Device requires at least one business step")
            row["steps"] = [_check_step(step, recipe.parent) for step in steps]
            for step in row["steps"]:
                if step["action"] == "pkg_install":
                    packages.inspect(env, step["file"], profile)
            for key, default in (("timeout", 240), ("boot_timeout", 100), ("cleanup_timeout", 60)):
                Deadline(row.get(key, config.get(key, default)))
            resolved_profiles.append(resolved)
        except (AtlasError, OSError, ValueError, KeyError, TypeError) as error:
            errors.append({"model": row.get("model") if isinstance(row, dict) else None,
                           "profile": row.get("profile") if isinstance(row, dict) else None,
                           "code": getattr(error, "code", "preflight_failed"), "message": str(error)})
    if errors:
        raise AtlasError("matrix_preflight", "Matrix preflight failed; no instances were launched", failures=errors)
    _warm_storage(simulator, resolved_profiles)
    return config


def _action(simulator, instance, step, timeout, output):
    client = simulator.client(instance)
    env = simulator.env
    kwargs = {key: value for key, value in step.items() if key not in {"action", "required", "timeout"}}
    action = step["action"]
    if action == "pkg_install":
        source = kwargs.pop("file")
        result = packages.install(env, client, source, timeout=timeout, **kwargs)
        if result.get("status") != "completed":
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
        return logs.wait_log(client, simulator.status(instance, timeout), timeout=timeout, **kwargs)
    return getattr(gestures, action)(client, timeout=timeout, **kwargs)


def _error(exception):
    if isinstance(exception, AtlasError):
        return exception.result()
    return AtlasError("matrix_step_failed", str(exception)).result()


def _row(simulator, config, device, directory, run_id):
    model = device["model"]
    name = "matrix-" + run_id + "-" + model
    result = {"model": model, "profile": device["profile"], "alias": name, "steps": []}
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

    deadline = Deadline(option("timeout", 240))
    created = False
    try:
        instance = simulator.registry.create(name, device["profile"])
        created = True
        result["instance_id"] = instance["uuid"]
        booted = step("up", lambda: simulator.up(name, timeout=min(deadline.check(), option("boot_timeout", 100))))
        if booted:
            control = step("control", lambda: _control(simulator, name, model, deadline))
            first_frame = step("first_frame", lambda: vision.wait_frame(
                simulator.env, simulator.client(name), timeout=deadline.check(),
                output=directory / "first-frame.png", mask=True))
        else:
            control = first_frame = False
        blocked = not (control and first_frame)
        for index, spec in enumerate(device["steps"], 1):
            required = spec.get("required", True)
            if blocked:
                result["steps"].append({"step": spec["action"], "required": required, "ok": False,
                                        "status": "skipped", "reason": "prerequisite_failed"})
                continue
            passed = step(spec["action"], lambda: _action(simulator, name, spec,
                          min(deadline.check(), spec.get("timeout", 60)), directory / f"step-{index:02d}.png"), required)
            blocked = required and not passed
    except Exception as error:
        result["steps"].append({"step": "orchestration", "required": True, **_error(error)})
    finally:
        if created and name in simulator.registry.read()["sessions"]:
            step("stop_commit", lambda: _cleanup(simulator, name, directory, option("cleanup_timeout", 60)))
        elif created:
            result["steps"].append({"step": "stop_commit", "required": False, "ok": True,
                                    "receipt": {"status": "not_started"}})
        result["ok"] = all(item["ok"] for item in result["steps"] if item["required"])
        write_json(directory / "device.json", result)
    return result


def _control(simulator, name, model, deadline):
    state = simulator.status(name, deadline.check())
    client = simulator.client(name)
    if state.get("hostProcessRunning") is not True or client.geometry != GEOMETRY[model]:
        raise AtlasError("control_unverified", "Control channel or display geometry did not match", receipt=state)
    return state


def _cleanup(simulator, name, directory, timeout):
    result = simulator.down(name, commit=True, export_logs=directory / "logs", timeout=timeout)
    if result.get("committed") is not True or result.get("cleanup") != "reaped":
        raise AtlasError("cleanup_unverified", "Stop/commit receipt did not pass", receipt=result)
    return result


def _report(directory, config, rows, issue=None):
    value = {"ok": issue is None and all(row["ok"] for row in rows), "version": 1,
             "status": "preflight_failed" if issue else "completed", "path": str(directory),
             "recipe": str(config), "devices": rows}
    if issue:
        value["preflight"] = issue
    write_json(directory / "summary.json", value)
    lines = ["# Atlas Hub 模拟器验收", "", "**结果** " + ("通过" if value["ok"] else "失败"), ""]
    if issue:
        lines.append(issue["error"]["message"])
        lines.extend(f"- {item['model']} ({item['profile']}) {item['message']}" for item in issue.get("failures", []))
    else:
        lines += ["| 机型 | 结果 | 步骤 |", "| --- | --- | --- |"]
        for row in rows:
            steps = "、".join(item["step"] + ("✓" if item["ok"] else "✗") for item in row["steps"])
            if not steps:
                steps = row["error"]["message"].replace("|", "\\|").replace("\n", " ")
            lines.append(f"| [{row['model']}]({row['model']}/device.json) | {'通过' if row['ok'] else '失败'} | {steps} |")
    with atomic_output(directory / "report.md") as stream:
        stream.write(("\n".join(lines) + "\n").encode())
    return value


def run(simulator, recipe, output, *, jobs=3):
    if type(jobs) is not int or not 1 <= jobs <= 5:
        raise AtlasError("invalid_jobs", "Parallelism must be 1–5", exit_code=2)
    output = path(output)
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        raise AtlasError("matrix_output_exists", "Matrix output must be an empty directory")
    try:
        config = preflight(simulator, recipe)
    except (AtlasError, OSError, ValueError, TypeError) as error:
        return _report(output, recipe, [], _error(error))
    completed = {}
    run_id = uuid.uuid4().hex[:10]
    with ThreadPoolExecutor(max_workers=jobs, thread_name_prefix="atlas-matrix") as pool:
        futures = {pool.submit(_row, simulator, config, row, output / row["model"], run_id): row["model"]
                   for row in config["devices"]}
        for future in as_completed(futures):
            model = futures[future]
            try:
                completed[model] = future.result()
            except Exception as error:
                completed[model] = {"model": model, **_error(error), "steps": []}
                (output / model).mkdir(mode=0o700, exist_ok=True)
                write_json(output / model / "device.json", completed[model])
    rows = [completed[row["model"]] for row in config["devices"]]
    return _report(output, recipe, rows)
