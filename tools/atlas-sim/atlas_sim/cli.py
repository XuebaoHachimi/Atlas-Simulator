"""atlas-sim command line entry point."""
import argparse
import json
from pathlib import Path
import sys

from . import AtlasError, __version__, write_json
from . import debug, gestures, logs, matrix, packages, params, snapshots, vision
from .session import Simulator


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise AtlasError("usage", message, exit_code=2)


def parser():
    root = Parser(prog="atlas-sim", description="Operate local Atlas Simulator sessions and verify guest behavior.")
    root.add_argument("--version", action="version", version=__version__)
    root.add_argument("--json", action="store_true", help="Machine JSON output. Can appear anywhere.")
    root.add_argument("-s", "--session", metavar="TARGET", help="Session alias, session UUID, or instance UUID.")
    top = root.add_subparsers(dest="command", required=True)

    def group(name, help_text):
        return top.add_parser(name, help=help_text).add_subparsers(dest="action", required=True)

    def lifecycle(command, help_text):
        entry = top.add_parser(command, help=help_text)
        entry.add_argument("target", nargs="?")
        return entry

    def timeout(entry, seconds):
        entry.add_argument("--timeout", type=float, default=seconds)

    top.add_parser("doctor", help="Check toolchain paths")
    entries = group("firmware", "List, inspect or import firmware")
    entries.add_parser("list")
    entries.add_parser("capabilities", help="Check exact firmware profiles offline").add_argument("profiles", nargs="*")
    for name in ("inspect", "import"):
        item = entries.add_parser(name)
        item.add_argument("source")
        if name == "import":
            item.add_argument("--model")
    entries = group("instance", "Manage CLI and Atlas Simulator instances")
    item = entries.add_parser("create")
    item.add_argument("alias")
    item.add_argument("--profile", required=True)
    item.add_argument("--no-sync-app", action="store_true")
    entries.add_parser("list")
    entries.add_parser("sync")
    item = entries.add_parser("delete")
    item.add_argument("target")
    item.add_argument("--keep-app", action="store_true")
    entries.add_parser("show").add_argument("target")
    item = lifecycle("up", "Prepare and start an owned session")
    item.add_argument("--profile", help="Override the selected profile or use an ephemeral alias")
    item.add_argument("--gdb", action="store_true")
    item.add_argument("--gdb-port", type=int)
    item.add_argument("--gdb-wait", action="store_true")
    item.add_argument("--skip-oobe", action=argparse.BooleanOptionalAction, default=None)
    item.add_argument("--virtual-serial")
    item.add_argument("--virtual-address")
    timeout(item, 90)
    item = lifecycle("down", "Reap the guest, optionally commit, and archive logs")
    mode = item.add_mutually_exclusive_group()
    mode.add_argument("--commit", action="store_true")
    mode.add_argument("--discard", action="store_true", help="Release only a verified, already rolled-back transaction")
    item.add_argument("--tail-frame")
    item.add_argument("--export-logs", metavar="DIRECTORY")
    timeout(item, 60)
    item = lifecycle("reboot", "Commit and cold-boot the same instance UUID")
    item.add_argument("--tail-frame")
    item.add_argument("--export-logs", metavar="DIRECTORY")
    timeout(item, 150)
    top.add_parser("ps", help="List active and retained sessions").add_argument("--discover", action="store_true")
    lifecycle("status", "Read session state")
    item = top.add_parser("attach", help="Borrow running GUI sessions by name, UUID, or absolute directory")
    item.add_argument("source", nargs="?")
    item.add_argument("--auto", action="store_true")
    item.add_argument("--alias")
    lifecycle("detach", "Remove a borrowed session from the registry")

    def display(entry, required=False):
        entry.add_argument("--output", "-o", required=required)
        entry.add_argument("--mask", action="store_true")

    item = top.add_parser("screenshot", help="Save a stable PNG")
    display(item, True)
    timeout(item, 10)
    item = top.add_parser("wait-frame", help="Wait for a first non-black frame or a visible change")
    item.add_argument("--changed", action="store_true")
    item.add_argument("--baseline", metavar="JSON_FILE")
    display(item)
    timeout(item, 30)
    item = top.add_parser("record", help="Record a timed clip or start/stop a background recording")

    def video(entry, required=False):
        display(entry, required)
        entry.add_argument("--fps", type=int, default=10)
        entry.add_argument("--keyframes-dir")

    video(item)
    item.add_argument("--seconds", type=float)
    entries = item.add_subparsers(dest="action")
    video(entries.add_parser("start"), True)
    item = entries.add_parser("stop")
    item.add_argument("record_id", nargs="?")
    timeout(item, 50)

    for name, coordinates, duration in (("tap", ("x", "y"), None), ("long-press", ("x", "y"), 600),
             ("swipe", ("x1", "y1", "x2", "y2"), 350), ("drag", ("x1", "y1", "x2", "y2"), 550)):
        item = top.add_parser(name, help="Send a touch gesture")
        for coordinate in coordinates:
            item.add_argument(coordinate, type=float)
        item.add_argument("--pct", action="store_true")
        if duration is not None:
            item.add_argument("--ms", type=int, default=duration)
        if name == "drag":
            item.add_argument("--hold-ms", type=int, default=250)
    item = top.add_parser("button", help="Send a supported physical button click")
    item.add_argument("name", choices=("lower", "crown"))
    item.add_argument("--clicks", type=int, choices=(1, 2), default=1)

    item = top.add_parser("logs", help="Read, follow or export Runtime logs")
    item.add_argument("--name", choices=logs.NAMES, default="uart0.log")
    item.add_argument("-f", "--follow", action="store_true")
    timeout(item, None)
    entries = item.add_subparsers(dest="action")
    entries.add_parser("export").add_argument("destination")
    item = top.add_parser("wait-log", help="Wait for a regex across log chunks")
    item.add_argument("--regex", required=True)
    item.add_argument("--name", choices=logs.NAMES, default="uart0.log")
    timeout(item, 30)
    entries = group("pkg", "Manage native guest packages and installation receipts")
    item = entries.add_parser("inspect")
    item.add_argument("source")
    item.add_argument("--profile")
    item = entries.add_parser("list")
    item.add_argument("--kind", choices=("quickapp", "watchface"), default="watchface")
    timeout(item, 60)
    item = entries.add_parser("connect")
    item.add_argument("--confirm", type=int, nargs=2, metavar=("X", "Y"))
    timeout(item, 90)
    item = entries.add_parser("install")
    item.add_argument("source")
    item.add_argument("--select", action="store_true")
    item.add_argument("--identifier")
    item.add_argument("--receipt", help="Save the verified install receipt as JSON")
    timeout(item, 90)
    item = entries.add_parser("receipt", help="Query an RPK install and retry saving its original receipt")
    item.add_argument("operation_id", metavar="OPERATION_ID")
    timeout(item, 60)
    for name in ("select", "uninstall"):
        item = entries.add_parser(name)
        item.add_argument("identifier")
        if name == "uninstall":
            item.add_argument("--fingerprint")
        timeout(item, 60)

    entries = group("interconnect", "Transfer messages for an installed RPK over virtual MiWear")
    item = entries.add_parser("open")
    item.add_argument("package")
    item.add_argument("install_operation")
    for name in ("status", "send", "poll", "close"):
        item = entries.add_parser(name)
        item.add_argument("bridge")
        if name in ("send", "poll"):
            item.add_argument("package")
            item.add_argument("generation", type=int)
        if name == "send":
            item.add_argument("value", help="Message bytes in hexadecimal")

    entries = group("param", "Read or update typed instance or live parameters")
    for name in ("list", "set"):
        item = entries.add_parser(name)
        item.add_argument("--instance")
        item.add_argument("--live", action="store_true")
        if name == "set":
            item.add_argument("key")
            item.add_argument("value", help="Typed JSON value")
    entries = group("adc", "Read or write supported PMU raw ADC channels")
    entries.add_parser("get")
    entries.add_parser("set").add_argument("values", help="Raw values as JSON array")
    entries = group("snapshot", "Manage Runtime named APFS snapshots")
    for name in ("save", "list", "restore", "delete"):
        item = entries.add_parser(name)
        item.add_argument("target")
        if name != "list":
            item.add_argument("name")
        if name == "save":
            item.add_argument("--force", action="store_true")
        if name in ("save", "restore"):
            timeout(item, 90)

    lifecycle("gdb", "Read the loopback GDB endpoint")
    item = top.add_parser("crash-report", help="Collect crash evidence and optionally symbolize ARM addresses")
    item.add_argument("destination")
    item.add_argument("--elf")
    item = group("matrix", "Run a five-model Atlas Hub acceptance recipe").add_parser("run")
    item.add_argument("recipe")
    item.add_argument("--output", "-o", required=True)
    item.add_argument("--jobs", type=int, default=1)
    item.add_argument("--preflight-only", action="store_true")
    top.add_parser("mcp", help="Serve the SDK over stdio MCP")
    return root


def run(sim, args):
    cmd = args.command
    act = getattr(args, "action", None)
    target = getattr(args, "target", None) or args.session
    env = sim.env
    if cmd == "doctor":
        return sim.doctor()
    if cmd == "firmware":
        return sim.firmware(act, getattr(args, "source", None), getattr(args, "model", None),
                            profiles=getattr(args, "profiles", ()))
    if cmd == "instance":
        if act == "create":
            return sim.instances.create(args.alias, args.profile, sync=not args.no_sync_app)
        if act == "show":
            return sim.instances.resolve(target)
        if act == "sync":
            return sim.instances.sync()
        if act == "delete":
            return sim.delete_instance(target, keep_app=args.keep_app)
        return {"instances": sim.instances.list()}
    if cmd == "up":
        if target is None:
            raise AtlasError("usage", "up requires an alias or instance UUID", exit_code=2)
        return sim.up(target, profile=args.profile, timeout=args.timeout, gdb=args.gdb,
                      gdb_port=args.gdb_port, gdb_wait=args.gdb_wait, skip_oobe=args.skip_oobe,
                      virtual_serial=args.virtual_serial, virtual_address=args.virtual_address)
    if cmd in ("down", "reboot"):
        options = {"tail_frame": args.tail_frame, "export_logs": args.export_logs, "timeout": args.timeout}
        if cmd == "down":
            options.update(commit=args.commit, discard=args.discard)
        return getattr(sim, cmd)(target, **options)
    if cmd == "ps":
        return sim.ps(args.discover)
    if cmd == "status":
        return sim.status(target)
    if cmd == "attach":
        return sim.attach(args.source, args.alias, auto=args.auto)
    if cmd == "detach":
        return sim.detach(target)
    if cmd == "matrix":
        return matrix.run(sim, args.recipe, args.output, jobs=args.jobs, preflight_only=args.preflight_only)
    if cmd == "mcp":
        from .mcp_server import serve

        serve(sim)
        return None
    if cmd == "snapshot":
        return snapshots.snapshot(sim, act, target, getattr(args, "name", None), force=getattr(args, "force", False),
                                  timeout=getattr(args, "timeout", 90))
    if cmd == "param":
        return params.parameters(sim, args.instance or target, key=getattr(args, "key", None),
                                 value=json.loads(args.value) if act == "set" else None, live=args.live)
    if cmd == "adc":
        return params.adc(sim, target, json.loads(args.values) if act == "set" else None)
    if cmd == "gdb":
        return debug.gdb(sim, target)
    if cmd == "pkg" and act == "inspect":
        return packages.inspect(env, args.source, args.profile)
    if cmd == "record":
        if act == "start":
            return vision.record_start(sim, target, args.output, fps=args.fps, mask=args.mask,
                                       keyframes_dir=args.keyframes_dir)
        if act == "stop":
            return vision.record_stop(sim, args.record_id, timeout=args.timeout)
        if args.output is None or args.seconds is None:
            raise AtlasError("usage", "Timed record requires --output and --seconds", exit_code=2)

    item = sim.resolve_session(target)
    env = env if item["borrowed"] else env.pinned(item["environment"])
    client = sim.client_for(item)
    if cmd == "screenshot":
        return vision.capture(env, client, args.output, mask=args.mask, timeout=args.timeout)
    if cmd == "wait-frame":
        baseline = json.loads(Path(args.baseline).read_text()) if args.baseline else None
        return vision.wait_frame(env, client, changed=args.changed or baseline is not None, baseline=baseline,
                                 output=args.output, mask=args.mask, timeout=args.timeout)
    if cmd == "record":
        return vision.record(env, client, args.output, seconds=args.seconds, fps=args.fps,
                             mask=args.mask, keyframes_dir=args.keyframes_dir)
    if cmd in ("tap", "long-press", "swipe", "drag", "button"):
        keys = {"x", "y", "x1", "y1", "x2", "y2", "ms", "hold_ms", "pct", "name", "clicks"}
        return getattr(gestures, cmd.replace("-", "_"))(client, **{
            key: value for key, value in vars(args).items() if key in keys})
    if cmd == "pkg":
        if act == "connect":
            confirm = (lambda generation: gestures.tap(client, *args.confirm, expected_generation=generation,
                                                        timeout=min(10, args.timeout))) if args.confirm else None
            return packages.connect(client, timeout=args.timeout, confirm=confirm)
        if act == "install":
            result = packages.install(env, client, args.source, select=args.select, identifier=args.identifier,
                                      timeout=args.timeout)
            if args.receipt:
                write_json(Path(args.receipt).expanduser(), result["receipt"])
            return result
        if act == "list":
            return packages.inventory(client, args.kind, timeout=args.timeout)
        if act == "receipt":
            return packages.receipt(client, args.operation_id, timeout=args.timeout)
        if act == "select":
            return packages.select(client, args.identifier, timeout=args.timeout)
        return packages.uninstall(client, args.identifier, args.fingerprint, timeout=args.timeout)
    if cmd == "interconnect":
        if act == "open":
            return client.request("external-open", {"packageName": args.package,
                                                     "installOperationID": args.install_operation})
        arguments = {"bridgeID": args.bridge}
        if act in ("send", "poll"):
            arguments.update(packageName=args.package, generation=args.generation)
            if act == "send":
                arguments["value"] = args.value
            return client.request("external-interconnect-" + act, arguments)
        return client.request("external-" + act, arguments)
    state = sim.status_for(item, getattr(args, "timeout", None))
    if cmd == "crash-report":
        return debug.crash_report(env, client, state, args.destination, elf=args.elf)
    if cmd == "wait-log":
        return logs.wait_log(client, state, args.regex, args.name, timeout=args.timeout)
    if act == "export":
        return logs.export(client, state, args.destination)
    if args.follow:
        warned = False
        for result in logs.follow(client, state, args.name, timeout=args.timeout):
            if not args.json and not result["complete"] and not warned:
                print("atlas-sim: legacy bridge log stream has incomplete byte-zero evidence", file=sys.stderr)
                warned = True
            print(json.dumps(result, ensure_ascii=False) if args.json else result["text"],
                  end="\n" if args.json else "", flush=True)
        return None
    return logs.read(client, state, args.name)


def _global_options(argv):
    head, tail = [], []
    tokens = iter(argv)
    for token in tokens:
        if token == "--":
            tail += [token, *tokens]
            break
        if token == "--json" or token.startswith("--session=") or token.startswith("-s="):
            head.append(token)
        elif token in ("--session", "-s"):
            value = next(tokens, None)
            if value is None or value.startswith("-"):
                raise AtlasError("usage", "--session requires a target", exit_code=2)
            head += [token, value]
        else:
            tail.append(token)
    if len(tail) > 1 and tail[0] == "matrix" and tail[1] not in ("run", "-h", "--help"):
        tail.insert(1, "run")
    return head + tail


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    json_mode = "--json" in argv
    try:
        args = parser().parse_args(_global_options(argv))
        result = run(Simulator(), args)
        if result is None:
            return 0
        if args.command == "logs" and not args.json and "text" in result:
            print(result["text"], end="")
            if not result["complete"]:
                print("atlas-sim: legacy bridge log stream has incomplete byte-zero evidence", file=sys.stderr)
        else:
            print(json.dumps(result, ensure_ascii=False, indent=None if args.json else 2, allow_nan=False))
        return 1 if result.get("ok") is False else 0
    except KeyboardInterrupt:
        if json_mode:
            print(json.dumps(AtlasError("interrupted", "Interrupted").result()))
        return 130
    except (AtlasError, OSError, ValueError, TypeError, KeyError) as error:
        if not isinstance(error, AtlasError):
            error = AtlasError("request_failed", str(error), exit_code=2 if isinstance(error, (ValueError, TypeError)) else 1)
        if json_mode:
            print(json.dumps(error.result(), ensure_ascii=False, allow_nan=False))
        else:
            print(f"atlas-sim: {error.code}: {error}", file=sys.stderr)
            if error.details:
                print(json.dumps(error.details, ensure_ascii=False, indent=2), file=sys.stderr)
        return error.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
