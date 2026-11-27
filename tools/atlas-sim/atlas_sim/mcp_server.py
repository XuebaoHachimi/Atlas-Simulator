"""MCP stdio transport. Business outcomes come from the same SDK as the CLI."""
import base64
import json
from pathlib import Path
import sys
import uuid

from . import AtlasError, __version__
from . import debug, gestures, logs, packages, vision
from .session import Simulator

STRING = {"type": "string"}
NUMBER = {"type": "number"}
INTEGER = {"type": "integer"}
BOOL = {"type": "boolean"}
SESSION = {"session": STRING}
DISPLAY = {"output": STRING, "mask": BOOL}
REGEX = {"regex": STRING, "name": STRING, "timeout": NUMBER}
VIDEO = {**DISPLAY, "fps": INTEGER, "keyframes_dir": STRING}
XY = {"x": NUMBER, "y": NUMBER, "pct": BOOL}
XYXY = {"x1": NUMBER, "y1": NUMBER, "x2": NUMBER, "y2": NUMBER, "pct": BOOL, "ms": INTEGER}


def tool(name, description, properties, *required):
    return {"name": name, "description": description, "inputSchema": {
        "type": "object", "properties": properties, "required": list(required), "additionalProperties": False}}


TOOLS = {item["name"]: item for item in (
    tool("status", "Read the session and Runtime state", SESSION),
    tool("screenshot", "Capture a stable PNG and return it with metadata", {**SESSION, **DISPLAY}),
    tool("wait_frame", "Wait for a non-black frame or visible change",
         {**SESSION, **DISPLAY, "changed": BOOL, "timeout": NUMBER, "baseline": {"type": "object"}}),
    tool("tap", "Tap device pixels or percentages", {**SESSION, **XY}, "x", "y"),
    tool("swipe", "Swipe between two device points", {**SESSION, **XYXY}, "x1", "y1", "x2", "y2"),
    tool("logs", "Save a log snapshot and return its path, digest and bounded preview", {**SESSION, "name": STRING}),
    tool("wait_log", "Wait for a regular expression in one log", {**SESSION, **REGEX}, "regex"),
    tool("pkg_install", "Install and optionally select a watchface using verified guest receipts",
         {**SESSION, "source": STRING, "select": BOOL, "identifier": STRING, "timeout": NUMBER}, "source"),
    tool("record_start", "Start a recording bound to this session generation", {**SESSION, **VIDEO}, "output"),
    tool("record_stop", "Stop recording and wait for the final file", {"record_id": STRING, "timeout": NUMBER}),
    tool("crash_report", "Collect frame, log and fault evidence", {**SESSION, "destination": STRING, "elf": STRING}, "destination"),
)}


def invoke(simulator, name, arguments):
    if name not in TOOLS or not isinstance(arguments, dict):
        raise AtlasError("invalid_tool", f"Unknown tool or invalid arguments: {name}")
    schema = TOOLS[name]["inputSchema"]
    properties = schema["properties"]
    if not set(schema["required"]) <= set(arguments) <= properties.keys():
        raise AtlasError("invalid_arguments", "Missing or unexpected tool arguments")
    types = {"string": (str,), "number": (int, float), "integer": (int,), "boolean": (bool,), "object": (dict,)}
    for key, value in arguments.items():
        if type(value) not in types[properties[key]["type"]]:
            raise AtlasError("invalid_arguments", f"Invalid type for {key}")
    kwargs = dict(arguments)
    target = kwargs.pop("session", None)
    if name == "status":
        return simulator.status(target)
    if name == "record_start":
        return vision.record_start(simulator, target, **kwargs)
    if name == "record_stop":
        return vision.record_stop(simulator, **kwargs)
    item = simulator.resolve_session(target)
    client = simulator.client_for(item)
    env = simulator.env if item["borrowed"] else simulator.env.pinned(item["environment"])
    if name == "screenshot":
        if "output" not in kwargs:
            kwargs["output"] = env.home / "captures" / (uuid.uuid4().hex + ".png")
        return vision.capture(env, client, **kwargs)
    if name == "wait_frame":
        return vision.wait_frame(env, client, **kwargs)
    if name in ("tap", "swipe"):
        return getattr(gestures, name)(client, **kwargs)
    if name == "pkg_install":
        return packages.install(env, client, **kwargs)
    state = simulator.status_for(item)
    if name == "logs":
        return logs.preview(client, state, env.home, **kwargs)
    if name == "wait_log":
        return logs.wait_log(client, state, **kwargs)
    return debug.crash_report(env, client, state, **kwargs)


def call_tool(simulator, params):
    name = params.get("name")
    result = invoke(simulator, name, params.get("arguments", {}))
    blocks = [{"type": "text", "text": json.dumps(result, ensure_ascii=False)}]
    if name == "screenshot":
        data = base64.b64encode(Path(result["path"]).read_bytes()).decode("ascii")
        blocks.insert(0, {"type": "image", "mimeType": "image/png", "data": data})
    return {"content": blocks, "isError": False}


def _rpc_error(identifier, code, message):
    return {"jsonrpc": "2.0", "id": identifier, "error": {"code": code, "message": message}}


def dispatch(simulator, request):
    if not isinstance(request, dict) or request.get("jsonrpc") != "2.0" or not isinstance(request.get("method"), str):
        return _rpc_error(None, -32600, "Invalid Request")
    if "id" not in request:
        return None
    identifier = request["id"]
    if type(identifier) not in (int, str, type(None)):
        return _rpc_error(None, -32600, "Invalid request ID")
    method, params = request["method"], request.get("params", {})
    if not isinstance(params, dict):
        return _rpc_error(identifier, -32602, "Invalid params")
    if method == "initialize":
        versions = {"2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"}
        requested = params.get("protocolVersion")
        result = {"protocolVersion": requested if isinstance(requested, str) and requested in versions else "2025-06-18",
                  "capabilities": {"tools": {}}, "serverInfo": {"name": "atlas-sim", "version": __version__}}
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": list(TOOLS.values())}
    elif method == "tools/call":
        try:
            result = call_tool(simulator, params)
        except (AtlasError, OSError, TypeError, ValueError) as error:
            failure = error.result() if isinstance(error, AtlasError) else AtlasError("tool_failed", str(error)).result()
            result = {"content": [{"type": "text", "text": json.dumps(failure, ensure_ascii=False)}], "isError": True}
    else:
        return _rpc_error(identifier, -32601, "Method not found")
    return {"jsonrpc": "2.0", "id": identifier, "result": result}


def serve(simulator=None, input_stream=None, output_stream=None):
    simulator = simulator or Simulator()
    source = sys.stdin if input_stream is None else input_stream
    output = sys.stdout if output_stream is None else output_stream
    for line in source:
        try:
            try:
                request = json.loads(line)
                response = dispatch(simulator, request)
            except json.JSONDecodeError:
                response = _rpc_error(None, -32700, "Parse error")
            if response is not None:
                output.write(json.dumps(response, ensure_ascii=False, allow_nan=False) + "\n")
                output.flush()
        except BrokenPipeError:
            return
        except Exception as error:
            print(f"atlas-sim mcp: {error}", file=sys.stderr)
            identifier = request.get("id") if isinstance(request, dict) else None
            output.write(json.dumps(_rpc_error(identifier, -32603, "Internal error")) + "\n")
            output.flush()
