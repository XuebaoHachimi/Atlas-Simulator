"""Runtime selection and subprocess adapter."""
from dataclasses import dataclass
import importlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from threading import Lock

from . import AtlasError, path

_TOOL = Path(__file__).resolve().parents[1]
_ATLAS_ENGINE = Path("/Applications/Atlas Simulator.app/Contents/Resources/Engine")
_LEGACY_ENGINE = Path("/Applications/Azki Simulator.app/Contents/Resources/Engine")
DEFAULT_LIBRARY = Path.home() / "Library/Application Support/com.hachimi.atlas.simulator/FirmwareLibrary"
_IMPORT_LOCK = Lock()


@dataclass(frozen=True)
class Environment:
    engine: Path
    library: Path
    runtime: Path
    home: Path
    python: Path

    @classmethod
    def discover(cls):
        def setting(name, default):
            return path(os.environ.get("ATLAS_SIM_" + name, default)).resolve()

        engine_setting = os.environ.get("ATLAS_SIM_ENGINE")
        if not engine_setting:
            engine_setting = _ATLAS_ENGINE if _ATLAS_ENGINE.is_dir() else _LEGACY_ENGINE
        engine = path(engine_setting).resolve()
        runtime = setting("RUNTIME", _TOOL.parent.parent / "Sources/AzkiSimulator/Runtime/azki-simulator.py")
        if runtime.is_dir():
            runtime /= "azki-simulator.py"
        python = engine / "python/bin/python3.12"
        return cls(engine, setting("LIBRARY", DEFAULT_LIBRARY), runtime,
                   setting("HOME", Path.home() / ".atlas-sim"),
                   python if os.access(python, os.X_OK) else Path(sys.executable))

    def pins(self):
        return {key: str(getattr(self, key)) for key in ("engine", "library", "runtime", "python")}

    def pinned(self, pins):
        return Environment(*(Path(pins[key]) for key in ("engine", "library", "runtime")), self.home, Path(pins["python"]))

    def tool(self, *names):
        for name in names:
            found = shutil.which(name)
            if found:
                return found
            bundled = self.engine / "bin" / name
            if os.access(bundled, os.X_OK):
                return str(bundled)
        return None

    def doctor(self):
        checks = {"engine": (self.engine / "manifest.json").is_file(),
                  "library": self.library.is_dir() and os.access(self.library, os.R_OK | os.X_OK),
                  "runtime": self.runtime.is_file(),
                  "python": sys.version_info >= (3, 10) and os.access(self.python, os.X_OK)}
        return {"ok": all(checks.values()), "checks": checks, **self.pins(), "home": str(self.home),
                "ffmpeg": self.tool("ffmpeg"), "addr2line": self.tool("arm-none-eabi-addr2line", "llvm-addr2line")}

    def command(self, action, *args, bundled=False):
        if not self.runtime.is_file():
            raise AtlasError("runtime_unavailable", f"Runtime script not found: {self.runtime}")
        command = [str(self.python), "-I", "-S", "-B", str(self.runtime), action, *map(str, args)]
        if bundled:
            command += ["--engine-root", str(self.engine), "--library-root", str(self.library)]
        return command

    def call(self, action, *args, timeout=60, bundled=True):
        try:
            process = subprocess.run(self.command(action, *args, bundled=bundled),
                                     capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired as error:
            raise AtlasError("runtime_timeout", f"Runtime {action} exceeded its deadline", exit_code=3) from error
        try:
            response = json.loads(process.stdout)
        except (ValueError, UnicodeError) as error:
            detail = process.stderr.decode(errors="replace").strip()[-1200:]
            unsupported = "invalid choice" in detail or "unrecognized arguments" in detail
            raise AtlasError("runtime_unsupported" if unsupported else "runtime_response",
                             detail or f"No JSON from Runtime {action}") from error
        if not isinstance(response, dict):
            raise AtlasError("runtime_response", f"Invalid Runtime response for {action}")
        if response.get("ok") is False or process.returncode:
            error = response.get("error", {})
            if not isinstance(error, dict):
                error = {"message": str(error)}
            raise AtlasError(error.get("code", "runtime_failed"), error.get("message", action), receipt=response)
        return response

    def module(self, name):
        """Use the exact checkout's pure-Python readers, without invoking a CLI."""
        with _IMPORT_LOCK:
            root = str(self.runtime.parent)
            package = sys.modules.get("azki_simulator")
            if package is not None and not Path(getattr(package, "__file__", "") or ".").resolve().is_relative_to(self.runtime.parent):
                raise AtlasError("runtime_conflict", "A different Runtime is already loaded in this Python process")
            if not sys.path or sys.path[0] != root:
                sys.path.insert(0, root)
            try:
                module = importlib.import_module("azki_simulator." + name)
            except ImportError as error:
                raise AtlasError("runtime_unavailable", f"Cannot import Runtime reader {name}: {error}") from error
            if not Path(module.__file__).resolve().is_relative_to(self.runtime.parent.resolve()):
                raise AtlasError("runtime_conflict", "A different Runtime is already loaded in this Python process")
            return module
