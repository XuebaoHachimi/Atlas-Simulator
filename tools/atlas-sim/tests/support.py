import os
from pathlib import Path
import sys
import tempfile
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from atlas_sim import write_json
from atlas_sim.app_store import AppStore
from atlas_sim.env import Environment
from atlas_sim.session import Simulator


def fixture():
    parent = "/private/tmp" if Path("/private/tmp").is_dir() else "/tmp"
    return tempfile.TemporaryDirectory(prefix="at-", dir=parent)


def environment(root):
    base = Environment.discover()
    return Environment(base.engine, root / "library", base.runtime, root / "registry", Path(sys.executable))


def simulator_at(root):
    return Simulator(environment(root), AppStore(root / "app-instances"))


def make_session(root, geometry=(192, 490)):
    root.mkdir(mode=0o700)
    descriptor = {"id": str(uuid.uuid4()), "version": 1, "directory": str(root), "socket": "control.sock",
                  "framebuffer": "frame.raw", "width": geometry[0], "height": geometry[1]}
    write_json(root / "session.json", descriptor)
    return descriptor


def private_file(directory, name, data):
    fd = os.open(directory / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
