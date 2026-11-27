"""Forward named APFS snapshots to the Runtime owning the instance storage."""
from . import AtlasError, Deadline
from .ownership import InstanceOccupancy
from .session import process_identity


def snapshot(simulator, action, target, name=None, *, force=False, timeout=90):
    if action not in {"save", "list", "restore", "delete"} or (action != "list" and not name):
        raise AtlasError("invalid_snapshot", "Snapshot action or name missing", exit_code=2)
    deadline = Deadline(timeout)
    if action != "list":
        try:
            simulator.resolve_session(target, owned=True)
        except AtlasError as error:
            if error.code != "session_not_found":
                raise
        else:
            raise AtlasError("session_exists", "Finish the active instance transaction before changing snapshots")
    instance = simulator.instances.resolve(target)
    with simulator.registry.lock("lifecycle:" + instance["alias"]):
        current = simulator.registry.read()["sessions"].get(instance["alias"])
        if current and action != "list":
            raise AtlasError("session_exists", "Finish the active instance transaction before changing snapshots")
        args = ["--instance-id", instance["uuid"]]
        if name is not None:
            args += ["--name", name]
        if force and action == "save":
            args += ["--force"]
        if action == "list":
            return simulator.env.call("instance-snapshot-list", *args, timeout=deadline.check())
        occupancy = InstanceOccupancy(simulator.env.library, instance["uuid"])
        with occupancy.lease():
            with occupancy.lock() as held:
                if held:
                    held.require_idle(process_identity)
            return simulator.env.call("instance-snapshot-" + action, *args, timeout=deadline.check())
