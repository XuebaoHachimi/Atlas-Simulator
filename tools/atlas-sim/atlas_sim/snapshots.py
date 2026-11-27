"""Forward named APFS snapshots to the Runtime owning the instance storage."""
from . import AtlasError, Deadline


def snapshot(simulator, action, target, name=None, *, force=False, timeout=90):
    if action not in {"save", "list", "restore", "delete"} or (action != "list" and not name):
        raise AtlasError("invalid_snapshot", "Snapshot action or name missing", exit_code=2)
    deadline = Deadline(timeout)
    instance = simulator.registry.instance(target)
    with simulator.registry.lock("lifecycle:" + instance["alias"]):
        current = simulator.registry.read()["sessions"].get(instance["alias"])
        if current and action != "list":
            raise AtlasError("session_exists", "Finish the active instance transaction before changing snapshots")
        args = ["--instance-id", instance["uuid"]]
        if name is not None:
            args += ["--name", name]
        if force and action == "save":
            args += ["--force"]
        return simulator.env.call("instance-snapshot-" + action, *args, timeout=deadline.check())
