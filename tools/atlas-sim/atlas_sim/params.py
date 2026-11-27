"""Typed instance parameters and transient live sensor values."""
import json

from . import AtlasError


def parameters(simulator, target, *, key=None, value=None, live=False):
    if live:
        client = simulator.client(target)
        if key is None:
            return client.request("live-get")
        return client.request("live-set", {key.removeprefix("live."): value})
    try:
        current = simulator.resolve_session(target)
    except AtlasError as error:
        if error.code != "session_not_found":
            raise
        current = None
    if current and current["borrowed"]:
        if not current.get("instance_id") or not current.get("profile"):
            raise AtlasError("persistent_required", "Parameters require a GUI session with a verified instance binding")
        simulator.client_for(current)
        return _parameters(simulator.env, current["instance_id"], current["profile"], key, value, current["session"])
    instance = simulator.instances.resolve(current["instance_id"] if current and current.get("instance_id") else target)
    with simulator.registry.lock("lifecycle:" + instance["alias"]):
        current = simulator.registry.read()["sessions"].get(instance["alias"])
        env = simulator.env
        session = None
        profile = instance["profile"]
        if current and current.get("instance_id") == instance["uuid"]:
            if not current["borrowed"]:
                env = env.pinned(current["environment"])
            if current["borrowed"] or current.get("phase") == "running":
                profile, session = current["profile"], current["session"]
        return _parameters(env, instance["uuid"], profile, key, value, session)


def _parameters(env, instance_id, profile, key, value, session):
    if not profile:
        raise AtlasError("profile_required", "Select firmware in Atlas Simulator before reading instance parameters")
    args = ["--instance-id", instance_id, "--profile-id", profile]
    if session is not None:
        args += ["--session", session]
    if key is not None:
        args += ["--set", json.dumps({key: value}, allow_nan=False)]
    return env.call("instance-parameters", *args)


def adc(simulator, target, values=None):
    client = simulator.client(target)
    if values is not None:
        if not isinstance(values, list):
            raise AtlasError("invalid_adc", "ADC set requires a JSON array of raw samples", exit_code=2)
        return client.request("pmu-adc-set", {"values": values})
    return client.request("pmu-adc-get")
