"""Typed instance parameters and transient live sensor values."""
import json

from . import AtlasError


def parameters(simulator, target, *, key=None, value=None, live=False):
    if live:
        client = simulator.client(target)
        if key is None:
            return client.request("live-get")
        return client.request("live-set", {key.removeprefix("live."): value})
    instance = simulator.registry.instance(target)
    with simulator.registry.lock("lifecycle:" + instance["alias"]):
        current = simulator.registry.read()["sessions"].get(instance["alias"])
        args = ["--instance-id", instance["uuid"], "--profile-id", instance["profile"]]
        env = simulator.env
        if current is not None:
            env = env.pinned(current["environment"])
            if current.get("phase") == "running":
                args += ["--session", current["session"]]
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
