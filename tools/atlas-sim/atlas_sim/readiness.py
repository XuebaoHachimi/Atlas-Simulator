"""Observe host, framebuffer and virtual Bluetooth without starting pairing."""
from . import AtlasError, Deadline

_TRANSIENT = {"timeout", "bridge_io", "bridge_closed", "not_running", "guest_transport", "guest_timeout"}


def transient(error):
    return error.code in _TRANSIENT


def control_layer(host):
    adapter = host.get("adapterState")
    if host.get("hostProcessRunning") is not True:
        return {"state": "stopped", "adapter_state": adapter}
    return {"state": "ready" if adapter in (None, "running") else "pending", "adapter_state": adapter}


def state_layers(host):
    supported = host.get("guestConnectSupported")
    return {"host_generation": host.get("generation"), "control": control_layer(host),
            "first_frame": {"state": "unknown"},
            "bluetooth": {"state": "unsupported" if supported is False else "unknown",
                          "supported": supported}}


def peer_layer(peer):
    phase = peer.get("authPhase")
    if peer.get("externalBridge") is not None:
        state = "external_bridge"
    elif peer.get("authenticated") is True and peer.get("transportReady") is True:
        state = "ready"
    elif peer.get("guestConfirmationPending") is True:
        state = "confirmation_required"
    elif peer.get("connectAvailable") is True:
        state = "pairing_available"
    elif phase in ("connecting", "binding", "authenticating", "authenticated", "awaiting_guest_confirmation"):
        state = "authenticating"
    else:
        state = "pending"
    return {"state": state, "supported": True, "peer_generation": peer.get("generation"),
            "auth_phase": phase, "connect_available": peer.get("connectAvailable"),
            "transport_ready": peer.get("transportReady"), "failure_code": peer.get("failureCode")}


def peer_status(client, deadline, host):
    # Read-only probes leave the peer's authentication timeout alone.
    peer = client.request("guest-status", timeout=min(2, deadline.check()))
    if host.get("profileID") is not None and peer.get("profileID") != host["profileID"]:
        raise AtlasError("stale_generation", "Virtual Bluetooth profile differs from the host profile")
    return peer


def check_generation(client, deadline, expected):
    host = client.request("status", timeout=min(2, deadline.check()))
    if type(expected) is not int or host.get("hostProcessRunning") is not True or host.get("generation") != expected:
        raise AtlasError("stale_generation", "Host session restarted or stopped while waiting for readiness", receipt=host)
    return host


def wait_control(client, deadline):
    host = None
    while True:
        try:
            if host is None:
                host = client.request("status", timeout=min(2, deadline.check()))
            else:
                host = check_generation(client, deadline, host.get("generation"))
        except AtlasError as error:
            if not transient(error):
                raise
        else:
            control = control_layer(host)["state"]
            if control == "ready" and type(host.get("generation")) is int:
                return host
            if control == "stopped" or host.get("adapterState") != "starting" or type(host.get("generation")) is not int:
                raise AtlasError("guest_unavailable", "Guest operations require an active, ready host generation", receipt=host)
        if not deadline.remaining():
            raise AtlasError("guest_control_timeout", "Host control endpoint did not become ready", exit_code=3, receipt=host)
        deadline.pause(.1)


def wait_peer(client, host, deadline, *, verify_ready=True):
    generation = host.get("generation")
    if host.get("guestConnectSupported") is False:
        raise AtlasError("unsupported_virtual_peer", "This session does not support virtual Bluetooth", receipt=host)
    last = {}
    while deadline.remaining():
        try:
            peer = peer_status(client, deadline, host)
            last = peer_layer(peer)
            if last["state"] != "pending":
                if verify_ready:
                    check_generation(client, deadline, generation)
                return peer
            if last["auth_phase"] in ("failed", "error") and peer.get("connectAvailable") is not False:
                return peer
        except AtlasError as error:
            if not transient(error):
                raise
            last = {"state": "pending", "code": error.code, "reason": str(error)}
        if not deadline.remaining():
            break
        deadline.pause(.2)
        try:
            check_generation(client, deadline, generation)
        except AtlasError as error:
            if not transient(error):
                raise
    raise AtlasError("guest_bluetooth_timeout", "Virtual Bluetooth did not become reachable or pairable",
                     exit_code=3, bluetooth=last)


def observe(env, client, host, item):
    from . import vision

    layers = state_layers(host)
    if client is None or layers["control"]["state"] != "ready":
        return layers
    try:
        frame = vision.stable_frame(env, client)
        layers["first_frame"] = {"state": "ready", "sequence": frame[0]}
    except AtlasError as error:
        state = "debugger_wait" if item.get("gdb", {}).get("wait") else "pending"
        layers["first_frame"] = {"state": state, "code": error.code, "reason": str(error)}
    deadline = Deadline(2)
    try:
        if host.get("guestConnectSupported") is True:
            layers["bluetooth"] = peer_layer(peer_status(client, deadline, host))
    except AtlasError as error:
        layers["bluetooth"].update(state="pending" if transient(error) else "unknown", code=error.code, reason=str(error))
    try:
        check_generation(client, deadline, host.get("generation"))
    except AtlasError as error:
        unverified = {"state": "unknown", "code": error.code, "reason": str(error)}
        layers.update(first_frame=unverified, bluetooth=unverified)
    return layers
