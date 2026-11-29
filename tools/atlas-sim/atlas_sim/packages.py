"""Native guest package operations, with explicit uncertain outcomes."""
import hashlib
import math
import os
import re
import uuid

from . import AtlasError, Deadline, open_regular, path, private_dir
from .client import is_uuid

MAX_BYTES = 32 << 20
FACE_ID = re.compile(r"(?:[0-9]{9,12}|L[0-9]{11})")
_UNKNOWN = {"timeout", "guest_timeout", "guest_outcome_unknown", "guest_protocol", "invalid_response"}


def inspect(env, source, profile=None):
    try:
        if profile:
            return env.module("virtual_packages").inspect_watchface(path(source), profile_id=profile)
        return env.module("packages").inspect_package(path(source))
    except (ValueError, OSError) as error:
        raise AtlasError(getattr(error, "code", "package_invalid"), str(error)) from error


def _peer(client, command, deadline, options=None):
    remaining = deadline.check()
    if remaining < 1.1:
        raise AtlasError("timeout", "Insufficient time for another guest request", exit_code=3)
    margin = min(15, max(.1, remaining / 3))
    inner = min(300, max(1, math.floor(remaining - margin)))
    return client.request(command, {**(options or {}), "connectionTimeoutSeconds": inner},
                          timeout=min(remaining, inner + 15))


def _binding(status):
    sid, generation = status.get("sessionID"), status.get("generation")
    if (not isinstance(sid, str) or re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", sid) is None
            or type(generation) is not int or not 0 <= generation < 2**53
            or status.get("backendKind", "guest") != "guest"):
        raise AtlasError("guest_identity", "Runtime did not report a valid guest identity", receipt=status)
    return {"expected_session_id": sid, "expected_generation": generation}


def _host_generation(client, deadline):
    host = client.request("status", timeout=deadline.check())
    generation = host.get("generation")
    if host.get("hostProcessRunning") is not True or type(generation) is not int:
        raise AtlasError("guest_unavailable", "Guest operations require an active host generation")
    return generation


def _ready(client, deadline, confirm=None):
    host_generation = _host_generation(client, deadline)
    state = _peer(client, "guest-status", deadline)
    peer_profile = state.get("profileID")
    connect_sent = False
    while True:
        # Connecting may advance the guest link generation without restarting
        # the host. Bind future writes to the authenticated generation.
        bound = _binding(state)
        if peer_profile is not None and state.get("profileID") != peer_profile:
            raise AtlasError("stale_generation", "Guest profile changed during connection")
        if state.get("authenticated") is True and state.get("transportReady") is True:
            if _host_generation(client, deadline) != host_generation:
                raise AtlasError("stale_generation", "Host session restarted during guest authentication")
            return bound
        phase = state.get("authPhase")
        if confirm is not None and state.get("guestConfirmationPending") is True:
            # Confirm only while the same guest is still waiting, after its
            # UI has had time to render the button.
            deadline.pause(1)
            state = _peer(client, "guest-status", deadline)
            if _binding(state) == bound and state.get("guestConfirmationPending") is True:
                confirm()
                confirm = None
            continue
        if (not connect_sent and state.get("authenticated") is not True
                and state.get("connectAvailable") is True
                and phase in (None, "idle", "disconnected", "failed", "error")):
            if _host_generation(client, deadline) != host_generation:
                raise AtlasError("stale_generation", "Host session restarted before guest connection")
            connect_sent = True
            state = _peer(client, "guest-connect", deadline, bound)
            continue
        if phase in ("failed", "error") and (connect_sent or state.get("connectAvailable") is not False):
            details = state.get("failure")
            reason = details.get("failureCode") if isinstance(details, dict) else None
            raise AtlasError("guest_auth_failed",
                             str(state.get("idleError") or state.get("failureCode") or reason or "Guest authentication failed"),
                             receipt=state)
        try:
            deadline.pause(.2)
            state = _peer(client, "guest-status", deadline)
        except AtlasError as error:
            if error.code in ("timeout", "guest_timeout"):
                raise AtlasError("guest_auth_timeout", "Guest authentication did not become transport-ready",
                                 exit_code=3, receipt=state) from error
            raise


def connect(client, *, timeout=90, confirm=None):
    deadline = Deadline(timeout)
    bound = _ready(client, deadline, confirm=confirm)
    state = _peer(client, "guest-status", deadline)
    if _binding(state) != bound or state.get("transportReady") is not True or state.get("authenticated") is not True:
        raise AtlasError("stale_generation", "Guest link changed after authentication")
    return state


def _unknown(command, message, operation_id=None, **extra):
    return AtlasError("guest_outcome_unknown", message, exit_code=4, status="unknown_outcome",
                      action=command, operationID=operation_id, **extra)


def _operate(client, command, operation_kind, deadline, bound, **arguments):
    try:
        accepted = _peer(client, command, deadline, {**bound, **arguments})
    except KeyboardInterrupt as error:
        raise _unknown(command, "Interrupted while submitting the guest request") from error
    except AtlasError as error:
        if error.details.get("requestMayHaveBeenSent") or error.code in _UNKNOWN:
            raise _unknown(command, str(error)) from error
        raise
    operation_id = accepted.get("operationID")
    if not is_uuid(operation_id):
        raise _unknown(command, "Guest returned no valid operationID", receipt=accepted)
    while True:
        try:
            current = _peer(client, "guest-operation", deadline, {**bound, "operationID": operation_id})
        except (AtlasError, KeyboardInterrupt) as error:
            raise _unknown(command, str(error) or "Interrupted while polling guest operation", operation_id) from error
        state = current.get("state")
        if current.get("operationID") != operation_id or current.get("kind") != operation_kind:
            raise _unknown(command, "Guest operation identity differs", operation_id, receipt=current)
        if state != "running":
            break
        try:
            deadline.pause(.2)
        except (AtlasError, KeyboardInterrupt) as error:
            raise _unknown(command, str(error) or "Interrupted while polling guest operation", operation_id) from error
    receipt = current.get("receipt")
    if (state not in ("completed", "failed") or not isinstance(receipt, dict)
            or receipt.get("operationID") != operation_id or receipt.get("backendKind") != "guest"
            or receipt.get("state") != state):
        raise _unknown(command, "Missing or inconsistent terminal guest receipt", operation_id, receipt=current)
    if state == "failed":
        raise AtlasError("guest_operation_failed", str(receipt.get("error") or "Guest reported failure"),
                         status="failed", operationID=operation_id, receipt=receipt)
    return {"status": "completed", "operationID": operation_id, "receipt": receipt,
            "accepted": accepted, "operation": current}


def _require(result, condition, message):
    if not condition:
        raise AtlasError("guest_receipt_unverified", message, **{**result, "status": "unverified"})
    return result


def _quickapp_readback(client, result, digest):
    receipt = result["receipt"]
    if result["operation"].get("phase") == "readback-persistence-failed":
        retry = f"atlas-sim pkg receipt {result['operationID']} --session {client.id}"
        raise AtlasError("guest_readback_persistence_failed",
                         f"Guest installed the RPK, but the readback could not be saved. Retry with: {retry}",
                         **{**result, "status": "readback_persistence_failed", "sha256": digest, "retryCommand": retry})
    readback = receipt.get("readbackReceipt")
    return _require(result, isinstance(readback, dict) and receipt.get("guestInstalled") is True
                    and readback.get("operationID") == result["operationID"]
                    and isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest) is not None
                    and readback.get("sourceSHA256") == digest
                    and readback.get("package_name") == receipt.get("sourcePackageID")
                    and type(readback.get("version_code")) is int
                    and readback["version_code"] == receipt.get("packageVersion")
                    and isinstance(readback.get("actual_fingerprint"), str)
                    and re.fullmatch(r"(?:[0-9a-f]{2}){1,64}", readback["actual_fingerprint"]) is not None,
                    "Guest did not read back the installed quickapp and its actual fingerprint")


def receipt(client, operation_id, *, timeout=60):
    if not is_uuid(operation_id):
        raise AtlasError("invalid_operation_id", "A canonical installation operation UUID is required", exit_code=2)
    deadline = Deadline(timeout)
    # Use the current link for request routing. The receipt being saved still
    # belongs to the installation's original link, even during reconnect.
    bound = _binding(client.request("guest-status", timeout=deadline.check()))
    operation = client.request("guest-operation", {**bound, "operationID": operation_id}, timeout=deadline.check())
    evidence = operation.get("receipt")
    result = {"status": "completed", "operationID": operation_id, "receipt": evidence, "operation": operation}
    _require(result, operation.get("operationID") == operation_id and operation.get("kind") == "install"
             and operation.get("packageKind") == "quickapp"
             and operation.get("state") == "completed" and isinstance(evidence, dict)
             and evidence.get("operationID") == operation_id and evidence.get("backendKind") == "guest"
             and evidence.get("state") == "completed" and evidence.get("packageKind") == "quickapp"
             and evidence.get("guestInstallerAccepted") is True and evidence.get("guestInstalled") is True,
             "Guest did not return a confirmed RPK installation for this operation ID")
    return _quickapp_readback(client, result, evidence.get("sourcePackageSHA256"))


def _stage(client, source):
    name = str(uuid.uuid4()) + ".bin"
    directory = client.root / "incoming"
    with private_dir(client.root) as root:
        try:
            os.mkdir("incoming", 0o700, dir_fd=root)
        except FileExistsError:
            pass
    digest = hashlib.sha256()
    count = 0
    with private_dir(directory) as parent, os.fdopen(open_regular(path(source), owned=False), "rb") as original:
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=parent)
        try:
            with os.fdopen(fd, "wb") as staged:
                while data := original.read(65536):
                    count += len(data)
                    if count > MAX_BYTES:
                        raise AtlasError("package_limit", "Guest package exceeds 32 MiB")
                    staged.write(data)
                    digest.update(data)
                if not count:
                    raise AtlasError("invalid_package", "Guest package is empty")
                staged.flush()
                os.fsync(staged.fileno())
        except BaseException:
            os.unlink(name, dir_fd=parent)
            raise
    return directory / name, digest.hexdigest()


def _select(client, identifier, deadline, bound):
    if not isinstance(identifier, str) or FACE_ID.fullmatch(identifier) is None:
        raise AtlasError("invalid_face_id", "A valid watchface ID is required", exit_code=2)
    result = _operate(client, "guest-select", "watchface-select", deadline, bound, identifier=identifier)
    receipt = result["receipt"]
    target = receipt.get("targetInventory")
    return _require(result, receipt.get("guestSelectionVerified") is True and isinstance(target, dict)
                    and target.get("id") == identifier and target.get("current") is True
                    and receipt.get("currentID", identifier) == identifier,
                    "Guest did not confirm the target watchface as current")


def install(env, client, source, *, select=False, identifier=None, timeout=90, expected_sha256=None):
    deadline = Deadline(timeout)
    bound = _ready(client, deadline)
    staged, digest = _stage(client, source)
    retained = False
    try:
        if expected_sha256 is not None and digest != expected_sha256:
            raise AtlasError("package_digest_mismatch", "Staged package differs from the preflight SHA-256",
                             expectedSha256=expected_sha256, actualSha256=digest)
        if select:
            report = inspect(env, staged, client.descriptor.get("profileID"))
            metadata = report.get("metadata") or {}
            target = metadata.get("faceID")
            if not isinstance(target, str) or FACE_ID.fullmatch(target) is None:
                raise AtlasError("invalid_face_id", "--select requires a package with a valid watchface ID", exit_code=2)
            if identifier is not None and identifier != target:
                raise AtlasError("package_identity", "Requested watchface ID differs from staged package")
            source_id = target
        try:
            result = _operate(client, "guest-install", "install", deadline, bound,
                              fileName=staged.name, sha256=digest)
        except AtlasError as error:
            if error.code == "guest_outcome_unknown":
                retained = True
                error.details.update(incoming=str(staged), sha256=digest)
            raise
        receipt = result["receipt"]
        _require(result, receipt.get("guestInstallerAccepted") is True,
                 "Guest installer acceptance is unverified")
        if receipt.get("packageKind") == "quickapp" or path(source).suffix.lower() == ".rpk":
            _quickapp_readback(client, result, digest)
        result.update(sha256=digest, selected=False)
        if select:
            device_id = receipt.get("packageID")
            _require(result, receipt.get("sourcePackageID") == source_id
                     and receipt.get("sourcePackageSHA256") == digest
                     and isinstance(device_id, str) and FACE_ID.fullmatch(device_id) is not None,
                     "Guest installation receipt does not bind staged bytes to a device watchface ID")
            try:
                result["selection"] = _select(client, device_id, deadline, bound)
            except AtlasError as error:
                error.details.update(installed=True, installation=result)
                raise
            result["selected"] = True
        return result
    finally:
        if not retained:
            try:
                with private_dir(staged.parent) as fd:
                    os.unlink(staged.name, dir_fd=fd)
            except FileNotFoundError:
                pass


def select(client, identifier, *, timeout=60):
    deadline = Deadline(timeout)
    return _select(client, identifier, deadline, _ready(client, deadline))


def inventory(client, kind, *, timeout=60):
    if kind not in ("watchface", "quickapp"):
        raise AtlasError("invalid_kind", "Choose watchface or quickapp", exit_code=2)
    deadline = Deadline(timeout)
    result = _operate(client, "guest-inventory", "inventory", deadline, _ready(client, deadline), kind=kind)
    receipt = result["receipt"]
    entries = receipt.get("inventory")
    return _require(result, receipt.get("guestInventoryVerified") is True and receipt.get("readOnly") is True
                    and receipt.get("inventoryKind") == kind and isinstance(entries, list)
                    and all(isinstance(entry, dict) and isinstance(entry.get("id"), str) for entry in entries),
                    "Guest inventory receipt is unverified")


def uninstall(client, identifier, fingerprint=None, *, timeout=60):
    deadline = Deadline(timeout)
    if fingerprint is None:
        entries = inventory(client, "quickapp", timeout=deadline.check())["receipt"]["inventory"]
        matches = [entry.get("fingerprint") for entry in entries if entry.get("id") == identifier]
        if len(matches) != 1 or not isinstance(matches[0], str):
            raise AtlasError("package_not_found", "Quick app fingerprint was not verified in guest inventory")
        fingerprint = matches[0]
    result = _operate(client, "guest-uninstall", "quickapp-uninstall", deadline, _ready(client, deadline),
                      identifier=identifier, fingerprint=fingerprint)
    receipt = result["receipt"]
    entries = receipt.get("afterInventory")
    return _require(result, receipt.get("guestUninstallVerified") is True and receipt.get("packageID") == identifier
                    and isinstance(entries, list)
                    and all(isinstance(row, dict) and isinstance(row.get("id"), str) and row["id"] != identifier
                            for row in entries),
                    "Guest did not verify removal of the requested application")
