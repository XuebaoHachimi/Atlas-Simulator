"""Own CLI helpers and storage transactions, or borrow a GUI session."""
from contextlib import ExitStack, contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import stat
import subprocess
import sys

from . import (DIR_FLAGS, AtlasError, Deadline, local_json, open_regular, path, path_contains, private_dir,
               reap_in_background, write_json)
from .client import MAX_MESSAGE, Client, is_uuid, socket_info, unix_path
from .app_store import AppStore, PROFILE, same_directory, uuid_key
from . import app_store as app_storage
from . import diagnostics, readiness
from . import env as runtime_environment
from .env import Environment
from .instances import Instances, app_alias, matches_target
from .ownership import InstanceOccupancy
from .registry import Registry, alias

TMP_ROOT = Path("/private/tmp")
_CONTAINER = re.compile(r"atl-[0-9a-f]{8}")
_DEEPEST_SOCKET = "session/m-000000000000/tmp/q66-qmp-12345678/input.sock"
_STOPPED_PHASES = {"stopped", "committed", "archived", "retiring", "helper_exited"}
_STAGE_INDEX = re.compile(r"\.index-[0-9a-f]{32}")
_STAGE_DESCRIPTOR = re.compile(r"\.session\.json\.[0-9a-f]{32}")
_PREPARED_JSON = {"bundle-identity.json", "project/profiles/catalog.json", "project/profiles/mi-band-scope.json"}
_XRING_MODEL = "miwear.watch.o62m"


def reserve():
    while True:
        root = TMP_ROOT / ("atl-" + secrets.token_hex(4))
        unix_path(root / _DEEPEST_SOCKET)
        try:
            root.mkdir(mode=0o700)
        except FileExistsError:
            continue
        with private_dir(root) as fd:
            info = os.fstat(fd)
        nonce = secrets.token_hex(16)
        write_json(root / ".reservation.json", {"version": 1, "nonce": nonce,
                                                "device": info.st_dev, "inode": info.st_ino})
        return root, nonce, [info.st_dev, info.st_ino]


def process_identity(pid):
    if type(pid) is not int or pid <= 1:
        return None
    try:
        result = subprocess.run(["/bin/ps", "-ww", "-p", str(pid), "-o", "uid=", "-o", "state=",
                                 "-o", "lstart=", "-o", "command="], capture_output=True, text=True, timeout=2)
    except subprocess.TimeoutExpired as error:
        raise AtlasError("process_identity", f"Timed out inspecting process {pid}", exit_code=3) from error
    if result.returncode:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return None
        raise AtlasError("process_identity", f"Cannot inspect live process {pid}")
    fields = result.stdout.strip().split(None, 2)
    if len(fields) != 3:
        raise AtlasError("process_identity", f"Invalid process metadata for {pid}")
    if fields[1].startswith("Z"):
        return None
    return {"uid": int(fields[0]), "launch": fields[2]}


def _start(client, deadline):
    while True:
        try:
            state = client.request("start", timeout=deadline.check())
            break
        except AtlasError as error:
            if not (readiness.transient(error) and error.details.get("requestMayHaveBeenSent") is False):
                raise
            deadline.pause(.05)
    generation = state.get("generation")
    while state.get("hostProcessRunning") is True and state.get("adapterState") == "starting":
        deadline.pause(.05)
        try:
            state = client.request("status", timeout=min(2, deadline.check()))
        except AtlasError as error:
            if not readiness.transient(error) or not deadline.remaining():
                raise
        else:
            if state.get("generation") != generation:
                break
    if (state.get("hostProcessRunning") is not True or state.get("generation") != generation
            or state.get("adapterState") not in (None, "running")):
        raise AtlasError("start_unconfirmed", "Runtime control endpoint did not become ready", receipt=state)
    return state


def _boot_options(env, instance, profile, deadline, skip_oobe, virtual_serial, virtual_address):
    options = {"skipOOBE": True}
    if instance:
        app = instance.get("app_record")
        directory = env.library / "instances" / instance["uuid"]

        def external():
            try:
                return local_json(directory, "external-settings.json", private=True)
            except FileNotFoundError:
                return {}

        # Runtime supplies a synthesized skipOOBE default even when no key
        # was saved. Only the keys actually persisted override an App record.
        saved = external() if app else None
        result = env.call("instance-parameters", "--instance-id", instance["uuid"],
                          "--profile-id", profile, timeout=deadline.check())
        options = result.get("start_options")
        if not isinstance(options, dict) or type(options.get("skipOOBE")) is not bool:
            raise AtlasError("boot_options_unverified", "Runtime did not report valid persisted startup options")
        options = dict(options)
        if app:
            if external() != saved:
                raise AtlasError("boot_options_changed", "External startup settings changed. Retry up")
            for key in ("skipOOBE", "virtualIdentity"):
                if saved.get(key) is None and app.get(key) is not None:
                    options[key] = app[key]
        model = result.get("model")
    if skip_oobe is not None:
        if type(skip_oobe) is not bool:
            raise AtlasError("invalid_boot_options", "skip_oobe must be boolean", exit_code=2)
        options["skipOOBE"] = skip_oobe
    if virtual_serial is not None or virtual_address is not None:
        options["virtualIdentity"] = {"serial": virtual_serial, "address": virtual_address}
    elif profile.partition("@")[0] == _XRING_MODEL:
        options.pop("virtualIdentity", None)
    identity = options.get("virtualIdentity")
    if identity is not None:
        if not instance or not isinstance(identity, dict) or set(identity) != {"serial", "address"}:
            raise AtlasError("invalid_boot_options", "A serial and Bluetooth address require an owned persistent instance", exit_code=2)
        storage = env.module("instance_storage")
        virtual_profile = storage.virtual_profile(profile)
        identity_model = virtual_profile[1] if virtual_profile else model or profile.split("@", 1)[0]
        try:
            options["virtualIdentity"] = storage.requested_virtual_identity(
                identity["serial"], identity["address"], identity_model)
            if options["virtualIdentity"] is None:
                raise ValueError("Virtual serial and Bluetooth address are required")
        except ValueError as error:
            raise AtlasError("invalid_boot_options", str(error), exit_code=2) from error
    return options


def _validate_launch_profile(instance, profile, virtual_serial, virtual_address):
    # Both Runtime catalog formats bind the preset to the first ID component.
    model = profile.partition("@")[0]
    if instance:
        selected = instance.get("profile")
        expected = instance.get("model")
        if not expected and selected and PROFILE.fullmatch(selected):
            expected = selected.partition("@")[0]
        if expected:
            if not PROFILE.fullmatch(profile) or len(profile) > 128 or ".." in profile:
                raise AtlasError("invalid_profile", "Use an exact firmware profile ID: model@version[@hash]", exit_code=2)
            if model != expected:
                raise AtlasError("profile_model_mismatch", f"Firmware profile uses {model}. This instance requires {expected}",
                                 exit_code=2, instance_model=expected, profile_model=model)
    if model == _XRING_MODEL and (virtual_serial is not None or virtual_address is not None):
        raise AtlasError("invalid_boot_options", "XRing O62M does not support --virtual-serial or --virtual-address",
                         exit_code=2)


def _verify_virtual_identity(session, binding, expected):
    directory = session / "instance-data"
    filename = "virtual-peer-state.json"
    try:
        if binding.get("virtualPeerEnabled") is not True or binding.get("virtualPeerStatePath") != str(directory / filename):
            raise ValueError("Runtime did not enable the requested virtual identity")
        with private_dir(directory) as fd, os.fdopen(open_regular(filename, fd, private=True), "rb") as stream:
            data = stream.read(65537)
        if len(data) > 65536 or hashlib.sha256(data).hexdigest() != binding.get("virtualPeerStateSHA256"):
            raise ValueError("Virtual identity record does not match its storage binding")
        record = json.loads(data)
        identity = record["identity"]
        if (record["instanceID"] != binding["instanceID"] or not isinstance(identity, dict)
                or any(identity.get(field) != expected[field] for field in ("serial", "address"))):
            raise ValueError("Virtual identity record differs from requested serial or address")
    except (AtlasError, OSError, ValueError, KeyError, TypeError) as error:
        raise AtlasError("boot_identity_unverified", str(error)) from error


def _gui_binding(client, library):
    binding = client.descriptor.get("instanceStorage")
    profile = client.descriptor.get("profileID")
    if (not isinstance(binding, dict) or not is_uuid(binding.get("instanceID"))
            or not isinstance(profile, str) or not profile
            or binding.get("profileID") != profile or binding.get("sessionRoot") != str(client.root)
            or binding.get("libraryRoot") != str(library)
            or client.descriptor.get("libraryRoot", str(library)) != str(library)):
        raise AtlasError("invalid_gui_binding", "GUI session is not bound to this Runtime library and profile")
    return binding["instanceID"], profile


def _gui_status(client, library):
    identifier, profile = _gui_binding(client, library)
    status = client.request("status", timeout=.35)
    if (status.get("id") != client.id or status.get("profileID") != profile
            or status.get("hostProcessRunning") is not True or status.get("state") != "running"
            or status.get("sessionRoot", str(client.root)) != str(client.root)
            or status.get("libraryRoot", str(library)) != str(library)):
        raise AtlasError("inactive_gui_session", "GUI session is stopped or its live identity changed")
    return identifier, profile


def scan_gui_sessions(library, records, data, mapped):
    """Use only same-user GUI directories and live, authenticated Runtime status."""
    try:
        roots = sorted(TMP_ROOT.iterdir())
    except FileNotFoundError:
        return []
    result = []
    for root in roots:
        if root.name.startswith("azki-b-"):
            session = root / "session"
        elif root.name.startswith("azki-sim-"):
            session = root
        else:
            continue
        try:
            with private_dir(root) as held:
                client = Client(session)
                identifier, profile = _gui_status(client, library)
                with private_dir(root) as visible:
                    if not os.path.samestat(os.fstat(held), os.fstat(visible)):
                        continue
                if _gui_binding(Client(session, client.id), library) != (identifier, profile):
                    continue
        except (AtlasError, OSError, ValueError, TypeError, RecursionError):
            continue
        row = mapped.get(identifier)
        result.append({"alias": row["alias"] if row else app_alias(data, identifier, client.id), "id": client.id,
                       "session": str(session), "phase": "attached", "borrowed": True, "owner": "app",
                       "profile": profile, "instance_id": identifier, "verified_app": True,
                       "display_name": records.get(identifier, {}).get("name")})
    return result


def _reject_borrowed(item):
    if item["borrowed"]:
        raise AtlasError("borrowed_session",
                         "Borrowed GUI sessions can only be detached here. Perform this operation in the original App")


class Simulator:
    def __init__(self, env=None, app_store=None):
        self.env = env or Environment.discover()
        self.registry = Registry(self.env.home, library=self.env.library)
        explicit = os.environ.get("ATLAS_SIM_APP_INSTANCES")
        default_library = same_directory(self.env.library, runtime_environment.DEFAULT_LIBRARY)
        self.app_store = app_store or (AppStore(explicit) if explicit or default_library else None)
        default_store = self.app_store is not None and same_directory(self.app_store.root, app_storage.DEFAULT_ROOT)
        if default_store and not default_library:
            raise AtlasError("app_scope_mismatch", "The default App instance store belongs to the default firmware library")
        self.instances = Instances(self.app_store, self.registry, self.env.library,
                                   guard_removals=self._guard_sync_removals, implicit_binding=default_store)

    def doctor(self):
        report = self.env.doctor()
        try:
            firmware = self.firmware()
        except (AtlasError, OSError, ValueError) as error:
            return {**report, "ok": False,
                    "firmware_error": {"code": getattr(error, "code", "firmware_unavailable"), "message": str(error)}}
        runtime = firmware.get("runtime", {})
        return {**report, "ok": report["ok"] and runtime.get("ready") is True, "runtime_readiness": runtime,
                "firmware_capabilities": firmware["firmware_capabilities"]}

    def firmware(self, action="list", source=None, model=None, *, profiles=()):
        if action in ("list", "capabilities"):
            result = self.env.call("library-catalog")
            reports = diagnostics.firmware_report(self.env, result["items"], profiles)
            return {**result, **self.env.engine_selection(), "firmware_capabilities": reports,
                    "ok": result.get("ok", True) and (not profiles or all(row["available"] for row in reports.values()))}
        if action == "inspect":
            return self.env.call("library-probe", "--input", path(source))
        if action == "import":
            args = ["--input", path(source)]
            if model:
                args += ["--model", model]
            return self.env.call("library-import", *args)
        raise AtlasError("invalid_action", f"Unknown firmware action: {action}", exit_code=2)

    def client(self, target=None):
        return self.client_for(self.resolve_session(target))

    def client_for(self, item):
        if not item.get("id"):
            raise AtlasError("session_unready", "Session preparation did not finish", session=item)
        client = Client(item["session"], item["id"], None if item["borrowed"] else item.get("helper_pid"))
        if item.get("verified_app") and _gui_binding(client, self.env.library) != (item["instance_id"], item["profile"]):
            raise AtlasError("session_replaced", "GUI session instance or profile changed")
        return client

    def status(self, target=None, timeout=None):
        item = self.resolve_session(target)
        client = None if item["phase"] in _STOPPED_PHASES else self.client_for(item)
        state = item["stopped"] if client is None else client.request("status", timeout=timeout)
        env = self.env if item["borrowed"] or not item.get("environment") else self.env.pinned(item["environment"])
        return {**self._status_result(item, state), **diagnostics.session_firmware(env, item, state),
                "readiness": readiness.observe(env, client, state, item)}

    def status_for(self, item, timeout=None):
        if item["phase"] in _STOPPED_PHASES:
            state = item["stopped"]
        else:
            state = self.client_for(item).request("status", timeout=timeout)
        return self._status_result(item, state)

    @staticmethod
    def _status_result(item, state):
        return {**state, "session": item, "runRoot": state.get("runRoot"),
                "run_root_present": "runRoot" in state}

    def _discovered(self):
        with self.instances.locked() as app:
            records = app.records if app else {}
            data = self.registry.read()
        mapped = {row["uuid"]: row for row in self.instances.view(data, records)}
        return data, mapped, scan_gui_sessions(self.env.library, records, data, mapped)

    @staticmethod
    def _session_matches(item, target):
        session = Path(item["session"])
        container = str(session.parent) if session.parent.name.startswith("azki-b-") else None
        return matches_target(target, item["alias"], item.get("id"), item.get("instance_id"),
                              item.get("display_name"), item.get("instance_alias"), item["session"], container)

    @staticmethod
    def _specific_session(item, target):
        session = Path(item["session"])
        container = str(session.parent) if session.parent.name.startswith("azki-b-") else None
        return matches_target(target, item.get("id"), item["session"], container)

    @staticmethod
    def _session_key(item):
        return item.get("id"), item["session"]

    @staticmethod
    def _choose_session(candidates, target):
        if not candidates:
            raise AtlasError("session_not_found", f"No session matches {target!r}")
        if len(candidates) > 1:
            raise AtlasError("ambiguous_identity", f"Multiple sessions match {target!r}. Select a session by its UUID",
                             candidates=candidates)
        return candidates[0]

    def resolve_session(self, target=None, *, owned=False, registered_only=False):
        """Match both sources, counting a registered and discovered handle only once."""
        if registered_only:
            data, mapped, discovered = self.registry.read(), {}, []
        else:
            data, mapped, discovered = self._discovered()
        selected = self._select_session(target, data, mapped, discovered, registered_only=registered_only)
        if owned:
            _reject_borrowed(selected)
        return selected

    def _select_session(self, target, data, mapped, discovered, *, registered_only=False):
        live = {self._session_key(item): item for item in discovered}
        sessions = dict(live)
        registered = {}
        for item in data["sessions"].values():
            key = self._session_key(item)
            row = mapped.get(item.get("instance_id"), {})
            label = row.get("display_name", item.get("display_name"))
            instance_alias = row.get("alias")
            if registered_only and instance_alias is None:
                instance_alias = next((entry["alias"] for entry in data["instances"].values()
                                       if entry["uuid"] == item.get("instance_id")), None)
            if (item.get("verified_app") and not item.get("explicit_path") and key not in live
                    and not self._specific_session(item, target)):
                replacements = [other for other in discovered if other["instance_id"] == item["instance_id"]]
                if replacements:
                    if matches_target(target, item["alias"], label, instance_alias, item.get("instance_id")):
                        for other in replacements:
                            sessions[self._session_key(other)] = {**other, "alias": item["alias"],
                                                                  "instance_alias": other["alias"]}
                    continue
            current = live.get(key, {})
            sessions[key] = {**item, **current, "alias": item["alias"],
                             "display_name": label or current.get("display_name"),
                             "instance_alias": instance_alias or current.get("alias")}
            registered[key] = item["alias"]
        exact = [item for item in sessions.values() if self._specific_session(item, target)]
        selected = self._choose_session(exact or [item for item in sessions.values()
                                                  if target is None or self._session_matches(item, target)], target)
        key = self._session_key(selected)
        if key in registered:
            self.registry._resolve(data, "sessions", registered[key])
        return selected

    def ps(self, discover=False):
        data, mapped, discovered = self._discovered()
        sessions = []
        live = {self._session_key(item): item for item in discovered}
        registered = {self._session_key(item): item for item in data["sessions"].values()}
        for key, item in registered.items():
            if key in live or item.get("borrowed"):
                continue
            row = mapped.get(item.get("instance_id"), {})
            sessions.append({**item, "owner": "cli", "instance_id": item.get("instance_id"),
                             "display_name": row.get("display_name", item["alias"])})
        for item in discovered:
            handle = registered.get(self._session_key(item))
            sessions.append({**item, "alias": handle["alias"]} if handle else item)
        sessions.extend(item for key, item in registered.items() if key not in live and item.get("explicit_path"))
        result = {"sessions": sessions}
        if discover:
            result["discoverable"] = [{**item, "directory": item["session"]} for item in discovered]
        return result

    def attach(self, source=None, name=None, *, auto=False):
        if (auto and (source is not None or name is not None)) or (not auto and source is None):
            raise AtlasError("usage", "Use attach --auto or attach TARGET [--alias ALIAS]", exit_code=2)
        if source is not None:
            expanded = Path(source).expanduser()
            if expanded.is_absolute():
                return self._attach_path(expanded, name)
        data, mapped, discovered = self._discovered()
        if auto:
            for item in discovered:
                self._choose_session([row for row in discovered if row["instance_id"] == item["instance_id"]],
                                     item["instance_id"])
            return {"sessions": [self._attach(item, data) for item in discovered]}
        selected = self._select_session(source, data, mapped, discovered)
        item = next((item for item in discovered if self._session_key(item) == self._session_key(selected)), None)
        if item is None:
            raise AtlasError("session_not_found", f"No automatically discoverable App session matches {source!r}")
        return self._attach(item, data, name)

    def _attach_path(self, directory, name):
        try:
            client = Client(directory)
        except FileNotFoundError:
            if not directory.name.startswith("azki-b-"):
                raise
            with private_dir(directory):
                client = Client(directory / "session")
        with private_dir(client.root) as held:
            status = client.request("status")
            current = Client(client.root, client.id)
            with private_dir(client.root) as visible:
                if not os.path.samestat(os.fstat(held), os.fstat(visible)):
                    raise AtlasError("session_replaced", "Explicit session directory changed during attachment")
        profile = status.get("profileID", client.descriptor.get("profileID"))
        if (profile != client.descriptor.get("profileID", profile) or current.descriptor != client.descriptor
                or status.get("sessionRoot", str(client.root)) != str(client.root)):
            raise AtlasError("session_replaced", "Explicit session descriptor and live status disagree")
        item = {"alias": client.id, "id": client.id, "session": str(client.root), "phase": "attached",
                "borrowed": True, "owner": "app", "profile": profile, "instance_id": None,
                "display_name": None, "explicit_path": True}
        try:
            identifier, bound_profile = _gui_binding(client, self.env.library)
        except AtlasError as error:
            if error.code != "invalid_gui_binding":
                raise
        else:
            if (profile == bound_profile
                    and status.get("libraryRoot", str(self.env.library)) == str(self.env.library)):
                item.update(instance_id=identifier, verified_app=True)
        return self._attach(item, self.registry.read(), name)

    def _attach(self, item, data, name=None):
        replacing = None
        for current in data["sessions"].values():
            if not current.get("borrowed"):
                continue
            previous = current.get("id"), current["session"]
            if previous == (item["id"], item["session"]):
                if name in (None, current["alias"]):
                    with self.registry.lock("lifecycle:" + current["alias"]):
                        registered = self.registry.session(current["alias"])
                        if self._session_key(registered) != previous:
                            raise AtlasError("session_replaced", "Borrowed session changed during attachment")
                        if registered.get("instance_id") != item["instance_id"]:
                            return self.registry.attach({**item, "alias": registered["alias"]})
                        return registered
                break
            if (item["instance_id"] is not None and current.get("instance_id") == item["instance_id"]
                    and current.get("verified_app") and name in (None, current["alias"])):
                with self.registry.lock("lifecycle:" + current["alias"]):
                    try:
                        _gui_status(self.client_for(current), self.env.library)
                    except FileNotFoundError:
                        replacing = previous
                    except AtlasError as error:
                        if error.code not in ("bridge_io", "inactive_gui_session", "invalid_session"):
                            raise
                        if error.code != "bridge_io" or not error.details.get("requestMayHaveBeenSent"):
                            replacing = previous
                    if replacing:
                        return self.registry.attach({**item, "alias": current["alias"]}, replacing=replacing)
        name = alias(name or item["alias"])
        with self.registry.lock("lifecycle:" + name):
            return self.registry.attach({**item, "alias": name})

    def detach(self, target=None):
        with self._locked_session(target, owned=False) as item:
            if not item["borrowed"]:
                raise AtlasError("detach_refused", "Only a currently borrowed session can be detached")
            self.registry.remove_session(item)
        return {"status": "detached", "sessionID": item["id"], "borrowed": True}

    def _deletion_candidate(self, target, data, records, tombstones):
        candidates = {row["uuid"]: row for row in self.instances.view(data, records, include_missing=True)
                      if matches_target(target, row["uuid"], row["alias"], row["display_name"])}
        history = {**data["deleted_app_ids"], **tombstones}
        unverified = set()
        for identifier, row in history.items():
            if not row.get("pending") or not matches_target(target, identifier, row.get("alias"), row.get("display_name")):
                continue
            name = row.get("alias") or identifier
            candidate = {**row, "uuid": identifier, "alias": name, "display_name": row.get("display_name") or name}
            if identifier not in tombstones and not self.instances.legacy_library(candidate, records, data, retiring=True):
                unverified.add(identifier)
            else:
                candidates[identifier] = candidate
        exact = uuid_key(target)
        if exact in unverified or (unverified and not candidates):
            raise AtlasError("instance_scope_unverified", "Cannot verify which firmware library owns this unfinished deletion")
        if is_uuid(exact):
            return candidates.get(exact)
        if len(candidates) > 1:
            raise AtlasError("ambiguous_identity", f"Multiple instances match {target!r}. Select the instance UUID",
                             candidates=list(candidates.values()))
        return next(iter(candidates.values()), None)

    def delete_instance(self, target, *, keep_app=False):
        self.instances.require_library(self.env.library)
        with self.instances.locked() as app, self.registry.lock():
            data = self.registry._read()
            scope = self.instances.state(data, write=True)
            records = app.records if app else {}
            tombstones = scope["deleted_app_ids"]
            instance = self._deletion_candidate(target, data, records, tombstones)
            mapped = {row["uuid"]: row for row in self.instances.view(data, records)}
            active_gui = scan_gui_sessions(self.env.library, records, data, mapped)
            exact = uuid_key(target)
            if not is_uuid(exact):
                try:
                    selected = self._select_session(target, data, mapped, active_gui)
                except AtlasError as error:
                    if error.code != "session_not_found":
                        raise
                else:
                    _reject_borrowed(selected)
            if instance is None or (keep_app and instance.get("pending")):
                if any(matches_target(target, row["uuid"], row["alias"], row.get("display_name"))
                       and "library_root" not in row and "app_scope" not in row
                       for row in data["instances"].values()):
                    raise AtlasError("instance_scope_unverified", "Cannot verify which firmware library owns this legacy instance")
                raise AtlasError("instance_not_found", f"No instance matches {target!r}")
            identifier = instance["uuid"]
            legacy_pending = instance.get("pending") and identifier not in tombstones
            if not instance.get("pending") and instance["source"] != "app":
                self.registry._resolve(data, "instances", instance["alias"])
            aliases = [name for name, row in data["instances"].items() if row["uuid"] == identifier
                       and (self.instances.in_scope(row, records, data)
                            or (legacy_pending and "app_scope" not in row
                                and row.get("library_root") in (None, self.instances.library)))]
            for item in [*data["sessions"].values(), *active_gui]:
                if item.get("instance_id") == identifier:
                    _reject_borrowed(item)
                    raise AtlasError("instance_busy", f"Finish the original CLI session for {identifier} first")
            occupancy = InstanceOccupancy(self.env.library, identifier)
            with occupancy.lease(create=not keep_app), occupancy.lock() as held:
                if held:
                    held.require_idle(process_identity)
                if app:
                    app.check()
                if keep_app:
                    if identifier not in scope["detached_app_ids"]:
                        scope["detached_app_ids"].append(identifier)
                else:
                    # Leave a durable retry target if a record publication or
                    # disk cleanup fails after we have checked occupancy.
                    tombstones[identifier] = {"uuid": identifier, "alias": instance["alias"],
                                              "display_name": instance["display_name"], "pending": True}
                    if legacy_pending:
                        del data["deleted_app_ids"][identifier]
                    write_json(self.registry.file, data)
                    if app and identifier in records:
                        app.apply({identifier: None})
                    held.remove()
                    tombstones[identifier]["pending"] = False
                for name in aliases:
                    del data["instances"][name]
                scope["synced_app_ids"] = [key for key in scope["synced_app_ids"] if key != identifier]
                write_json(self.registry.file, data)
        return {"status": "unlinked" if keep_app else "deleted", "instance_id": identifier, "keep_app": keep_app}

    @contextmanager
    def _guard_sync_removals(self, identifiers, data, records):
        self.instances.require_library(self.env.library)
        mapped = {row["uuid"]: row for row in self.instances.view(data, records)}
        sessions = [*data["sessions"].values(), *scan_gui_sessions(self.env.library, records, data, mapped)]
        with ExitStack() as locks:
            for identifier in identifiers:
                if any(item.get("instance_id") == identifier for item in sessions):
                    raise AtlasError("instance_busy", f"Finish the original session for {identifier} before syncing")
                occupancy = InstanceOccupancy(self.env.library, identifier)
                locks.enter_context(occupancy.lease(create=True))
                held = locks.enter_context(occupancy.lock())
                held.require_idle(process_identity)
            yield

    def up(self, target, *, profile=None, timeout=90, gdb=False, gdb_port=None, gdb_wait=False,
           skip_oobe=None, virtual_serial=None, virtual_address=None, launch_token=None, on_prepared=None):
        try:
            instance = self.instances.resolve(target)
        except AtlasError as error:
            if error.code != "instance_not_found" or profile is None:
                raise
            instance = None
        name = instance["alias"] if instance else alias(target)
        with self.registry.lock("lifecycle:" + name):
            if launch_token is not None and (not is_uuid(target) or not instance or instance["uuid"] != target):
                raise AtlasError("instance_not_found", "Matrix launch requires the exact created instance UUID")
            return self._up(name, instance, profile, timeout, gdb or gdb_wait or gdb_port is not None, gdb_port, gdb_wait,
                            skip_oobe=skip_oobe, virtual_serial=virtual_serial, virtual_address=virtual_address,
                            launch_token=launch_token, on_prepared=on_prepared)

    def _up(self, name, instance, profile, timeout, gdb, gdb_port, gdb_wait, *, env=None,
            skip_oobe=None, virtual_serial=None, virtual_address=None, launch_token=None, on_prepared=None):
        deadline = Deadline(timeout)
        env = env or self.env
        if gdb_port is not None and (type(gdb_port) is not int or not 0 <= gdb_port <= 65535):
            raise AtlasError("invalid_port", "GDB port must be 0–65535", exit_code=2)
        previous = self.registry.read()["sessions"].get(name)
        if previous is not None:
            previous = self.registry.session(name)
            if launch_token is not None:
                code = "instance_busy" if previous.get("instance_id") else "session_exists"
                raise AtlasError(code, f"Existing session owns alias {name}", session=previous)
            if not self._clear_clean_preparation(previous):
                code = "session_exists"
                if previous.get("instance_id"):
                    if previous["phase"] != "preparing":
                        code = "instance_busy"
                    else:
                        occupancy = self._occupancy(previous)
                        if occupancy:
                            try:
                                with occupancy.lock() as held:
                                    if held:
                                        held.require_idle(process_identity)
                            except AtlasError as error:
                                if error.code != "instance_busy":
                                    raise
                                code = error.code
                raise AtlasError(code, f"Existing session owns alias {name}", session=previous)
        with ExitStack() as leases:
            occupancy = None
            profile_override = profile
            if instance:
                instance_id = instance["uuid"]
                self.instances.require_library(env.library)
                with self.instances.locked() as app, self.registry.lock():
                    data = self.registry._read()
                    records = app.records if app else {}
                    instance = self.instances.resolve_locked(data, records, instance_id)
                    if (instance["alias"], instance["uuid"]) != (name, instance_id):
                        raise AtlasError("instance_changed", "Instance identity changed during launch. Retry up")
                    record = instance.get("app_record", {})
                    if record.get("bluetoothMode") == "esp32":
                        raise AtlasError("esp32_mode", "This instance is bound to ESP32 hardware. Start it in Atlas Simulator")
                    profile = instance["profile"] if profile is None else profile
                    if not profile:
                        raise AtlasError("profile_required", "Pass --profile or select firmware in Atlas Simulator first", exit_code=2)
                    _validate_launch_profile(instance, profile, virtual_serial, virtual_address)
                    occupancy = InstanceOccupancy(env.library, instance["uuid"])
                    leases.enter_context(occupancy.lease(create=True))
                    with occupancy.lock() as held:
                        held.require_idle(process_identity)
                    mapped = {row["uuid"]: row for row in self.instances.view(data, records)}
                    if any(item["instance_id"] == instance["uuid"]
                           for item in scan_gui_sessions(env.library, records, data, mapped)):
                        raise AtlasError("instance_busy", "This instance is running in Atlas Simulator")
            else:
                _validate_launch_profile(None, profile, virtual_serial, virtual_address)
            return self._launch(name, instance, profile, deadline, gdb, gdb_port, gdb_wait, env, occupancy,
                                skip_oobe, virtual_serial, virtual_address, profile_override=profile_override,
                                launch_token=launch_token, on_prepared=on_prepared)

    def _launch(self, name, instance, profile, deadline, gdb, gdb_port, gdb_wait, env, occupancy,
                skip_oobe, virtual_serial, virtual_address, *, profile_override=None, launch_token=None, on_prepared=None):
        explicit_identity = virtual_serial is not None or virtual_address is not None
        options = _boot_options(env, instance, profile, deadline, skip_oobe, virtual_serial, virtual_address)
        root, nonce, identity = reserve()
        session = root / "session"
        item = {"alias": name, "profile": profile, "instance_id": instance["uuid"] if instance else None,
                "session": str(session), "container": str(root), "container_identity": identity,
                "borrowed": False, "owner": "cli", "display_name": instance["display_name"] if instance else name,
                "phase": "preparing", "start_requested": False,
                "environment": {**env.pins(), "engine_source": env.engine_source},
                "gdb": {"enabled": gdb, "port": gdb_port, "wait": gdb_wait},
                "profile_override": profile_override,
                "boot_overrides": {"skip_oobe": skip_oobe, "virtual_serial": virtual_serial,
                                   "virtual_address": virtual_address}}
        try:
            self.registry.claim_session(item)
        except BaseException:
            self._release(item, unprepared=True)
            raise
        args = ["--profile-id", profile, "--session-root", root, "--reservation-nonce", nonce]
        if instance:
            args += ["--instance-id", instance["uuid"]]
        args += ["--skip-oobe" if options["skipOOBE"] else "--no-skip-oobe"]
        if options.get("virtualIdentity"):
            identity = options["virtualIdentity"]
            args += ["--virtual-serial", identity["serial"], "--virtual-address", identity["address"]]
        if gdb:
            args += ["--gdb"]
            if gdb_port is not None:
                args += ["--gdb-port", gdb_port]
            if gdb_wait:
                args += ["--gdb-wait"]
        helper = None
        try:
            if occupancy:
                occupancy.claim(item, process_identity)
            prepared = env.call("prepare-bundled", *args, timeout=deadline.check())
            client = Client(session)
            digest = prepared.get("identityDigest")
            if (prepared.get("id") != client.id or prepared.get("directory") != str(session)
                    or prepared.get("executionApproved") is not True or not isinstance(digest, str)
                    or re.fullmatch(r"[0-9a-f]{64}", digest) is None
                    or client.descriptor.get("approvalDigest") != digest
                    or prepared.get("profileID") != profile or client.descriptor.get("profileID") != profile
                    or prepared.get("skipOOBE") is not options["skipOOBE"]
                    or client.descriptor.get("skipOOBE") is not options["skipOOBE"]):
                raise AtlasError("prepare_unverified", "Runtime preparation identity was not verified")
            item.update(id=client.id, phase="prepared")
            if instance:
                binding = local_json(session, "instance-storage.json")
                transaction = binding.get("transactionID")
                if isinstance(transaction, str):
                    item["transaction_id"] = transaction
                if (binding.get("available") is not True or binding.get("instanceID") != instance["uuid"]
                        or not isinstance(transaction, str) or re.fullmatch(r"r-[0-9a-f]{32}", transaction) is None
                        or binding.get("sessionRoot") != str(session) or binding.get("libraryRoot") != str(env.library)
                        or binding.get("profileID") != profile or prepared.get("instanceStorage") != binding or client.descriptor.get("instanceStorage") != binding):
                    raise AtlasError("storage_unavailable", "Runtime did not prepare a verified persistent transaction")
                occupancy.update(item)
                if options.get("virtualIdentity"):
                    if binding.get("virtualPeerEnabled") is not False:
                        _verify_virtual_identity(session, binding, options["virtualIdentity"])
                    elif explicit_identity:
                        raise AtlasError("virtual_identity_unsupported",
                                         f"Firmware {profile} does not support --virtual-serial or --virtual-address",
                                         exit_code=2)
            self.registry.save_session(item)
            if on_prepared is not None:
                on_prepared(dict(item))
            command = env.command("serve", session, "--no-discovery", "--approved-identity-sha256", digest)
            item["helper_launch_requested"] = True
            self.registry.save_session(item)
            try:
                with (root / "helper.log").open("xb") as log:
                    helper = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                              start_new_session=True)
                    item.update(helper_pid=helper.pid, phase="serving")
            except (OSError, ValueError, subprocess.SubprocessError):
                if helper is None:
                    item["helper_launch_failed"] = True
                raise
            reap_in_background(helper)
            item["helper_identity"] = process_identity(helper.pid)
            if occupancy:
                occupancy.update(item)
            self.registry.save_session(item)
            boot = {"host_generation": None, "control": {"state": "pending", "stage": "socket_publication"},
                    "first_frame": {"state": "not_probed"}, "bluetooth": {"state": "not_probed"}}
            try:
                while not (session / "control.sock").exists():
                    if helper.poll() is not None:
                        raise AtlasError("helper_exited", f"Runtime helper exited; see {root / 'helper.log'}")
                    deadline.pause(.05)
                boot["control"]["stage"] = "runtime_start"
                control = self.client_for(item)
                deadline.check()
                item["start_requested"] = True
                self.registry.save_session(item)
                state = _start(control, deadline)
            except (AtlasError, OSError, ValueError) as error:
                if not isinstance(error, AtlasError):
                    error = AtlasError("up_failed", str(error))
                receipt = error.details.get("receipt") or {}
                boot["host_generation"] = receipt.get("generation")
                boot["control"].update(state="unready", code=error.code, reason=str(error))
                error.details.update(readiness=boot)
                raise error
            item.update(phase="starting", generation=state.get("generation"))
            self.registry.save_session(item)
            boot = readiness.state_layers(state)
            first_sequence = None
            if not gdb_wait:
                from .vision import wait_stable_frame
                try:
                    first_sequence = wait_stable_frame(env, control, state.get("generation"), deadline)
                except AtlasError as error:
                    boot["first_frame"] = {"state": "pending", "code": error.code, "reason": str(error)}
                    error.details["readiness"] = boot
                    raise
                boot["first_frame"] = {"state": "ready", "sequence": first_sequence}
                if state.get("guestConnectSupported") is True:
                    try:
                        peer = readiness.wait_peer(control, state, deadline)
                        boot["bluetooth"] = readiness.peer_layer(peer)
                    except AtlasError as error:
                        boot["bluetooth"] = {"state": "pending", **error.details.get("bluetooth", {}),
                                             "code": error.code, "reason": str(error)}
                        error.details["readiness"] = boot
                        raise
            else:
                boot["first_frame"] = {"state": "debugger_wait"}
                if state.get("guestConnectSupported") is True:
                    boot["bluetooth"] = {"state": "debugger_wait"}
            item["phase"] = "running"
            self.registry.save_session(item)
            return {"status": "started", "session": item, "state": state, "first_frame_sequence": first_sequence,
                    "readiness": boot}
        except (AtlasError, OSError, ValueError, subprocess.SubprocessError, KeyboardInterrupt) as error:
            if (isinstance(error, AtlasError) and error.code == "virtual_identity_unsupported"
                    and item["phase"] == "prepared" and item.get("transaction_id")):
                try:
                    self._discard_unstarted_preparation(item, env, deadline)
                except (AtlasError, OSError, ValueError) as cleanup:
                    error.details["cleanup_error"] = str(cleanup)
                else:
                    raise
            if item["phase"] == "preparing" and self._clear_clean_preparation(item):
                if isinstance(error, (AtlasError, KeyboardInterrupt)):
                    raise
                raise AtlasError("up_failed", str(error)) from error
            if not item.get("transaction_id") and instance:
                try:
                    binding = local_json(session, "instance-storage.json")
                    if binding.get("instanceID") == instance["uuid"] and isinstance(binding.get("transactionID"), str):
                        item["transaction_id"] = binding["transactionID"]
                except (AtlasError, OSError, ValueError):
                    pass
            item["failure"] = str(error)
            self.registry.save_session(item)
            if isinstance(error, KeyboardInterrupt):
                raise
            details = {"session": item}
            if launch_token is not None and item.get("id") is not None:
                details["launch_token"] = launch_token
            if isinstance(error, AtlasError):
                error.details.update(details)
                raise
            raise AtlasError("up_failed", str(error), **details) from error

    def _discard_unstarted_preparation(self, item, env, deadline):
        self.registry.save_session(item)
        with self._container_lease(self._container_root(item), item) as (_, session_fd):
            if self._has_run(session_fd) or not self._control_socket_idle(Path(item["session"]), session_fd):
                raise AtlasError("stop_unverified", "Run evidence appeared before discarding the preparation")
            env.call("instance-storage-finish", "--instance-id", item["instance_id"],
                     "--session", item["session"], timeout=deadline.check())
        self._settle_down(item, False, None, None, deadline.check(), discard=True)

    def _clear_clean_preparation(self, item):
        if (item["borrowed"] or item["phase"] != "preparing" or item.get("transaction_id")
                or item.get("helper_launch_requested") or item.get("helper_pid") or item.get("start_requested")):
            return False
        try:
            self._release(item, unprepared=True)
            self._clear_owner(item)
        except (AtlasError, OSError, ValueError, KeyError):
            return False
        self.registry.remove_session(item)
        return True

    @staticmethod
    def _occupancy(item):
        library = item.get("environment", {}).get("library")
        if library and item.get("instance_id"):
            return InstanceOccupancy(library, item["instance_id"])

    def _clear_owner(self, item):
        occupancy = self._occupancy(item)
        if occupancy:
            occupancy.clear(item)

    @contextmanager
    def _locked_session(self, target, *, owned=True):
        selected = self.resolve_session(target, owned=owned, registered_only=not owned)
        with self.registry.lock("lifecycle:" + selected["alias"]):
            current = self.resolve_session(target, owned=owned, registered_only=not owned)
            if current["alias"] != selected["alias"] or self._session_key(current) != self._session_key(selected):
                raise AtlasError("session_replaced", "Selected session was replaced before acquiring its lifecycle lock")
            yield current

    def down(self, target=None, *, commit=False, discard=False, tail_frame=None, export_logs=None, timeout=60,
             expected_session=None):
        with self._locked_session(target) as item:
            if expected_session is not None and self._session_key(item) != expected_session:
                raise AtlasError("session_replaced", "Refusing to stop a different session")
            return self._down(item, commit, tail_frame, export_logs, timeout, discard=discard)

    def _down(self, item, commit, tail_frame, export_logs, timeout, *, discard=False):
        _reject_borrowed(item)
        with ExitStack() as leases:
            occupancy = self._occupancy(item)
            if occupancy:
                leases.enter_context(occupancy.lease())
            return self._settle_down(item, commit, tail_frame, export_logs, timeout, discard=discard)

    def _settle_down(self, item, commit, tail_frame, export_logs, timeout, *, discard=False):
        from . import debug, logs, vision

        if (commit and discard) or (discard and not item.get("instance_id")) or (commit and item.get("rollback_accepted")):
            raise AtlasError("invalid_stop_intent", "Choose commit or acknowledged rollback for this instance", exit_code=2)
        deadline = Deadline(timeout)
        env = self.env.pinned(item["environment"])
        if self._clear_clean_preparation(item):
            return {"status": "not_started", "committed": False}
        if item["phase"] == "preparing" and not item.get("transaction_id"):
            raise AtlasError("unsafe_release", "Unfinished preparation has unverified files or storage; retaining the container")
        protected = Path(item.get("container") or item["session"])
        unstarted = self._known_unstarted(item) or item.get("never_started")
        if unstarted and tail_frame is None and not item.get("tail_frame"):
            item.pop("tail_frame_requested", None)
        requested_frame = tail_frame or item.get("tail_frame_requested")
        if requested_frame:
            if unstarted:
                raise AtlasError("tail_frame_unavailable", "No run generation exists to capture a final frame")
            frame_target = logs.destination_path(requested_frame)
            if path_contains(protected, frame_target):
                raise AtlasError("invalid_output", "Write the tail frame outside the owned session container", exit_code=2)
            if str(frame_target) != item.get("tail_frame_requested"):
                item.pop("tail_frame", None)
            item["tail_frame_requested"] = str(frame_target)
        archives = item.setdefault("archives", {})
        if item.get("logs_requested"):
            archives.setdefault(str(logs.destination_path(item["logs_requested"])), None)
        destination = logs.destination_path(export_logs) if export_logs else None
        destinations = [Path(name) for name in archives]
        if destination is not None:
            destinations.append(destination)
        for archive in destinations:
            if path_contains(protected, archive):
                raise AtlasError("invalid_output", "Export outside the owned session container", exit_code=2)
            if requested_frame:
                self._check_output_overlap(frame_target, archive)
        if destination is not None:
            if self._known_unstarted(item) or item.get("never_started"):
                raise AtlasError("archive_unavailable", "No run generation exists to archive")
            if str(destination) not in archives and os.path.lexists(destination):
                generation = item.get("stopped", {}).get("generation", item.get("generation"))
                logs.verify_archive(destination, item["id"], generation, final=True, deadline=deadline)
            archives.setdefault(str(destination), None)
        self._verify_tail_frame(item)
        item["commit_requested"] = item.get("commit_requested", False) or commit
        # The stop itself can succeed while its response is lost. Checkpoint
        # every requested external artifact and the commit intent first.
        self.registry.save_session(item)
        phase = item["phase"]
        try:
            rollback = self._rollback_receipt(item, env) if discard else None
            if phase not in _STOPPED_PHASES:
                recovered = None
                if self._known_unstarted(item, deadline=deadline):
                    recovered = {"hostProcessRunning": False, "cleanup": "reaped", "never_started": True}
                elif rollback or (item["commit_requested"] and item.get("instance_id")
                        and (item.get("helper_pid") or os.path.lexists(Path(item["session"]) / "developer-run.json"))):
                    recovered = self._recover_stopped(item, env)
                if recovered:
                    item.update(phase="stopped", stopped=recovered, never_started=recovered.get("never_started", False))
                else:
                    client = self.client_for(item)
                    if item.get("tail_frame_requested") and not item.get("tail_frame") and not item.get("stop_requested"):
                        capture = vision.capture(env, client, item["tail_frame_requested"])
                        self._record_tail_frame(item, capture)
                    self._stop(item, client, deadline)
                self.registry.save_session(item)
            if item.get("tail_frame_requested") and not item.get("tail_frame"):
                try:
                    capture = debug.capture_retained_frame(
                        env, self.client_for(item), item["stopped"], item["tail_frame_requested"])
                except (AtlasError, OSError) as error:
                    raise AtlasError("tail_frame_unavailable", f"Cannot obtain the requested final frame: {error}",
                                     reason=getattr(error, "code", "frame_io")) from error
                self._record_tail_frame(item, capture)
            transaction = item.get("transaction_id")
            if discard:
                item["rollback_receipt"] = rollback
                item["rollback_accepted"] = True
                self.registry.save_session(item)
            if item["commit_requested"] and item["instance_id"] and not item.get("commit_receipt") and not item.get("rollback_accepted"):
                if not transaction:
                    raise AtlasError("commit_unverified", "Prepared transaction ID is missing")
                with ExitStack() as leases:
                    if item.get("never_started"):
                        _, session_fd = leases.enter_context(self._container_lease(protected, item))
                        if self._has_run(session_fd) or not self._control_socket_idle(Path(item["session"]), session_fd):
                            raise AtlasError("stop_unverified", "Run evidence appeared after the unstarted check")
                    receipt = env.call("instance-storage-finish", "--instance-id", item["instance_id"],
                                       "--session", item["session"], timeout=deadline.check())
                if receipt.get("transactionID") != transaction or receipt.get("committed") is not True:
                    if receipt.get("committed") is False:
                        try:
                            item["rollback_receipt"] = self._rollback_receipt(item, env)
                        except AtlasError:
                            pass
                    code = "storage_rolled_back" if item.get("rollback_receipt") else "commit_unverified"
                    raise AtlasError(code, "Runtime did not commit the original transaction", receipt=receipt)
                item.update(commit_receipt=receipt, phase="committed")
                self.registry.save_session(item)
            for destination, archived in archives.items():
                if archived is None or not os.path.lexists(destination):
                    if item.get("never_started"):
                        raise AtlasError("archive_unavailable", "No run generation exists to archive")
                    report = logs.export(self.client_for(item), item["stopped"], destination,
                                         deadline=deadline, expected=archived)
                    if report.get("complete") is not True:
                        raise AtlasError("archive_incomplete", "Runtime cannot prove a byte-zero log archive", receipt=report)
                    archives[destination] = report
                    self.registry.save_session(item)
            if item["instance_id"] and not item.get("commit_receipt") and not item.get("rollback_accepted"):
                return {"status": "stopped_uncommitted", "committed": False, "hostProcessRunning": False,
                        "cleanup": "reaped", "transactionID": transaction, "session": item}
            for destination, receipt in archives.items():
                logs.verify_archive(destination, item["id"], item["stopped"].get("generation"),
                                    final=True, expected=receipt, deadline=deadline)
            if item["phase"] != "helper_exited":
                item["phase"] = "retiring"
                self.registry.save_session(item)
                occupancy = self._occupancy(item)
                if occupancy:
                    occupancy.retiring(item)
                self._retire(item, deadline)
                item["phase"] = "helper_exited"
                self.registry.save_session(item)
            # Recheck after helper exit, immediately before releasing raw logs.
            for destination, receipt in archives.items():
                logs.verify_archive(destination, item["id"], item["stopped"].get("generation"),
                                    final=True, expected=receipt, deadline=deadline)
            self._verify_tail_frame(item)
            self._release(item)
            self._clear_owner(item)
            self.registry.remove_session(item, phase="released")
            rolled_back = item.get("rollback_accepted", False)
            return {"status": "rolled_back" if rolled_back else "stopped", "hostProcessRunning": False,
                    "cleanup": "reaped", "transactionID": transaction, "committed": bool(item.get("commit_receipt")),
                    "receipt": item.get("commit_receipt") or item.get("rollback_receipt"),
                    "tail_frame": item.get("tail_frame"), "logs": next(reversed(archives.values()), None),
                    "archives": list(archives.values())}
        except (AtlasError, OSError, ValueError) as error:
            self.registry.save_session(item)
            code = error.code if isinstance(error, AtlasError) else "down_failed"
            details = dict(error.details) if isinstance(error, AtlasError) else {}
            status = "retained_for_recovery"
            if item.get("stopped") and not item.get("commit_receipt") and item["instance_id"]:
                status = "stopped_rolled_back" if item.get("rollback_receipt") else "stopped_uncommitted"
            details.update(status=status, committed=bool(item.get("commit_receipt")),
                           transactionID=item.get("transaction_id"), session=item)
            if item.get("stopped"):
                details.update(hostProcessRunning=False, cleanup="reaped")
            raise AtlasError(code, str(error), exit_code=getattr(error, "exit_code", 1), **details) from error

    @staticmethod
    def _check_output_overlap(frame, archive):
        if path_contains(archive, frame) or path_contains(frame, archive):
            raise AtlasError("output_conflict", f"Tail frame and log archive paths overlap: {frame} and {archive}",
                             exit_code=2)

    @staticmethod
    def _tail_frame_sha256(target):
        from .debug import artifact_digest

        try:
            return artifact_digest(target, png=True, private=False)["sha256"]
        except (AtlasError, OSError, ValueError) as error:
            raise AtlasError("tail_frame_conflict", f"Cannot verify the tail frame PNG at {target}: {error}") from error

    def _record_tail_frame(self, item, capture):
        target = item["tail_frame_requested"]
        if capture.get("path") != target:
            raise AtlasError("tail_frame_conflict", "Captured frame path differs from the requested output")
        if not isinstance(capture.get("png_sha256"), str) or not re.fullmatch(r"[0-9a-f]{64}", capture["png_sha256"]):
            raise AtlasError("tail_frame_conflict", "Capture did not return its encoded PNG digest")
        item["tail_frame"] = capture
        self.registry.save_session(item)
        self._verify_tail_frame(item)

    def _verify_tail_frame(self, item):
        receipt = item.get("tail_frame")
        if receipt is None:
            return
        target = item.get("tail_frame_requested")
        if target is None or receipt.get("path") != target or receipt.get("png_sha256") != self._tail_frame_sha256(target):
            raise AtlasError("tail_frame_conflict", f"Tail frame differs from its recorded PNG receipt: {target}")

    def _stop(self, item, client, deadline):
        def reaped(state):
            return state.get("hostProcessRunning") is False and state.get("cleanup") == "reaped"

        state = client.request("status", timeout=deadline.check()) if item.get("stop_requested") else None
        if state is None or (not reaped(state) and state.get("adapterState") != "stopping"):
            item["stop_requested"] = True
            self.registry.save_session(item)
            state = client.request("stop", timeout=deadline.check())
        while not reaped(state):
            deadline.pause()
            state = client.request("status", timeout=deadline.check())
        item.update(phase="stopped", stopped=state)

    @staticmethod
    def _has_run(session_fd):
        return any(name in ("native-broker", "developer-run.json") or name.startswith(("m-", "run-"))
                   for name in os.listdir(session_fd))

    def _known_unstarted(self, item, *, deadline=None):
        if item.get("start_requested") or item["phase"] not in {"prepared", "preparing", "serving"}:
            return False
        pid = item.get("helper_pid")
        if pid is not None:
            # Older "serving" records may already have sent start without
            # recording intent. Only an explicit false proves no dispatch.
            if item.get("start_requested") is not False or type(pid) is not int or pid <= 1:
                return False
        elif item.get("helper_launch_requested") and item.get("helper_launch_failed") is not True:
            return False
        try:
            root = self._container_root(item)
        except (AtlasError, KeyError):
            return False
        token = item.get("helper_identity")
        if pid is not None and token is not None and process_identity(pid) == token:
            if not self._unstarted_helper(root, item, deadline):
                return False
            if deadline is None:
                return True
        session = Path(item["session"])
        try:
            with self._container_lease(root, item) as (_, session_fd):
                if self._has_run(session_fd):
                    return False
                if pid is None:
                    return not os.path.lexists(session / "control.sock")
                current = process_identity(pid)
                return ((current is None or (token is not None and current != token))
                        and self._control_socket_idle(session, session_fd))
        except (AtlasError, OSError, KeyError):
            return False

    def _unstarted_helper(self, root, item, deadline):
        # The serving Runtime holds its own shared lease until it exits.
        with self._container_lease(root, item, shared_session=True) as (_, session_fd):
            if self._has_run(session_fd):
                return False
            if deadline is None:
                return True
            session = Path(item["session"])
            if not self._control_socket_idle(session, session_fd):
                status = self.client_for(item).request("status", timeout=deadline.check())
                if status.get("hostProcessRunning") is not False or status.get("runRoot") is not None:
                    return False
            if self._has_run(session_fd):
                return False
            self._retire(item, deadline)
            return True

    @staticmethod
    def _control_socket_idle(session, session_fd):
        if session_fd is None:
            return True
        try:
            socket_info(session_fd)
        except FileNotFoundError:
            return True
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
            probe.settimeout(.25)
            try:
                probe.connect(str(session / "control.sock"))
            except (ConnectionRefusedError, FileNotFoundError):
                return True
        return False

    def _recover_stopped(self, item, env):
        """Recover a lost stop response only from validated host evidence."""
        root = Path(item["session"])
        current = process_identity(item.get("helper_pid"))
        token = item.get("helper_identity")
        if current is not None and (token is None or current == token):
            return None

        from . import logs

        try:
            with private_dir(root) as fd:
                if not self._control_socket_idle(root, fd):
                    return None
            client = self.client_for(item)
            run = self._verified_completion_run(item, env, client)
            state = {"hostProcessRunning": False, "cleanup": "reaped", "generation": item.get("generation"),
                     "runRoot": str(run), "approvalDigest": client.descriptor["approvalDigest"]}
            with logs.run_directory(client, state):
                return state
        except (AtlasError, OSError, ValueError, KeyError, TypeError) as error:
            raise AtlasError("stop_unverified", "Cannot verify reaped host processes without the helper") from error

    def _verified_completion_run(self, item, env, client):
        root = Path(item["session"])
        binding = local_json(root, "instance-storage.json", private=True)
        plan = local_json(root, "backend-plan.json", 16 << 20, private=True)
        if (not item.get("transaction_id") or binding.get("transactionID") != item["transaction_id"]
                or binding.get("instanceID") != item["instance_id"] or binding.get("sessionRoot") != item["session"]
                or binding.get("libraryRoot") != str(env.library)
                or plan.get("approvalDigest") != client.descriptor.get("approvalDigest")
                or plan.get("identity", {}).get("instanceStorage") != binding
                or plan.get("approvalDigest") != env.module("minative")._digest(plan["identity"])):
            raise ValueError("Runtime plan no longer matches the owned transaction")
        completed = env.module("developer_storage").read_completion(root, plan, binding)
        return root / completed["run"]

    def _rollback_receipt(self, item, env):
        session = Path(item["session"])
        transaction = item.get("transaction_id")
        try:
            binding = local_json(session, "instance-storage.json", private=True)
            receipt = local_json(session, "instance-storage-result.json", private=True)
        except (AtlasError, OSError, ValueError) as error:
            raise AtlasError("rollback_unverified", "Runtime has no verifiable durable rollback receipt") from error
        previous = binding.get("previousRevision")
        if (not isinstance(transaction, str) or re.fullmatch(r"r-[0-9a-f]{32}", transaction) is None
                or (previous is not None and (not isinstance(previous, str)
                    or re.fullmatch(r"r-[0-9a-f]{32}", previous) is None or previous == transaction))
                or binding.get("available") is not True
                or binding.get("transactionID") != transaction or binding.get("instanceID") != item["instance_id"]
                or binding.get("sessionRoot") != item["session"] or binding.get("libraryRoot") != str(env.library)
                or receipt.get("instanceID") != item["instance_id"] or receipt.get("transactionID") != transaction
                or receipt.get("ok") is not True or type(receipt.get("version")) is not int or receipt["version"] != 1
                or receipt.get("committed") is not False or receipt.get("consistency") != "previous-snapshot-preserved"
                or "previousRevision" not in binding or "previousRevision" not in receipt or "revision" not in receipt
                or receipt["previousRevision"] != binding["previousRevision"]
                or receipt["revision"] != binding["previousRevision"]):
            raise AtlasError("rollback_unverified", "Rollback receipt does not match the owned instance transaction")
        return receipt

    def _retire(self, item, deadline):
        pid = item.get("helper_pid")
        token = item.get("helper_identity")
        current = process_identity(pid)
        if current is None or current != token:
            if current is not None and token is None:
                raise AtlasError("helper_identity", "Helper process identity was never recorded")
            return
        if token["uid"] != os.getuid() or item["session"] not in token["launch"]:
            raise AtlasError("helper_identity", "Cannot verify ownership of the helper")
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            return
        while process_identity(pid) == token:
            deadline.pause(.05)

    @staticmethod
    def _container_root(item):
        root = Path(item["container"])
        if (root.parent != TMP_ROOT or not _CONTAINER.fullmatch(root.name)
                or Path(item["session"]) != root / "session"):
            raise AtlasError("unsafe_release", "Refusing to release a directory outside the Atlas session namespace")
        return root

    @contextmanager
    def _container_lease(self, root, item, *, allow_missing_session=False, shared_session=False):
        with ExitStack() as stack:
            fd = stack.enter_context(private_dir(root))
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            info = os.fstat(fd)
            live = root.lstat()
            if [info.st_dev, info.st_ino] != item["container_identity"] or (live.st_dev, live.st_ino) != (info.st_dev, info.st_ino):
                raise AtlasError("unsafe_release", "Session container identity changed")
            session = Path(item["session"])
            session_fd = None
            if not allow_missing_session or os.path.lexists(session):
                session_fd = stack.enter_context(private_dir(session))
                mode = fcntl.LOCK_SH if shared_session else fcntl.LOCK_EX
                fcntl.flock(session_fd, mode | fcntl.LOCK_NB)
                info, live = os.fstat(session_fd), session.lstat()
                if (info.st_dev, info.st_ino) != (live.st_dev, live.st_ino):
                    raise AtlasError("unsafe_release", "Session identity changed while acquiring its lease")
            yield fd, session_fd

    @staticmethod
    def _verify_stage_file(fd, name, limit, *, executable=False):
        with os.fdopen(open_regular(name, fd), "rb") as stream:
            info = os.fstat(stream.fileno())
            modes = (0o600, 0o700) if executable else (0o600,)
            if stat.S_IMODE(info.st_mode) not in modes or info.st_size > limit:
                raise AtlasError("unsafe_release", f"Unverified preparation file: {name}")

    @staticmethod
    def _verify_staged_descriptor(fd, name, item):
        with os.fdopen(open_regular(name, fd, private=True), "rb") as stream:
            data = stream.read(MAX_MESSAGE + 1)
        if len(data) <= MAX_MESSAGE and b'"instanceStorage"' not in data:
            try:
                descriptor = json.loads(data)
            except json.JSONDecodeError:
                prefix = b'{\n  "version": 1,\n  "id": "'
                if prefix.startswith(data) or data.startswith(prefix):
                    partial = data.decode(errors="surrogateescape")
                    decoder = json.JSONDecoder()
                    for field in re.finditer(r'[{,]\s*"(id|directory)"\s*:\s*', partial):
                        try:
                            value, _ = decoder.raw_decode(partial, field.end())
                        except json.JSONDecodeError:
                            continue  # This field itself was interrupted.
                        if ((field[1] == "id" and (not is_uuid(value) or item.get("id") not in (None, value)))
                                or (field[1] == "directory" and value != item["session"])):
                            raise AtlasError("unsafe_release", f"Staged descriptor {field[1]} does not match: {name}")
                    return  # Runtime's atomic write may have been interrupted.
            else:
                if (isinstance(descriptor, dict) and type(descriptor.get("version")) is int
                        and descriptor["version"] == 1 and is_uuid(descriptor.get("id"))
                        and item.get("id") in (None, descriptor["id"])
                        and descriptor.get("directory") == item["session"]
                        and descriptor.get("socket") == "control.sock"
                        and descriptor.get("framebuffer") == "frame.raw"
                        and "instanceStorage" not in descriptor):
                    return
        raise AtlasError("unsafe_release", f"Unverified staged session descriptor: {name}")

    def _verify_prepared_tree(self, prepared, item):
        with private_dir(prepared) as root_fd:
            if not os.listdir(root_fd):
                return
            env = self.env.pinned(item["environment"])
            engine = env.module("bundled_runtime")._manifest(env.engine)
            files = {name: (entry["bytes"], entry["executable"]) for name, entry in engine["files"].items()
                     if name.startswith(("project/", "lib/"))}
            files.update({name: (16 << 20, False) for name in _PREPARED_JSON})
            directories = {str(parent) for name in files for parent in Path(name).parents}
            directories.update(("project/assets", "project/assets/devices"))
            generated_dirs = {str(Path(name).parent) for name in _PREPARED_JSON}

            def visit(fd, relative):
                for name in os.listdir(fd):
                    child = relative / name
                    key = str(child)
                    if key in directories:
                        # Runtime creates intermediate parents with the current
                        # umask under the already private prepared directory.
                        child_fd = os.open(name, DIR_FLAGS, dir_fd=fd)
                        try:
                            if os.fstat(child_fd).st_uid != os.getuid():
                                raise AtlasError("unsafe_release", f"Unexpected prepared directory owner: {child}")
                            visit(child_fd, child)
                        finally:
                            os.close(child_fd)
                    elif key in files:
                        limit, executable = files[key]
                        self._verify_stage_file(fd, name, limit, executable=executable)
                    elif str(relative) in generated_dirs and _STAGE_INDEX.fullmatch(name):
                        self._verify_stage_file(fd, name, 16 << 20)
                    else:
                        raise AtlasError("unsafe_release", f"Unexpected prepared entry: {child}")

            visit(root_fd, Path("."))

    def _verify_preparation_layout(self, root, item, root_fd, session_fd):
        # No unknown file is admitted by allowing a directory at its parent.
        entries = os.listdir(root_fd)
        for name in entries:
            if name == "session" and session_fd is not None:
                continue
            if name == "prepared":
                self._verify_prepared_tree(root / name, item)
            elif name in (".reservation.json", ".reservation.claim", ".atlas-owner.json") or _STAGE_INDEX.fullmatch(name):
                self._verify_stage_file(root_fd, name, 4096)
            else:
                raise AtlasError("unsafe_release", f"Unexpected entry in unfinished container: {name}")
        reservation = local_json(root, ".reservation.json", 4096, private=True)
        nonce = reservation.get("nonce")
        if (set(reservation) != {"version", "nonce", "device", "inode"} or type(reservation["version"]) is not int
                or reservation["version"] != 1 or [reservation["device"], reservation["inode"]] != item["container_identity"]
                or not isinstance(nonce, str) or re.fullmatch(r"[0-9a-f]{32}", nonce) is None):
            raise AtlasError("unsafe_release", "Reservation does not identify the unfinished container")
        # These two atomic publications can be interrupted mid-write.
        expected = {
            ".reservation.claim": reservation,
            **{name: {"libraryRoot": item.get("environment", {}).get("library"), "instanceID": item.get("instance_id")}
               for name in entries if _STAGE_INDEX.fullmatch(name)},
        }
        for name, record in expected.items():
            if name in entries:
                with os.fdopen(open_regular(name, root_fd, private=True), "rb") as stream:
                    written = stream.read(4097)
                complete = json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii") + b"\n"
                if not complete.startswith(written):
                    raise AtlasError("unsafe_release", f"Preparation record differs from the owned container: {name}")
        if session_fd is None:
            return
        entries = os.listdir(session_fd)
        if "session.json" in entries:
            self._verify_stage_file(session_fd, "session.json", MAX_MESSAGE)
            client = Client(item["session"], expected_id=item.get("id"))
            if "instanceStorage" in client.descriptor:
                raise AtlasError("unsafe_release", "Unfinished descriptor references prepared storage")
            item = {**item, "id": client.id}
        elif item.get("id"):
            raise AtlasError("unsafe_release", "Registered session descriptor is missing")
        for name in entries:
            if name == "session.json":
                continue
            if not _STAGE_DESCRIPTOR.fullmatch(name):
                raise AtlasError("unsafe_release", f"Unexpected entry in unfinished session: {name}")
            self._verify_staged_descriptor(session_fd, name, item)

    def _verify_partial_preparation(self, root, item, root_fd, session_fd):
        """Check the exact container under Runtime-compatible exclusive leases."""
        session = Path(item["session"])
        if root_fd is not None:
            self._verify_preparation_layout(root, item, root_fd, session_fd)
        library = item.get("environment", {}).get("library")
        instance_id = item.get("instance_id")
        try:
            owner = local_json(root, ".atlas-owner.json", private=True)
        except FileNotFoundError:
            owner = None
        if owner is not None and owner != {"libraryRoot": library, "instanceID": instance_id}:
            raise AtlasError("unsafe_release", "Runtime owner record differs from the Atlas registry")
        if instance_id is None or (library is None and session_fd is None):
            return
        if library is None or not is_uuid(instance_id):
            raise AtlasError("unsafe_release", "Invalid persistent instance identifier")
        storage = Path(library) / "instances" / instance_id / "storage"
        try:
            pending = local_json(storage, "pending.json", private=True)
        except FileNotFoundError:
            return
        source, revision = pending.get("sessionRoot"), pending.get("revision")
        if (not isinstance(revision, str) or re.fullmatch(r"r-[0-9a-f]{32}", revision) is None
                or pending.get("phase") not in ("preparing", "guest")
                or (source is not None and (not isinstance(source, str) or not Path(source).is_absolute()
                    or ".." in Path(source).parts or str(Path(source)) != source))):
            raise AtlasError("unsafe_release", "Runtime pending transaction has an unverified session path")
        if source == str(session) or (source is None and pending.get("sessionWorkDisk") is True):
            raise AtlasError("unsafe_release", "Runtime pending transaction may own this session")

    def _release(self, item, *, unprepared=False):
        root = self._container_root(item)
        if not shutil.rmtree.avoids_symlink_attacks:
            raise AtlasError("unsafe_release", "This platform cannot safely remove a session directory")
        if not os.path.lexists(root):
            if unprepared:
                self._verify_partial_preparation(root, item, None, None)
            return  # Release succeeded before the registry update.
        with self._container_lease(root, item, allow_missing_session=unprepared) as (root_fd, session_fd):
            if unprepared:
                self._verify_partial_preparation(root, item, root_fd, session_fd)
            never_started = item.get("never_started") is True
            if never_started and session_fd is not None and self._has_run(session_fd):
                raise AtlasError("unsafe_release", "Run evidence appeared after unstarted storage settlement")
            session = Path(item["session"])
            if os.path.lexists(session / "control.sock"):
                try:
                    if not self._control_socket_idle(session, session_fd):
                        raise ValueError("Helper socket still has a listener")
                    if not (never_started and item.get("start_requested") is False):
                        env = self.env.pinned(item["environment"])
                        completed_run = self._verified_completion_run(item, env, self.client_for(item))
                        observed_run = item.get("stopped", {}).get("runRoot")
                        if observed_run is not None and observed_run != str(completed_run):
                            raise ValueError("Host completion differs from the stopped run")
                except (AtlasError, OSError, ValueError, KeyError, TypeError) as error:
                    raise AtlasError("unsafe_release", f"Cannot release the remaining helper socket: {error}") from error
            if sys.version_info >= (3, 11):
                parent = os.open(root.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    shutil.rmtree(root.name, dir_fd=parent)
                finally:
                    os.close(parent)
            else:
                shutil.rmtree(root)

    def reboot(self, target=None, *, timeout=150, tail_frame=None, export_logs=None):
        with self._locked_session(target) as item:
            if not item["instance_id"]:
                raise AtlasError("persistent_required", "Reboot requires an owned persistent instance")
            env = self.env.pinned(item["environment"])
            if not same_directory(env.library, self.env.library):
                raise AtlasError("app_scope_mismatch", "Use the original firmware library to reboot this instance")
            instance = self.instances.resolve(item["instance_id"])
            deadline = Deadline(timeout)
            stopped = self._down(item, True, tail_frame, export_logs, deadline.check())
            if stopped.get("committed") is not True:
                raise AtlasError("commit_unverified", "Reboot requires successful storage commit", receipt=stopped)
            gdb = item["gdb"]
            launched = self._up(instance["alias"], instance, item.get("profile_override"), deadline.check(), gdb["enabled"],
                                gdb["port"], gdb["wait"], env=env,
                                **item.get("boot_overrides", {}))
            return {**launched, "status": "rebooted", "previous": stopped}
