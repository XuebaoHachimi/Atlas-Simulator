"""Read-only firmware capability checks against the selected Engine and AP bytes."""
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import subprocess

from . import AtlasError, local_json, open_regular
from .client import Client

CAPABILITIES = ("norPersistence", "virtualPeer")
_PROFILE_TABLE_LIMIT = 64
_ERRORS = (AtlasError, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError)
_LAYOUT_READER = """
import json, sys
sys.path.insert(0, sys.argv[1])
from multi_device import board_profile
profile, storage = json.load(sys.stdin)
layout = board_profile(profile, 0, storage).get('nor_geometry')
if layout is not None:
    layout.pop('profileID', None)
print(json.dumps(layout))
"""


def _digest(path):
    with os.fdopen(open_regular(Path(path), owned=False), "rb") as stream:
        sha = hashlib.sha256()
        for block in iter(lambda: stream.read(1 << 20), b""):
            sha.update(block)
        return sha.hexdigest()


def unavailable(code, reason, **details):
    return {"available": False, "code": code, "reason": reason, **details}


def _capability_failures(code, reason):
    return {name: unavailable(code, reason) for name in CAPABILITIES}


class FirmwareDiagnostics:
    def __init__(self, env, *, read_layout=True):
        self.env = env
        self.read_layout = read_layout
        self.catalog = self.storage = None
        self.capabilities = {}
        self.digests = {}
        try:
            runtime = env.module("bundled_runtime")
            engine = runtime._manifest(env.engine)
            manifest = engine["manifest"]
            self.project = env.engine / manifest["entrypoints"]["project"]
            qemu = manifest["entrypoints"]["qemu"]
            self.core_sha = _digest(env.engine / qemu)
            self.manifest_sha = engine["sha256"]
            self.storage = env.module("instance_storage")
            for name in CAPABILITIES:
                if name not in manifest:
                    self.capabilities[name] = unavailable("capability_missing", f"Engine manifest does not declare {name}")
                elif self.core_sha != engine["files"][qemu]["sha256"] or (
                        isinstance(manifest[name], dict) and manifest[name].get("qemuSHA256") != self.core_sha):
                    self.capabilities[name] = unavailable("qemu_sha256_mismatch", f"{name} does not match the actual QEMU SHA-256")
                else:
                    try:
                        declaration = self.storage.checked_capabilities({name: manifest[name]}, self.core_sha)[name]
                        self.capabilities[name] = {"available": True, "declaration": declaration}
                    except _ERRORS as error:
                        self.capabilities[name] = unavailable("capability_invalid", str(error))
            self.distribution = "public" if manifest["profile"] == "public" else "local"
            nand = manifest.get("nandPersistence")
            if not isinstance(nand, dict) or nand.get("qemuSHA256") != self.core_sha:
                for name in CAPABILITIES:
                    if self.capabilities[name]["available"]:
                        self.capabilities[name] = unavailable("nand_required", "Engine lacks persistent NAND for this QEMU")
            else:
                self.storage.checked_capabilities({"nandPersistence": nand}, self.core_sha)
        except _ERRORS as error:
            self.capabilities = _capability_failures("engine_unavailable", str(error))
            self.distribution = None
            self.manifest_sha = None

    def _resolve(self, profile):
        if self.catalog is None:
            module = self.env.module("firmware_catalog")
            self.catalog = module.FirmwareCatalog(self.env.firmware_catalog, self.env.library,
                                                   distribution=self.distribution)
        return (self.catalog.resolve_generic(profile) if self.catalog.imported_id(profile)
                else self.catalog.resolve_profile(profile))

    def _layout(self, resolved):
        storage = resolved["storageKind"]
        if storage not in ("yaffs", "romfs"):
            return unavailable("storage_kind_unsupported", f"Runner has no persistent NOR path for {storage}")
        recipe = {**resolved["recipe"], "ap_path": resolved["assets"]["ap"]["path"]}
        try:
            result = subprocess.run([str(self.env.python), "-I", "-S", "-B", "-c", _LAYOUT_READER, str(self.project)],
                                    input=json.dumps([recipe, storage]), capture_output=True, text=True, timeout=10)
            if result.returncode:
                raise ValueError(result.stderr.strip().splitlines()[-1] if result.stderr.strip() else "Runner layout reader failed")
            layout = json.loads(result.stdout)
            if not isinstance(layout, dict):
                raise ValueError("Runner has no NOR layout for this exact AP")
            return {"available": True, "layout": layout}
        except _ERRORS as error:
            return unavailable("runner_layout_unavailable", str(error))

    def _profile_capability(self, name, profile, ap_sha, layout=None):
        capability = self.capabilities[name]
        if not capability["available"]:
            return capability
        table = capability["declaration"]
        profiles = table["profiles"]
        declared = profiles.get(profile)
        if declared is not None and declared["apSHA256"] != ap_sha:
            return unavailable("ap_sha256_mismatch", "Engine declaration expects different AP bytes",
                               expectedAPSHA256=declared["apSHA256"])
        if name == "norPersistence":
            if layout is not None and not layout["available"]:
                return unavailable(layout["code"], layout["reason"], declared=declared is not None)
            if declared is None and layout is None:
                return unavailable("profile_not_declared", "Engine manifest lacks this exact profile")
            if declared is None and len(profiles) >= _PROFILE_TABLE_LIMIT:
                return unavailable("profile_table_full", "Engine has no room for an AP-derived NOR profile")
            observed = layout["layout"] if layout is not None else None
            try:
                if declared is None:
                    table = {**table, "profiles": {**profiles, profile: observed}}
                checked = self.storage._nor_capability(table, profile, ap_sha, self.core_sha)
            except ValueError as error:
                return unavailable("nor_layout_invalid", str(error))
            if checked["apSHA256"] != ap_sha or (observed is not None and checked != observed):
                return unavailable("nor_layout_mismatch", "Engine declaration differs from the runner's exact AP layout",
                                   expectedLayout=checked, runnerLayout=observed)
            return {"available": True, "source": "manifest" if declared is not None else "ap-derived", "layout": checked}
        if declared is None and (layout is None or layout.get("source") != "ap-derived"
                                 or self.storage.virtual_profile(profile, ap_sha) is None):
            return unavailable("profile_not_declared", "Engine has no virtual-peer declaration for this exact profile")
        if layout is None or not layout["available"]:
            return unavailable("nor_required", "Virtual peer requires persistent NOR", norReason=(layout or {}).get("code"))
        if declared is None:
            if len(profiles) >= _PROFILE_TABLE_LIMIT:
                return unavailable("profile_table_full", "Engine has no room for an AP-derived virtualPeer profile",
                                   maxProfiles=_PROFILE_TABLE_LIMIT)
            extended = {**table, "profiles": {**profiles, profile: {"apSHA256": ap_sha}}}
            try:
                self.storage.checked_capabilities({"virtualPeer": extended}, self.core_sha)
            except _ERRORS as error:
                return unavailable("capability_invalid", str(error))
        return {"available": True, "source": "manifest" if declared is not None else "ap-derived"}

    def profile(self, profile, *, prepared=None):
        ap = {"status": "unavailable", "matches": None, "expectedSHA256": None, "actualSHA256": None}
        layout = None
        try:
            if prepared is None:
                resolved = self._resolve(profile)
                asset = resolved["assets"]["ap"]
                expected = resolved["recipe"]["ap"]["sha256"]
            else:
                asset = prepared["ap"]
                expected = asset["sha256"]
            source = asset["path"]
            ap["expectedSHA256"] = expected
            if source not in self.digests:
                self.digests[source] = _digest(source)
            sha = self.digests[source]
            matches = sha == expected == asset["sha256"]
            ap.update(status="match" if matches else "mismatch", matches=matches, actualSHA256=sha)
            if matches:
                if self.capabilities["norPersistence"]["available"]:
                    if prepared is None and self.read_layout:
                        layout = self._layout(resolved)
                    elif prepared is not None and prepared.get("engineManifestSHA256") == self.manifest_sha:
                        row = prepared.get("runtimeCapabilities", {}).get("norPersistence", {}).get("profiles", {}).get(profile)
                        if isinstance(row, dict):
                            layout = {"available": True, "layout": row}
                nor = self._profile_capability("norPersistence", profile, sha, layout)
                capabilities = {"norPersistence": nor, "virtualPeer": self._profile_capability("virtualPeer", profile, sha, nor)}
            else:
                capabilities = _capability_failures("ap_sha256_mismatch", "Local AP bytes differ from the firmware record")
        except _ERRORS as error:
            ap["reason"] = str(error)
            capabilities = _capability_failures(getattr(error, "code", "ap_unavailable"), str(error))
        return {"profileID": profile, "apSHA256": ap, **capabilities,
                "available": ap["matches"] is True and all(cap["available"] for cap in capabilities.values())}


def firmware_report(env, items, profiles=()):
    diagnostics = FirmwareDiagnostics(env)
    ids = profiles or [item["id"] for item in items]
    return {profile: diagnostics.profile(profile) for profile in dict.fromkeys(ids)}


def _session_nor(engine_capability, binding, *, verified):
    if not verified or (binding is not None and not isinstance(binding, dict)):
        return unavailable("instance_storage_unverified", "绑定未核实", bound=None, enabled=None, engine=engine_capability)
    if not binding:
        return unavailable("instance_storage_unbound", "未绑定实例存储", bound=False, enabled=False, engine=engine_capability)
    if binding.get("available") is not True or binding.get("norPersistent") is not True:
        reason = binding.get("reason") or "当前实例存储未启用 NOR 持久化"
        return unavailable("session_capability_disabled", reason, bound=True, enabled=False, engine=engine_capability)
    return {**engine_capability, "bound": True, "enabled": True, "engine": engine_capability}


def _session_plan(env, item, state, profile):
    if not item.get("id") or not profile:
        return {}
    try:
        root = Path(item["session"])
        plan = local_json(root, "backend-plan.json", 16 << 20, private=True)
        identity = plan.get("identity")
        if plan.get("profileID") != profile or not isinstance(identity, dict):
            return {}
        approval = state.get("approvalDigest")
        if state.get("hostProcessRunning") is False:
            if approval is None:
                descriptor = Client(root, item["id"]).descriptor
                if (descriptor.get("profileID") != profile
                        or descriptor.get("instanceStorage") != identity.get("instanceStorage")):
                    return {}
                approval = descriptor.get("approvalDigest")
            if approval != env.module("minative")._digest(identity):
                return {}
        if isinstance(approval, str) and approval == plan.get("approvalDigest"):
            return plan
    except _ERRORS:
        pass
    return {}


def session_firmware(env, item, state):
    """Report a borrowed App's prepared Engine, even if the CLI selects a different one."""
    profile = state.get("profileID") or item.get("profile")
    plan = _session_plan(env, item, state, profile)
    identity = plan.get("identity", {})
    binding = identity.get("instanceStorage")
    if item["borrowed"] or not item.get("environment"):
        root = plan.get("spec", {}).get("engine_root")
        if not isinstance(root, str) or not Path(root).is_absolute():
            capabilities = _capability_failures("engine_unverified", "Session did not expose its prepared Engine")
            capabilities["norPersistence"] = _session_nor(capabilities["norPersistence"], binding, verified=bool(plan))
            return {"engine": None, "engine_source": "unverified-session", "profileID": profile,
                    "apSHA256": {"status": "unavailable", "matches": None},
                    "firmware_capabilities": capabilities}
        env = replace(env, engine=Path(root).resolve(), engine_source="app-session" if item.get("verified_app") else "attached-session")
    if not profile:
        capabilities = _capability_failures("profile_unverified", "Session did not expose its firmware profile")
        capabilities["norPersistence"] = _session_nor(capabilities["norPersistence"], None, verified=False)
        return {**env.engine_selection(), "profileID": profile, "firmware_capabilities": capabilities}
    diagnostics = FirmwareDiagnostics(env, read_layout=not item["borrowed"])
    report = diagnostics.profile(profile, prepared=identity if identity.get("ap") else None)
    pinned_sha = identity.get("engineManifestSHA256")
    if diagnostics.manifest_sha and pinned_sha and diagnostics.manifest_sha != pinned_sha:
        report.update(_capability_failures("engine_changed_since_preparation", "Current Engine differs from the session's prepared Engine"))
    report["norPersistence"] = _session_nor(report["norPersistence"], binding, verified=bool(plan))
    if report["virtualPeer"]["available"] and isinstance(binding, dict) and binding.get("virtualPeerEnabled") is False:
        reason = binding.get("virtualPeerReason") or "virtualPeer is disabled in this session"
        report["virtualPeer"] = unavailable("session_capability_disabled", reason)
    if state.get("guestConnectSupported") is False and report["virtualPeer"]["available"]:
        report["virtualPeer"] = unavailable("session_peer_unsupported", "Session has no verified virtual Bluetooth binding")
    report["available"] = report["available"] and all(report[name]["available"] for name in CAPABILITIES)
    return {**env.engine_selection(), "profileID": profile, "apSHA256": report["apSHA256"], "firmware_capabilities": report}
