import base64
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import hashlib
import io
import json
import os
import subprocess
import sys
from pathlib import Path
import threading
import unittest
from unittest.mock import MagicMock, patch
import uuid

from support import environment, fixture, make_session, simulator_at
from atlas_sim import AtlasError, write_json
from atlas_sim import cli, gestures, matrix, mcp_server, packages, params, snapshots
from atlas_sim.app_store import AppStore
from atlas_sim.client import Client
from atlas_sim.env import Environment


class EnvironmentTests(unittest.TestCase):
    def test_atlas_defaults_use_the_app_data_paths(self):
        with patch.dict(os.environ, clear=True):
            support = Path.home() / "Library/Application Support"
            self.assertEqual(Environment.discover().library,
                             (support / "com.hachimi.atlas.simulator/FirmwareLibrary").resolve())
            self.assertEqual(AppStore().root, support / "AtlasSimulator/Instances")

    def test_explicit_engine_overrides_atlas_and_legacy_installations(self):
        with fixture() as directory:
            root = Path(directory).resolve()
            atlas = root / "Atlas Simulator.app/Contents/Resources/Engine"
            legacy = root / "Azki Simulator.app/Contents/Resources/Engine"
            explicit = root / "custom Engine"
            legacy.mkdir(parents=True)
            with patch.dict(os.environ, clear=True), \
                 patch("atlas_sim.env._ATLAS_ENGINE", atlas), patch("atlas_sim.env._LEGACY_ENGINE", legacy):
                self.assertEqual(Environment.discover().engine, legacy)
                self.assertEqual(Environment.discover().engine_source, "default-legacy-app")
                atlas.mkdir(parents=True)
                self.assertEqual(Environment.discover().engine, atlas)
                self.assertEqual(Environment.discover().engine_source, "default-atlas-app")
                with patch.dict(os.environ, {"ATLAS_SIM_ENGINE": str(explicit)}):
                    self.assertEqual(Environment.discover().engine, explicit)
                    self.assertEqual(Environment.discover().engine_source, "ATLAS_SIM_ENGINE")


class PackageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = fixture()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.session = self.root / "session"
        make_session(self.session)
        self.client = Client(self.session)
        self.env = environment(self.root)
        self.operation = str(uuid.uuid4())
        self.source = self.root / "watchface.bin"
        self.source.write_bytes(b"sample payload")
        self.target_id = "123456789012"
        self.device_id = "L00000000001"
        self.ready = {"sessionID": "peer", "generation": 3, "authenticated": True, "transportReady": True}
        self.host = {"hostProcessRunning": True, "generation": 81}

    def _connected(self):
        return [self.host, self.ready, self.host]

    def _operation(self, kind, **fields):
        if kind == "install":
            fields.setdefault("sourcePackageSHA256", hashlib.sha256(self.source.read_bytes()).hexdigest())
        return {"kind": kind, "operationID": self.operation, "state": "completed", "receipt": {
            "backendKind": "guest", "operationID": self.operation, "state": "completed", **fields}}

    def test_install_rejects_bytes_changed_after_preflight_before_guest_submission(self):
        expected = hashlib.sha256(self.source.read_bytes()).hexdigest()
        self.source.write_bytes(b"tamper payload")
        actual = hashlib.sha256(self.source.read_bytes()).hexdigest()
        with patch.object(self.client, "request", side_effect=self._connected()) as request:
            with self.assertRaises(AtlasError) as caught:
                packages.install(self.env, self.client, self.source, expected_sha256=expected)
        self.assertEqual(caught.exception.code, "package_digest_mismatch")
        self.assertEqual(caught.exception.details, {"expectedSha256": expected, "actualSha256": actual})
        self.assertEqual([call.args[0] for call in request.call_args_list], ["status", "guest-status", "status"])
        self.assertEqual(list((self.session / "incoming").iterdir()), [])

    def test_cli_receipt_keeps_confirmed_install_when_only_readback_persistence_fails(self):
        self.source = self.source.with_suffix(".rpk")
        self.source.write_bytes(b"package")
        inventory = {"package_name": "com.example.app", "version_code": 17, "actual_fingerprint": "ab12"}
        terminal = self._operation("install", guestInstallerAccepted=True, guestInstalled=True, packageKind="quickapp",
                                   inventoryReadback=inventory, readbackPersistence={"state": "failed"})
        terminal["phase"] = "readback-persistence-failed"
        with patch.object(self.client, "request",
                          side_effect=[*self._connected(), {"operationID": self.operation}, terminal]) as request:
            with self.assertRaises(AtlasError) as caught:
                packages.install(self.env, self.client, self.source)
        failure = caught.exception
        self.assertEqual(failure.code, "guest_readback_persistence_failed")
        self.assertEqual(failure.details["operationID"], self.operation)
        self.assertTrue(failure.details["receipt"]["guestInstalled"])
        self.assertEqual(failure.details["receipt"]["inventoryReadback"], inventory)
        retry = f"atlas-sim pkg receipt {self.operation} --session {self.client.id}"
        self.assertEqual(failure.details["retryCommand"], retry)
        self.assertIn(retry, str(failure))
        self.assertEqual([call.args[0] for call in request.call_args_list].count("guest-install"), 1)

    def test_cli_receipt_queries_original_operation_using_current_link_without_reinstall(self):
        digest = "a" * 64
        name, version, fingerprint = "com.example.app", 9007199254740992, "ab12"
        evidence = {"package_name": name, "version_code": version, "actual_fingerprint": fingerprint}
        proof = {**evidence, "operationID": self.operation, "sourceSHA256": digest,
                 "sessionID": "old-peer", "generation": 2}
        terminal = self._operation("install", guestInstallerAccepted=True, guestInstalled=True, packageKind="quickapp",
                                   sourcePackageID=name, sourcePackageSHA256=digest, packageVersion=version,
                                   inventoryReadback=evidence, sessionID="old-peer", generation=2)
        terminal["packageKind"] = "quickapp"
        sim = MagicMock(env=self.env)
        sim.resolve_session.return_value = {"borrowed": True}
        sim.client_for.return_value = self.client
        args = cli.parser().parse_args(cli._global_options(
            ["pkg", "receipt", self.operation, "--session", self.client.id, "--timeout", "5"]))
        for phase, saved, code in (("readback-persistence-failed", None, "guest_readback_persistence_failed"),
                                   ("completed", {**proof, "version_code": version + 1}, "guest_receipt_unverified"),
                                   ("completed", proof, None)):
            response = {**terminal, "phase": phase, "receipt": {**terminal["receipt"], "readbackReceipt": saved}}
            disconnected = {**self.ready, "authenticated": False, "transportReady": False, "authPhase": "failed"}
            with self.subTest(phase=phase, code=code), patch.object(self.client, "request",
                    side_effect=[disconnected, response]) as request:
                if code:
                    with self.assertRaises(AtlasError) as failure:
                        cli.run(sim, args)
                    self.assertEqual(failure.exception.code, code)
                else:
                    self.assertEqual(cli.run(sim, args)["receipt"]["readbackReceipt"], proof)
                self.assertEqual([call.args[0] for call in request.call_args_list], ["guest-status", "guest-operation"])
                expected = {"operationID": self.operation, "expected_session_id": "peer", "expected_generation": 3}
                self.assertEqual(request.call_args.args[1], expected)
        with patch.object(self.client, "request") as request, self.assertRaises(AtlasError) as failure:
            packages.receipt(self.client, "not-a-uuid")
        self.assertEqual(failure.exception.code, "invalid_operation_id")
        request.assert_not_called()

    def test_stage_auth_install_and_select_terminal_receipts(self):
        calls = []
        active = None

        def request(command, args=None, timeout=None):
            nonlocal active
            calls.append(command)
            if command == "status":
                return self.host
            if command == "guest-status":
                self.assertIsNone(args)
                number = calls.count(command)
                if number <= 2:
                    return {**self.ready, "authenticated": False, "authPhase": "idle",
                            "connectAvailable": number == 2}
                return {**self.ready, "generation": 4}
            if command != "guest-operation":
                self.assertGreater(timeout, args["connectionTimeoutSeconds"])
            self.assertEqual(args["expected_session_id"], "peer")
            self.assertEqual(args["expected_generation"], 3 if command == "guest-connect" else 4)
            if command == "guest-connect":
                self.assertEqual(calls.count("guest-status"), 2)
                return {**self.ready, "transportReady": False}
            if command == "guest-install":
                node = self.session / "incoming" / args["fileName"]
                self.assertRegex(node.name, r"^[a-f0-9-]{36}\.bin$")
                self.assertEqual(node.stat().st_mode & 0o777, 0o600)
                self.assertEqual(node.read_bytes(), self.source.read_bytes())
                active = self._operation("install", guestInstallerAccepted=True,
                                         sourcePackageID=self.target_id, sourcePackageSHA256=args["sha256"],
                                         packageID=self.device_id)
            if command == "guest-select":
                self.assertEqual(args["identifier"], self.device_id)
                active = self._operation("watchface-select", guestSelectionVerified=True,
                                         targetInventory={"id": self.device_id, "current": True})
            if command == "guest-operation":
                return active
            return {"operationID": self.operation}

        with patch.object(self.client, "request", side_effect=request), \
             patch("atlas_sim.packages.inspect", return_value={"metadata": {"faceID": self.target_id}}):
            result = packages.install(self.env, self.client, self.source, select=True)
        self.assertTrue(result["selected"])
        self.assertEqual(calls, ["status", "guest-status", "status", "guest-status", "status", "guest-connect",
                                 "guest-status", "status", "guest-install", "guest-operation",
                                 "guest-select", "guest-operation"])
        self.assertEqual(list((self.session / "incoming").iterdir()), [])

    def test_select_refuses_unbound_source_or_invalid_device_id(self):
        digest = hashlib.sha256(self.source.read_bytes()).hexdigest()
        evidence = {"sourcePackageID": self.target_id, "sourcePackageSHA256": digest, "packageID": self.device_id}
        for bad in ({"sourcePackageID": self.device_id}, {"sourcePackageSHA256": "0" * 64}, {"packageID": "bad"}):
            receipt = self._operation("install", guestInstallerAccepted=True, **{**evidence, **bad})
            with self.subTest(bad=bad), patch.object(self.client, "request",
                    side_effect=[*self._connected(), {"operationID": self.operation}, receipt]) as request, \
                 patch("atlas_sim.packages.inspect", return_value={"metadata": {"faceID": self.target_id}}):
                with self.assertRaisesRegex(AtlasError, "does not bind staged bytes"):
                    packages.install(self.env, self.client, self.source, select=True)
                self.assertNotIn("guest-select", [call.args[0] for call in request.call_args_list])

    def test_unknown_outcome_is_never_retried_and_retains_incoming(self):
        outcomes = (
            AtlasError("timeout", "transport deadline", requestMayHaveBeenSent=True),
            {},
            {"operationID": self.operation},
        )
        for accepted in outcomes:
            with self.subTest(accepted=accepted), patch.object(self.client, "request",
                    side_effect=[*self._connected(), accepted, AtlasError("guest_protocol", "readback unavailable")]) as request:
                with self.assertRaises(AtlasError) as caught:
                    packages.install(self.env, self.client, self.source)
                error = caught.exception
                self.assertEqual(error.exit_code, 4)
                self.assertEqual(error.details["status"], "unknown_outcome")
                self.assertTrue(Path(error.details["incoming"]).is_file())
                actions = [call.args[0] for call in request.call_args_list]
                self.assertEqual(actions.count("guest-install"), 1)

    def test_install_recovers_lost_acceptance_and_transient_receipt_by_operation_id(self):
        digest = hashlib.sha256(self.source.read_bytes()).hexdigest()
        device_digest = "a" * 64
        terminal = self._operation("install", guestInstallerAccepted=True, packageSHA256=device_digest)
        request_id = None
        polls = 0

        def reply(command, arguments=None, **_kwargs):
            nonlocal request_id, polls
            if command == "status":
                return self.host
            if command == "guest-status":
                if request_id is None:
                    return self.ready
                return {**self.ready, "operation": {"kind": "install", "operationID": self.operation,
                                                    "packageSHA256": device_digest, "requestID": request_id}}
            if command == "guest-install":
                request_id = Path(arguments["fileName"]).stem
                raise AtlasError("guest_outcome_unknown", "lost acknowledgement")
            self.assertEqual(arguments["operationID"], self.operation)
            polls += 1
            if polls == 1:
                raise AtlasError("bridge_closed", "lost poll reply")
            return {**terminal, "receipt": {**terminal["receipt"], "requestID": request_id}}

        with patch.object(self.client, "request", side_effect=reply) as request:
            result = packages.install(self.env, self.client, self.source)
        self.assertEqual(result["recovery"], {"source": "guest-operation", "submission_acknowledged": False})
        self.assertEqual(result["operationID"], self.operation)
        self.assertEqual(result["sha256"], digest)
        self.assertEqual(result["packageSHA256"], device_digest)
        actions = [call.args[0] for call in request.call_args_list]
        self.assertEqual(actions.count("guest-install"), 1)
        self.assertEqual(actions.count("guest-operation"), 2)
        self.assertEqual(list((self.session / "incoming").iterdir()), [])

    def test_concurrent_legacy_installs_of_same_bytes_do_not_adopt_the_other_operation(self):
        digest = hashlib.sha256(self.source.read_bytes()).hexdigest()
        terminal = self._operation("install", guestInstallerAccepted=True, sourcePackageID=self.target_id,
                                   packageID=self.device_id, packageSHA256=digest)
        reported = {**self.ready, "operation": {"kind": "install", "operationID": self.operation, "packageSHA256": digest}}
        barrier = threading.Barrier(2)
        calls = {True: [], False: []}
        staged_names = {}

        def install(lose_reply):
            client = Client(self.session)

            def reply(command, arguments=None, **_kwargs):
                calls[lose_reply].append(command)
                if command == "status":
                    return self.host
                if command == "guest-status":
                    return reported if "guest-install" in calls[lose_reply] else self.ready
                if command == "guest-install":
                    staged_names[lose_reply] = arguments["fileName"]
                    barrier.wait(3)
                    if lose_reply:
                        raise AtlasError("bridge_closed", "lost reply", requestMayHaveBeenSent=True)
                    return {"operationID": self.operation}
                self.assertEqual(command, "guest-operation")
                return terminal

            with patch.object(client, "request", side_effect=reply):
                return packages.install(self.env, client, self.source, select=lose_reply)

        with patch.object(packages, "inspect", return_value={"metadata": {"faceID": self.target_id}}), ThreadPoolExecutor(2) as pool:
            winner, loser = pool.submit(install, False), pool.submit(install, True)
            self.assertEqual(winner.result(5)["operationID"], self.operation)
            with self.assertRaises(AtlasError) as caught:
                loser.result(5)
        self.assertNotEqual(staged_names[False], staged_names[True])
        self.assertEqual(caught.exception.code, "guest_outcome_unknown")
        self.assertIsNone(caught.exception.details["operationID"])
        self.assertEqual(caught.exception.details["requestID"], Path(staged_names[True]).stem)
        self.assertTrue(Path(caught.exception.details["incoming"]).is_file())
        self.assertNotIn("guest-select", calls[True])

    def test_install_rejects_wrong_source_digest_after_poll_retries_without_select(self):
        terminal = self._operation("install", guestInstallerAccepted=True, packageID=self.device_id,
                                   sourcePackageID=self.target_id, sourcePackageSHA256="0" * 64)
        for select in (False, True):
            replies = [*self._connected(), {"operationID": self.operation}, AtlasError("bridge_closed", "poll reply lost"), terminal]
            with self.subTest(select=select), patch.object(self.client, "request", side_effect=replies) as request, \
                 patch.object(packages, "inspect", return_value={"metadata": {"faceID": self.target_id}}):
                with self.assertRaises(AtlasError) as caught:
                    packages.install(self.env, self.client, self.source, select=select)
            self.assertEqual(caught.exception.code, "guest_outcome_unknown")
            self.assertEqual(caught.exception.details["operationID"], self.operation)
            self.assertIn("sourcePackageSHA256", str(caught.exception))
            self.assertNotIn("guest-select", [call.args[0] for call in request.call_args_list])

    def test_lost_acceptance_polls_running_operation_until_only_terminal_echoes_request(self):
        digest = hashlib.sha256(self.source.read_bytes()).hexdigest()
        operation = {"kind": "install", "operationID": self.operation, "packageSHA256": "a" * 64}
        for source_digest in (digest, "b" * 64):
            request_id = None
            polls = 0

            def reply(command, arguments=None, **_kwargs):
                nonlocal request_id, polls
                if command == "status":
                    return self.host
                if command == "guest-status":
                    return self.ready if request_id is None else {**self.ready, "operation": operation}
                if command == "guest-install":
                    request_id = Path(arguments["fileName"]).stem
                    return {}
                self.assertEqual(command, "guest-operation")
                self.assertEqual(arguments["operationID"], self.operation)
                polls += 1
                if polls <= 2:
                    return {**operation, "state": "running", "receipt": None}
                return self._operation("install", guestInstallerAccepted=True, requestID=request_id,
                                       sourcePackageSHA256=source_digest, packageSHA256=operation["packageSHA256"])

            with self.subTest(source_digest=source_digest), patch.object(self.client, "request", side_effect=reply) as request, \
                 patch("atlas_sim.time.sleep"):
                if source_digest == digest:
                    result = packages.install(self.env, self.client, self.source)
                    self.assertEqual(result["operationID"], self.operation)
                    self.assertEqual(result["packageSHA256"], operation["packageSHA256"])
                else:
                    with self.assertRaises(AtlasError) as caught:
                        packages.install(self.env, self.client, self.source)
                    self.assertEqual(caught.exception.code, "guest_outcome_unknown")
                    self.assertIn("sourcePackageSHA256", caught.exception.details["recovery_error"])
            calls = [call.args[0] for call in request.call_args_list]
            self.assertEqual(calls.count("guest-operation"), 3)
            self.assertEqual(calls.count("guest-install"), 1)

    def test_uncorrelated_running_operation_expires_at_the_original_deadline(self):
        operation = {"kind": "install", "operationID": self.operation, "state": "running", "receipt": None}
        calls = []
        elapsed = 0

        def pause(seconds):
            nonlocal elapsed
            elapsed += seconds

        def reply(command, arguments=None, **_kwargs):
            calls.append(command)
            if command == "status":
                return self.host
            if command == "guest-status":
                return {**self.ready, "operation": operation} if "guest-install" in calls else self.ready
            if command == "guest-install":
                return {}
            self.assertEqual(command, "guest-operation")
            self.assertEqual(arguments["operationID"], self.operation)
            return operation

        with patch.object(self.client, "request", side_effect=reply), patch("atlas_sim.time.sleep", side_effect=pause), \
             patch("atlas_sim.time.monotonic", side_effect=lambda: elapsed):
            with self.assertRaises(AtlasError) as caught:
                packages.install(self.env, self.client, self.source, timeout=2)
        self.assertEqual(caught.exception.code, "guest_outcome_unknown")
        self.assertIsNone(caught.exception.details["operationID"])
        self.assertEqual(elapsed, 2)
        self.assertGreater(calls.count("guest-operation"), 1)
        self.assertEqual(calls.count("guest-install"), 1)

    def test_inventory_after_lost_install_records_matching_version_without_claiming_success(self):
        self.source = self.source.with_suffix(".rpk")
        self.source.write_bytes(b"rpk fixture")
        entry = {"id": "test.quickapp", "version": 8, "fingerprint": "abcd"}
        inventory = self._operation("inventory", guestInventoryVerified=True, readOnly=True, inventoryKind="quickapp",
                                    inventory=[entry, {**entry, "version": 7}])
        replies = [*self._connected(), AtlasError("guest_outcome_unknown", "lost acknowledgement"),
                   *([self.host, self.ready] * 3), {"operationID": self.operation}, inventory]
        with patch.object(self.client, "request", side_effect=replies) as request, \
             patch.object(packages, "inspect", return_value={"format": "rpk", "metadata": {"packageName": entry["id"], "versionCode": 8}}):
            with self.assertRaises(AtlasError) as caught:
                packages.install(self.env, self.client, self.source)
        self.assertEqual(caught.exception.code, "guest_outcome_unknown")
        self.assertEqual(caught.exception.details["inventory_evidence"]["matchingEntries"], [entry])
        self.assertTrue(Path(caught.exception.details["incoming"]).exists())
        self.assertEqual([call.args[0] for call in request.call_args_list].count("guest-install"), 1)

    def test_inventory_failures_keep_original_install_outcome_and_operation_id(self):
        failed = {"kind": "inventory", "operationID": self.operation, "state": "failed", "receipt": {
            "backendKind": "guest", "operationID": self.operation, "state": "failed", "error": "inventory rejected"}}
        for reply, code in ((failed, "guest_operation_failed"), (AtlasError("bridge_closed", "inventory poll lost"), "guest_outcome_unknown")):
            replies = [*self._connected(), AtlasError("guest_outcome_unknown", "original install reply lost"),
                       *([self.host, self.ready] * 3), {"operationID": self.operation}, reply]
            with self.subTest(code=code), patch.object(self.client, "request", side_effect=replies), \
                 patch.object(packages, "inspect", return_value={"metadata": {"faceID": self.target_id}}):
                with self.assertRaisesRegex(AtlasError, "original install reply lost") as caught:
                    packages.install(self.env, self.client, self.source)
            error = caught.exception
            self.assertEqual(error.code, "guest_outcome_unknown")
            self.assertIsNone(error.details["operationID"])
            staged = Path(error.details["incoming"])
            self.assertEqual(error.details["sha256"], hashlib.sha256(staged.read_bytes()).hexdigest())
            evidence = error.details["inventory_evidence"]
            self.assertEqual(evidence["operationID"], self.operation)
            self.assertEqual(evidence["error"]["code"], code)
            self.assertEqual(evidence["receipt"], failed["receipt"] if code == "guest_operation_failed" else None)

    def test_recovery_does_not_use_preexisting_operation_for_the_same_bytes(self):
        digest = hashlib.sha256(self.source.read_bytes()).hexdigest()
        old_peer = {**self.ready, "operation": {"kind": "install", "operationID": self.operation, "packageSHA256": digest}}
        replies = [self.host, old_peer, self.host, {}, *([self.host, old_peer] * 3)]
        with patch.object(self.client, "request", side_effect=replies) as request:
            with self.assertRaises(AtlasError) as caught:
                packages.install(self.env, self.client, self.source)
        self.assertEqual(caught.exception.code, "guest_outcome_unknown")
        self.assertIsNone(caught.exception.details["operationID"])
        self.assertEqual([call.args[0] for call in request.call_args_list],
                         ["status", "guest-status", "status", "guest-install", *(["status", "guest-status"] * 3)])

    def test_immediate_install_waits_for_control_hci_and_authenticated_transport(self):
        ready = {**self.ready, "profileID": "exact", "generation": 4}
        host = {**self.host, "profileID": "exact", "guestConnectSupported": True, "adapterState": "running"}
        idle = {**ready, "generation": 3, "authPhase": "idle", "authenticated": False, "transportReady": False}
        replies = [AtlasError("bridge_io", "socket missing"), {**host, "adapterState": "starting"}, host,
                   AtlasError("guest_transport", "peer socket missing"), host, idle, host,
                   {**idle, "connectAvailable": True}, host, {**idle, "authPhase": "connecting"}, ready, host,
                   {"operationID": self.operation}, self._operation("install", guestInstallerAccepted=True)]
        with patch.object(self.client, "request", side_effect=replies) as request, patch("atlas_sim.time.sleep"):
            result = packages.install(self.env, self.client, self.source)
        self.assertEqual(result["status"], "completed")
        install = next(call for call in request.call_args_list if call.args[0] == "guest-install")
        self.assertEqual(install.args[1]["expected_generation"], 4)

    def test_connect_retries_only_when_first_request_is_definitely_unsent(self):
        idle = {**self.ready, "authenticated": False, "transportReady": False, "authPhase": "idle", "connectAvailable": True}
        for sent in (False, True):
            failed = AtlasError("bridge_io", "temporary transport fault", requestMayHaveBeenSent=sent)
            if sent:
                replies = [self.host, idle, self.host, failed, idle, self.ready, self.host, self.ready]
            else:
                replies = [self.host, idle, self.host, failed, self.host, idle, self.host, self.ready, self.host, self.ready]
            with self.subTest(sent=sent), patch.object(self.client, "request", side_effect=replies) as request, \
                 patch("atlas_sim.time.sleep"):
                state = packages.connect(self.client)
            self.assertIs(state["authenticated"], True)
            self.assertEqual([call.args[0] for call in request.call_args_list].count("guest-connect"), 1 if sent else 2)

    def test_pairing_confirmation_keeps_verified_host_generation_through_cli_and_runtime(self):
        hardware = self.env.module("hardware_inputs")
        pending = {**self.ready, "authenticated": False, "transportReady": False,
                   "authPhase": "awaiting_guest_confirmation", "guestConfirmationPending": True}
        sim = MagicMock(env=self.env)
        sim.resolve_session.return_value = {"borrowed": True}
        sim.client_for.return_value = self.client
        args = cli.parser().parse_args(["pkg", "connect", "--confirm", "20", "30"])
        for already_restarted in (True, False):
            executor = hardware.TouchBatchExecutor()
            executor.new_generation(self.host["generation"] + 1)
            send = MagicMock()
            calls = []

            def reply(command, arguments=None, **_kwargs):
                calls.append(command)
                if command == "guest-status":
                    return pending
                if command == "status":
                    if calls.count("status") == 3 and already_restarted:
                        return {**self.host, "generation": executor.generation}
                    return self.host
                self.assertEqual(command, "input")
                self.assertEqual(arguments["batch"]["generation"], self.host["generation"])
                try:
                    return executor.execute(arguments["batch"], geometry=self.client.geometry, send=send)
                except hardware.HardwareInputError as error:
                    raise AtlasError(error.code, str(error)) from error

            with self.subTest(already_restarted=already_restarted), patch.object(self.client, "request", side_effect=reply), \
                 patch("atlas_sim.time.sleep"):
                with self.assertRaises(AtlasError) as caught:
                    cli.run(sim, args)
            self.assertEqual(caught.exception.code, "stale_generation")
            self.assertEqual(calls.count("input"), 0 if already_restarted else 1)
            send.assert_not_called()

    def test_sdk_connect_accepts_legacy_no_argument_pairing_confirmation(self):
        pending = {**self.ready, "authenticated": False, "transportReady": False,
                   "authPhase": "awaiting_guest_confirmation", "guestConfirmationPending": True}
        calls = []
        replies = [self.host, pending, pending, self.host, pending, self.ready, self.host, self.ready]
        with patch.object(self.client, "request", side_effect=replies), patch("atlas_sim.time.sleep"):
            result = packages.connect(self.client, confirm=lambda: calls.append("confirmed"))
        self.assertEqual(calls, ["confirmed"])
        self.assertEqual(result, self.ready)

    def test_sdk_pairing_does_not_retry_a_callback_that_raises_type_error(self):
        pending = {**self.ready, "authenticated": False, "transportReady": False,
                   "authPhase": "awaiting_guest_confirmation", "guestConfirmationPending": True}
        calls = []

        def confirm(generation):
            calls.append(generation)
            raise TypeError("error in callback body")

        with patch.object(self.client, "request", side_effect=[self.host, pending, pending, self.host]), \
             patch("atlas_sim.time.sleep"):
            with self.assertRaisesRegex(TypeError, "error in callback body"):
                packages.connect(self.client, confirm=confirm)
        self.assertEqual(calls, [self.host["generation"]])

    def test_install_acceptance_is_boolean_verified_not_just_completed(self):
        responses = [*self._connected(), {"operationID": self.operation}, self._operation("install", guestInstallerAccepted=1)]
        with patch.object(self.client, "request", side_effect=responses):
            with self.assertRaisesRegex(AtlasError, "acceptance is unverified"):
                packages.install(self.env, self.client, self.source)

    def test_already_connecting_waits_without_submitting_another_connect(self):
        connecting = {**self.ready, "authenticated": False, "authPhase": "connecting"}
        responses = [self.host, connecting, self.ready, self.host, {"operationID": self.operation},
                     self._operation("install", guestInstallerAccepted=True)]
        with patch.object(self.client, "request", side_effect=responses) as request:
            result = packages.install(self.env, self.client, self.source)
        self.assertEqual(result["status"], "completed")
        self.assertNotIn("guest-connect", [item.args[0] for item in request.call_args_list])

    def test_restart_during_authentication_refuses_to_send_install(self):
        responses = [self.host, self.ready, {**self.host, "generation": 82}]
        with patch.object(self.client, "request", side_effect=responses) as request:
            with self.assertRaisesRegex(AtlasError, "restarted"):
                packages.install(self.env, self.client, self.source)
        self.assertEqual([item.args[0] for item in request.call_args_list], ["status", "guest-status", "status"])

    def test_current_must_match_target(self):
        responses = [*self._connected(), {"operationID": self.operation}, self._operation(
            "watchface-select", guestSelectionVerified=True, targetInventory={"id": "987654321", "current": True})]
        with patch.object(self.client, "request", side_effect=responses):
            with self.assertRaisesRegex(AtlasError, "target watchface"):
                packages.select(self.client, self.target_id)

    def test_quickapp_removal_uses_verified_inventory_fingerprint(self):
        entry = {"id": "atlas.sample", "fingerprint": "abcd"}
        responses = [*self._connected(), {"operationID": self.operation}, self._operation("inventory",
            guestInventoryVerified=True, readOnly=True, inventoryKind="quickapp", inventory=[entry]),
            *self._connected(), {"operationID": self.operation}, self._operation("quickapp-uninstall",
                guestUninstallVerified=True, packageID=entry["id"], afterInventory=[])]
        with patch.object(self.client, "request", side_effect=responses) as request:
            result = packages.uninstall(self.client, entry["id"])
        self.assertEqual(result["status"], "completed")
        self.assertEqual(request.call_args_list[-2].args[1]["fingerprint"], entry["fingerprint"])


class InputTests(unittest.TestCase):
    def test_long_drag_has_one_contact_and_one_final_release(self):
        client = MagicMock(geometry=(336, 480))
        events = []

        def request(cmd, args=None, timeout=None):
            if cmd == "status":
                return {"generation": 10, "hostProcessRunning": True}
            events.append(args)
            return {"accepted": True}

        client.request.side_effect = request
        with patch("atlas_sim.gestures.time.sleep"):
            result = gestures.drag(client, 0, 0, 100, 100, pct=True, ms=3500)
        self.assertTrue(result["completed"])
        self.assertEqual(events[0], {"x": 0, "y": 0, "down": True})
        self.assertEqual(events[-1], {"x": 335, "y": 479, "down": False})
        self.assertTrue(all(event["down"] for event in events[:-1]))
        self.assertGreater(len({(event["x"], event["y"]) for event in events}), 10)
        # A Runtime single-point down=True on an already held contact is a move.
        states = [False, *(event["down"] for event in events)]
        edges = [(a, b) for a, b in zip(states, states[1:]) if a != b]
        self.assertEqual(edges, [(False, True), (True, False)])

    def test_long_drag_releases_once_after_a_move_error(self):
        client = MagicMock(geometry=(336, 480))
        events = []

        def request(cmd, args=None, timeout=None):
            if cmd == "status":
                return {"generation": 10, "hostProcessRunning": True}
            events.append(args)
            if len(events) == 2:
                raise AtlasError("move_failed", "Move failed")
            return {"accepted": True}

        client.request.side_effect = request
        with patch("atlas_sim.gestures.time.sleep"), self.assertRaisesRegex(AtlasError, "Move failed"):
            gestures.drag(client, 0, 0, 300, 300, ms=3500)
        self.assertEqual([event["down"] for event in events], [True, True, False])

    def test_long_press_releases_when_hold_interrupted(self):
        client = MagicMock(geometry=(192, 490))
        state = {"generation": 12, "hostProcessRunning": True}
        client.request.side_effect = [state, {"accepted": True}, state, {"accepted": True}]
        with patch("atlas_sim.gestures.time.sleep", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                gestures.long_press(client, 10, 10, ms=1600)
        self.assertEqual(client.request.call_args.args[1], {"x": 10, "y": 10, "down": False})

    def test_negative_batch_receipt_is_not_success(self):
        client = MagicMock(geometry=(192, 490))
        client.request.side_effect = [{"generation": 12, "hostProcessRunning": True},
                                      {"completed": True, "releaseAccepted": False}]
        with self.assertRaises(AtlasError):
            gestures.tap(client, 0, 0)


class SnapshotParamsTests(unittest.TestCase):
    def test_snapshot_and_instance_parameters_use_exact_arguments(self):
        with fixture() as directory:
            sim = simulator_at(Path(directory).resolve())
            item = sim.registry.create("band", "profile")
            with patch("atlas_sim.env.Environment.call", return_value={"ok": True}) as call:
                snapshots.snapshot(sim, "save", "band", "saved", force=True, timeout=360)
                self.assertEqual(call.call_args.args, ("instance-snapshot-save", "--instance-id", item["uuid"],
                                                       "--name", "saved", "--force"))
                self.assertGreater(call.call_args.kwargs["timeout"], 359)
                snapshots.snapshot(sim, "restore", "band", "saved", timeout=420)
                self.assertGreater(call.call_args.kwargs["timeout"], 419)
                parsed = cli.parser().parse_args(["snapshot", "restore", "band", "name", "--timeout", "600"])
                self.assertEqual(parsed.timeout, 600)
                params.parameters(sim, "band", key="boot.skipOOBE", value=False)
                self.assertEqual(json.loads(call.call_args.args[-1]), {"boot.skipOOBE": False})


class MatrixMcpTests(unittest.TestCase):
    def test_matrix_finishes_other_devices_and_reports_required_failure(self):
        with fixture() as directory:
            root = Path(directory).resolve()
            sim = simulator_at(root)
            rows = [{"model": model, "profile": "miwear.watch." + model + "cn@1.0.0@0123456789ab",
                     "firmware": firmware, "ap_sha256": digest, "build_id": build,
                     "steps": [{"action": "pkg_install", "file": "manager.bin", "expected_sha256": "a" * 64}]}
                    for model, (firmware, digest, build, _) in matrix.TARGETS.items()]
            sim.env.library.mkdir(mode=0o700)
            cleaned = []

            def up(instance_id, **_):
                self.assertFalse(sim.registry.read()["sessions"])
                self.assertFalse(any((sim.env.library / "instances" / row).exists() for row in cleaned))
                row = sim.registry.instance(instance_id)
                self.assertEqual(instance_id, row["uuid"])
                name = row["alias"]
                data = sim.env.library / "instances" / row["uuid"]
                data.mkdir(mode=0o700, parents=True)
                (data / "working-copy.bin").write_bytes(b"owned by matrix")
                item = {"alias": name, "phase": "running", "profile": row["profile"], "session": str(root / name),
                        "id": str(uuid.uuid4()), "instance_id": row["uuid"]}
                sim.registry.save_session(item)
                return {"status": "started", "session": item}

            def do_action(_sim, item, *_args):
                if item["alias"].endswith("-n66"):
                    raise AtlasError("timeout", "Timed out", exit_code=3)
                return {"status": "completed", "sha256": "a" * 64}

            def cleanup(_sim, original, *_args):
                item = sim.registry.session(original["id"])
                self.assertEqual(item["session"], original["session"])
                cleaned.append(item["instance_id"])
                sim.registry.remove_session(item)
                return {"committed": True}

            sim.up = up
            with patch("atlas_sim.matrix.preflight", return_value={"devices": rows, "resolved_profiles": []}), \
                 patch("atlas_sim.matrix._warm_storage"), \
                 patch("atlas_sim.matrix.shutil.disk_usage", return_value=MagicMock(free=8 << 30)), \
                 patch("atlas_sim.matrix._control", return_value={"hostProcessRunning": True}), \
                 patch.object(sim, "client_for"), patch("atlas_sim.vision.wait_frame", return_value={"status": "non_black"}), \
                 patch("atlas_sim.matrix._action", side_effect=do_action), patch("atlas_sim.matrix._cleanup", side_effect=cleanup):
                result = matrix.run(sim, root / "recipe", root / "out", jobs=1)
            self.assertFalse(result["ok"])
            self.assertEqual(len(cleaned), 5, result["devices"])
            self.assertEqual(len({row["instance_id"] for row in result["devices"]}), 5)
            self.assertTrue(all(row["reclaimed"] and row["diskVerified"] for row in result["devices"]))
            self.assertFalse(sim.registry.read()["instances"])
            self.assertEqual([row["model"] for row in result["devices"] if not row["ok"]], ["n66"])
            for row in result["devices"]:
                install = next(step for step in row["steps"] if step["step"] == "pkg_install")
                self.assertTrue(install["required"])
                self.assertEqual(row.get("manager_sha256"), "a" * 64 if row["ok"] else None)
            self.assertTrue((root / "out/report.md").is_file())
            self.assertTrue((root / "out/summary.json").is_file())

    def test_failed_preflight_creates_reports_without_launch(self):
        with fixture() as directory:
            root = Path(directory).resolve()
            sim = simulator_at(root)
            with patch.object(sim, "up") as up:
                result = matrix.run(sim, root / "absent.json", root / "out")
            up.assert_not_called()
            self.assertEqual(result["status"], "preflight_failed")
            self.assertTrue((root / "out/summary.json").exists())

    def test_matrix_stops_if_previous_row_did_not_reclaim_its_working_copy(self):
        with fixture() as directory:
            root = Path(directory).resolve()
            sim = simulator_at(root)
            rows = [{"model": model} for model in matrix.GEOMETRY]
            with patch.object(matrix, "preflight", return_value={"devices": rows, "resolved_profiles": []}), \
                 patch.object(matrix, "_warm_storage"), patch.object(matrix, "_disk_space"), \
                 patch.object(matrix, "_row", return_value={"model": "p67", "ok": False, "reclaimed": False,
                              "diskVerified": True, "steps": [{"step": "reclaim_instance", "ok": False}]}) as run_row:
                result = matrix.run(sim, root / "recipe", root / "out", jobs=1)
            run_row.assert_called_once()
            self.assertFalse(result["ok"])
            self.assertEqual([row["error"]["code"] for row in result["devices"][1:]], ["matrix_blocked"] * 4)
            with self.assertRaisesRegex(AtlasError, "--jobs 1"):
                matrix.run(sim, root / "recipe", root / "other", jobs=2)

    def test_matrix_preflights_exact_ap_before_work_or_storage_warmup(self):
        for argv in (["matrix", "run", "recipe.json", "-o", "out"], ["matrix", "recipe.json", "-o", "out"]):
            parsed = cli.parser().parse_args(cli._global_options(argv))
            self.assertEqual((parsed.command, parsed.action, parsed.recipe), ("matrix", "run", "recipe.json"))
            self.assertEqual(parsed.jobs, 1)
        with fixture() as directory:
            root = Path(directory).resolve()
            sim = simulator_at(root)
            self.assertFalse(sim.env.library.exists())
            targets = {}
            rows = []
            package = root / "manager.bin"
            package.write_bytes(b"manager")
            package_digest = hashlib.sha256(package.read_bytes()).hexdigest()
            ap_images = {}
            for model, (firmware, _, build, face) in matrix.TARGETS.items():
                ap = root / (model + ".ap")
                ap.write_bytes(model.encode())
                digest = hashlib.sha256(model.encode()).hexdigest()
                targets[model] = firmware, digest, build, face
                config = root / (model + "-profile.json")
                manifest = root / (model + "-manifest.json")
                write_json(config, dict(model_id=model, firmware=firmware, ap_sha256=digest, build_id=build, face_id=face))
                write_json(manifest, {"target": model, "faceId": face,
                    "profile_sha256": hashlib.sha256(config.read_bytes()).hexdigest(),
                    "artifacts": {"manager": {"sha256": package_digest, "bytes": 7}}})
                profile = f"miwear.watch.{model}cn@{firmware}@0123456789ab"
                rows.append(dict(model=model, profile=profile, firmware=firmware, ap_sha256=digest, build_id=build,
                                 host_profile=config.name, host_manifest=manifest.name,
                                 steps=[{"action": "pkg_install", "file": package.name}]))
                ap_images[profile] = ap
            recipe = root / "recipe.json"
            write_json(recipe, {"version": 2, "devices": rows})
            catalog, storage, bundled = MagicMock(), MagicMock(), MagicMock()
            catalog.FirmwareCatalog.return_value = catalog
            catalog.imported_id.return_value = True

            def resolve(profile):
                model = profile.removeprefix("miwear.watch.")[:3]
                firmware, digest, _, _ = targets[model]
                width, height = matrix.GEOMETRY[model]
                return {"profileID": profile, "item": {"model": f"miwear.watch.{model}", "width": width, "height": height},
                        "recipe": {"model": f"miwear.watch.{model}", "version": firmware, "ap": {"sha256": digest}},
                        "assets": {"ap": {"path": str(ap_images[profile]), "sha256": digest}}}

            def inspect(_env, _file, profile):
                model = profile.removeprefix("miwear.watch.")[:3]
                return {"format": "watchface_bin_candidate", "metadata": {"faceID": targets[model][3]},
                        "bytes": 7, "sha256": package_digest}

            catalog.resolve_generic.side_effect = resolve
            bundled._manifest.return_value = {"manifest": {"entrypoints": {"qemu": "qemu"}},
                                              "files": {"qemu": {"sha256": "x"}}}
            storage.clonefile_supported.return_value = True
            profile_caps = {"profiles": {row["profile"]: {"apSHA256": row["ap_sha256"]} for row in rows}}
            storage.checked_capabilities.return_value = {"nandPersistence": {"enabled": True},
                                                         "norPersistence": profile_caps, "virtualPeer": profile_caps}
            storage._firmware.return_value = MagicMock(images=[("data", 96), ("spare", 8), ("duplicate", 8)])
            storage.erased_template.side_effect = lambda library, size: (library / ".storage/erased" / str(size)).touch()
            modules = {"firmware_catalog": catalog, "instance_storage": storage,
                       "bundled_runtime": bundled, "minative": MagicMock()}

            rejected_profile = None

            def firmware(action, *, profiles):
                self.assertEqual(action, "capabilities")
                self.assertEqual(profiles, tuple(ap_images))
                reports = {}
                for profile in profiles:
                    digest = hashlib.sha256(ap_images[profile].read_bytes()).hexdigest()
                    expected = profile_caps["profiles"][profile]["apSHA256"]
                    available = {"available": True, "source": "manifest"}
                    if profile == rejected_profile:
                        available = {"available": False, "code": "qemu_sha256_mismatch", "reason": "loaded core differs from manifest"}
                    reports[profile] = {"profileID": profile, "apSHA256": {"actualSHA256": digest, "matches": digest == expected},
                                        "virtualPeer": available, "norPersistence": available}
                return {"runtime": {"ready": True}, "firmware_capabilities": reports}

            def worker(_sim, config, row, output, run_id, *, directory_fd):
                self.assertTrue((sim.env.library / "instances").is_dir())
                self.assertEqual({p.name for p in (sim.env.library / ".storage/erased").iterdir()}, {"8", "96"})
                self.assertEqual(row["steps"][0]["expected_sha256"], package_digest)
                return {"model": row["model"], "ok": True, "reclaimed": True, "diskVerified": True,
                        "steps": [{"step": "mock", "ok": True}]}

            with patch.object(sim, "firmware", side_effect=firmware), \
                 patch.object(Environment, "doctor", return_value={"checks": {"engine": True, "library": False}}), \
                 patch.object(Environment, "module", side_effect=modules.__getitem__), \
                 patch.dict(matrix.TARGETS, targets), patch.object(packages, "inspect", side_effect=inspect), \
                 patch("atlas_sim.matrix.shutil.disk_usage", return_value=MagicMock(free=8 << 30)), \
                 patch("atlas_sim.matrix._row", side_effect=worker) as workers:
                preflight = matrix.run(sim, recipe, root / "preflight", preflight_only=True)
                self.assertEqual(preflight["status"], "preflight_passed")
                self.assertEqual(preflight["engine"], str(sim.env.engine))
                self.assertEqual(preflight["engine_source"], sim.env.engine_source)
                self.assertIn("`virtualPeer` 可用", (root / "preflight/report.md").read_text())
                workers.assert_not_called()
                storage.erased_template.assert_not_called()
                rejected_profile = rows[1]["profile"]
                rejected = matrix.run(sim, recipe, root / "rejected-core")
                self.assertEqual(rejected["preflight"]["failures"][0]["code"], "qemu_sha256_mismatch")
                self.assertEqual(rejected["engine"], preflight["engine"])
                self.assertEqual(rejected["engine_source"], preflight["engine_source"])
                diagnostic = rejected["firmware_capabilities"][rejected_profile]
                self.assertEqual(diagnostic["apSHA256"]["actualSHA256"], rows[1]["ap_sha256"])
                for name in ("virtualPeer", "norPersistence"):
                    self.assertEqual(diagnostic[name]["code"], "qemu_sha256_mismatch")
                    self.assertIn(f"`{name}` qemu_sha256_mismatch", (root / "rejected-core/report.md").read_text())
                self.assertEqual(json.loads((root / "rejected-core/summary.json").read_text()), rejected)
                workers.assert_not_called()
                storage.erased_template.assert_not_called()
                rejected_profile = None
                rows[0]["steps"][0]["required"] = False
                write_json(recipe, {"version": 2, "devices": rows})
                optional = matrix.run(sim, recipe, root / "rejected-optional")
                self.assertIn("manager installation must be required", optional["preflight"]["failures"][0]["message"])
                workers.assert_not_called()
                del rows[0]["steps"][0]["required"]
                write_json(recipe, {"version": 2, "devices": rows})
                ap_images[rows[1]["profile"]].write_bytes(b"o67")
                rejected = matrix.run(sim, recipe, root / "rejected")
                self.assertEqual(rejected["preflight"]["failures"][0]["code"], "profile_mismatch")
                workers.assert_not_called()
                ap_images[rows[1]["profile"]].write_bytes(b"n67")
                result = matrix.run(sim, recipe, root / "out", jobs=1)
            self.assertTrue(result["ok"], result)
            self.assertEqual(result["firmware_capabilities"], preflight["firmware_capabilities"])
            self.assertEqual(workers.call_count, 5)
            self.assertEqual(storage.erased_template.call_count, 2)

    def test_matrix_install_passes_preflight_digest_and_rejects_receipt_for_different_bytes(self):
        sim = MagicMock()
        spec = {"action": "pkg_install", "file": "manager.bin", "expected_sha256": "a" * 64}
        with patch.object(packages, "install", return_value={"status": "completed", "sha256": "b" * 64}) as install:
            with self.assertRaises(AtlasError) as caught:
                matrix._action(sim, "instance", spec, 10, None)
        self.assertEqual(caught.exception.code, "install_unverified")
        install.assert_called_once_with(sim.env, sim.client_for.return_value, "manager.bin", timeout=10,
                                        expected_sha256="a" * 64)

    def test_manager_failure_cannot_pass_row_even_with_optional_flag(self):
        with fixture() as directory:
            identifier = str(uuid.uuid4())
            sim = MagicMock()
            sim.env.library = Path(directory)
            sim.instances.create.return_value = {"uuid": identifier}
            original = {"id": str(uuid.uuid4()), "instance_id": identifier, "session": str(Path(directory) / "session")}
            sim.up.return_value = {"session": original}
            sessions = {"original": original}
            sim.registry.read.return_value = {"sessions": sessions}
            sim.delete_instance.return_value = {"status": "deleted", "instance_id": identifier}
            device = {"model": "p67", "profile": "mock-p67", "firmware": "3.101.043",
                      "ap_sha256": "a" * 64, "build_id": 5, "steps": [
                          {"action": "pkg_install", "file": "manager.bin", "expected_sha256": "b" * 64,
                           "required": False}]}
            with patch.object(matrix, "_disk_space", return_value={}), patch.object(matrix, "_control", return_value={}), \
                    patch.object(matrix.vision, "wait_frame", return_value={}), \
                    patch.object(matrix, "_cleanup", side_effect=lambda *_args: sessions.clear() or {}), \
                    patch.object(matrix, "_action", side_effect=AtlasError("install_unverified", "No receipt")):
                row = matrix._row(sim, {}, device, Path(directory) / "p67", "test")
            self.assertTrue(row["reclaimed"])
            self.assertTrue(row["diskVerified"])
            install = next(step for step in row["steps"] if step["step"] == "pkg_install")
            self.assertTrue(install["required"])
            self.assertFalse(install["ok"])
            self.assertFalse(row["ok"])
            self.assertNotIn("manager_sha256", row)

    def test_matrix_refuses_replaced_up_session_during_business_or_cleanup(self):
        for replace_during_install in (False, True):
            with self.subTest(replace_during_install=replace_during_install), fixture() as directory:
                root = Path(directory).resolve()
                sim = MagicMock()
                sim.env.library = root
                instance_id = str(uuid.uuid4())
                original = {"id": str(uuid.uuid4()), "instance_id": instance_id, "session": str(root / "original")}
                replacement = {**original, "id": str(uuid.uuid4()), "session": str(root / "replacement")}
                sessions = {"matrix-test-p67": original}
                sim.instances.create.return_value = {"uuid": instance_id}
                sim.up.return_value = {"session": original}
                sim.registry.read.return_value = {"sessions": sessions}
                manager = {"action": "pkg_install", "file": "manager.bin", "expected_sha256": "b" * 64}
                device = {"model": "p67", "profile": "fixture-p67", "firmware": "3.101.043",
                          "ap_sha256": "a" * 64, "build_id": 5, "steps": [manager]}
                def frame(*_args, **_kwargs):
                    if not replace_during_install:
                        sessions["matrix-test-p67"] = replacement
                    return {}
                def install(_sim, session, *_args):
                    self.assertEqual(session, original)
                    sessions["matrix-test-p67"] = replacement
                    return {"sha256": "b" * 64}
                with patch.object(matrix, "_disk_space", return_value={}), patch.object(matrix, "_control", return_value={}), \
                        patch.object(matrix.vision, "wait_frame", side_effect=frame), \
                        patch.object(matrix, "_action", side_effect=install) as action:
                    row = matrix._row(sim, {}, device, root / "p67", "test")
                self.assertEqual(action.call_count, int(replace_during_install))
                self.assertEqual((row["session_id"], row["session_directory"]), (original["id"], original["session"]))
                self.assertEqual(next(entry for entry in row["steps"] if entry["step"] == "cleanup_identity")["error"]["code"],
                                 "session_replaced")
                self.assertFalse(row["ok"])
                self.assertFalse(row["reclaimed"])
                sim.down.assert_not_called()
                sim.delete_instance.assert_not_called()

    def test_matrix_records_and_cleans_only_this_launch_after_first_frame_timeout(self):
        for ownership in ("current", "different", "missing"):
            with self.subTest(ownership=ownership), fixture() as directory:
                root = Path(directory).resolve()
                sim = MagicMock()
                sim.env.library = root
                instance_id = str(uuid.uuid4())
                original = {"id": str(uuid.uuid4()), "instance_id": instance_id, "session": str(root / "original")}
                sessions = {"matrix-test-p67": original}
                sim.instances.create.return_value = {"uuid": instance_id}
                sim.registry.read.return_value = {"sessions": sessions}
                sim.delete_instance.return_value = {"status": "deleted", "instance_id": instance_id}
                device = {"model": "p67", "profile": "fixture-p67", "firmware": "3.101.043",
                          "ap_sha256": "a" * 64, "build_id": 5, "steps": [{"action": "pkg_install"}]}

                def up(target, *, launch_token, **_kwargs):
                    self.assertEqual(target, instance_id)
                    details = {"session": original}
                    if ownership != "missing":
                        details["launch_token"] = launch_token if ownership == "current" else uuid.uuid4().hex
                    raise AtlasError("timeout", "Timed out waiting for first frame", **details)

                sim.up.side_effect = up
                output = root / "p67"
                with patch.object(matrix, "_disk_space", return_value={}), \
                        patch.object(matrix, "_cleanup", side_effect=lambda *_: sessions.clear() or {}) as cleanup, \
                        patch.object(matrix, "_action") as action:
                    row = matrix._row(sim, {}, device, output, "test")
                self.assertEqual(row["steps"][0]["error"]["code"], "timeout")
                self.assertEqual(row["steps"][1]["status"], "skipped")
                self.assertFalse(row["ok"])
                action.assert_not_called()
                if ownership == "current":
                    self.assertEqual((row["session_id"], row["session_directory"]), (original["id"], original["session"]))
                    self.assertTrue(row["reclaimed"])
                    cleanup.assert_called_once_with(sim, original, output, 60)
                    sim.delete_instance.assert_called_once_with(instance_id)
                else:
                    self.assertNotIn("session_id", row)
                    self.assertFalse(row["reclaimed"])
                    cleanup.assert_not_called()
                    sim.delete_instance.assert_not_called()

    def test_matrix_stop_commit_rechecks_id_at_the_lifecycle_lock(self):
        with fixture() as directory:
            root = Path(directory).resolve()
            sim = simulator_at(root)
            original = {"id": str(uuid.uuid4()), "session": str(root / "reused")}
            replacement = {**original, "id": str(uuid.uuid4())}
            with patch.object(sim, "_locked_session") as locked, patch.object(sim, "_down") as stop:
                locked.return_value.__enter__.return_value = replacement
                with self.assertRaises(AtlasError) as caught:
                    matrix._cleanup(sim, original, root, 5)
            self.assertEqual(caught.exception.code, "session_replaced")
            locked.assert_called_once_with(original["session"])
            stop.assert_not_called()

    def test_matrix_reclaims_original_uuid_after_alias_reuse(self):
        with fixture() as directory:
            sim = simulator_at(Path(directory).resolve())
            profile = "miwear.watch.p67cn@3.101.043@a4ce85647786"
            name = "matrix-test-p67"
            original = sim.instances.create(name, profile, sync=False)
            stored = sim.env.library / "instances"
            (stored / original["uuid"]).mkdir(mode=0o700, parents=True)
            with sim.registry.edit() as data:
                row = data["instances"].pop(name)
                data["instances"]["original-copy"] = {**row, "alias": "original-copy"}
            replacement = sim.instances.create(name, profile, sync=False)
            other = stored / replacement["uuid"]
            other.mkdir(mode=0o700)
            (other / "keep").write_bytes(b"replacement")
            deleted = matrix._reclaim(sim, original["uuid"])
            self.assertEqual(deleted["instance_id"], original["uuid"])
            self.assertFalse((stored / original["uuid"]).exists())
            self.assertEqual((other / "keep").read_bytes(), b"replacement")
            self.assertEqual(sim.registry.instance(name)["uuid"], replacement["uuid"])
            uuid_alias = sim.instances.create(original["uuid"], profile, sync=False)
            with self.assertRaises(AtlasError) as caught:
                matrix._reclaim(sim, original["uuid"])
            self.assertEqual(caught.exception.code, "instance_not_found")
            self.assertEqual(sim.registry.instance(original["uuid"])["uuid"], uuid_alias["uuid"])

    def test_matrix_lock_serializes_different_homes_using_one_library(self):
        with fixture() as directory:
            root = Path(directory).resolve()
            first = simulator_at(root)
            second = type(first)(replace(first.env, home=root / "other-registry"), AppStore(root / "other-app"))
            entered, released, waiting, other_entered = (threading.Event() for _ in range(4))
            def preflight(simulator, _recipe):
                if simulator is first:
                    entered.set()
                    self.assertTrue(released.wait(5))
                else:
                    other_entered.set()
                return {"devices": []}
            def run_second():
                waiting.set()
                return matrix.run(second, root / "recipe", root / "second", preflight_only=True)
            with patch.object(matrix, "preflight", side_effect=preflight), patch.object(matrix, "_disk_space", return_value={}), \
                    ThreadPoolExecutor(max_workers=2) as pool:
                running = pool.submit(matrix.run, first, root / "recipe", root / "first", preflight_only=True)
                try:
                    self.assertTrue(entered.wait(3))
                    blocked = pool.submit(run_second)
                    self.assertTrue(waiting.wait(3))
                    self.assertFalse(other_entered.wait(.2))
                    locks = list((first.env.library / ".storage").glob(".lock-*"))
                    self.assertEqual(len(locks), 1)
                    self.assertEqual(locks[0].stat().st_mode & 0o777, 0o600)
                finally:
                    released.set()
                self.assertTrue(running.result(timeout=3)["ok"])
                self.assertTrue(blocked.result(timeout=3)["ok"])
                self.assertTrue(other_entered.is_set())

    def test_matrix_holds_output_lock_across_different_libraries_through_report(self):
        with fixture() as directory:
            root = Path(directory).resolve()
            first = simulator_at(root)
            second = type(first)(replace(first.env, home=root / "other-registry", library=root / "other-library"),
                                 AppStore(root / "other-app"))
            output, first_recipe, second_recipe = (root / name for name in ("out", "first.json", "second.json"))
            output_alias = root / "out-alias"
            output_alias.symlink_to(output, target_is_directory=True)
            preflighting, release_preflight, reporting, release, waiting, second_preflight = (
                threading.Event() for _ in range(6))
            real_report = matrix._report
            def report(output, recipe, rows, *, directory_fd, evidence=None):
                if recipe == first_recipe:
                    reporting.set()
                    self.assertTrue(release.wait(5))
                return real_report(output, recipe, rows, directory_fd=directory_fd, evidence=evidence)
            def run_second():
                waiting.set()
                return matrix.run(second, second_recipe, output_alias, preflight_only=True)
            def check_preflight(simulator, _recipe):
                if simulator is first:
                    preflighting.set()
                    self.assertTrue(release_preflight.wait(5))
                else:
                    second_preflight.set()
                return {"devices": [], "resolved_profiles": []}
            with patch.object(matrix, "preflight", side_effect=check_preflight) as preflight, \
                    patch.object(matrix, "_warm_storage"), patch.object(matrix, "_disk_space", return_value={}), \
                    patch.object(matrix, "_report", side_effect=report), ThreadPoolExecutor(max_workers=2) as pool:
                initial = pool.submit(matrix.run, first, first_recipe, output)
                try:
                    self.assertTrue(preflighting.wait(3))
                    self.assertFalse(any(output.iterdir()))
                    second_run = pool.submit(run_second)
                    self.assertTrue(waiting.wait(3))
                    self.assertFalse(second_preflight.wait(.2))
                    self.assertFalse(second_run.done())
                    release_preflight.set()
                    self.assertTrue(reporting.wait(3))
                    self.assertFalse(second_preflight.wait(.2))
                    self.assertFalse(second_run.done())
                finally:
                    release_preflight.set()
                    release.set()
                self.assertTrue(initial.result(timeout=3)["ok"])
                with self.assertRaises(AtlasError) as caught:
                    second_run.result(timeout=3)
            self.assertEqual(caught.exception.code, "matrix_output_exists")
            preflight.assert_called_once_with(first, first_recipe)
            self.assertEqual(json.loads((output / "summary.json").read_text())["recipe"], str(first_recipe))
            self.assertTrue((output / "report.md").is_file())

    def test_matrix_publishes_to_locked_output_after_symlink_retarget(self):
        with fixture() as directory:
            root = Path(directory).resolve()
            sim = simulator_at(root)
            output, locked, foreign = (root / name for name in ("out", "original", "foreign"))
            locked.mkdir()
            foreign.mkdir()
            sentinel = foreign / "summary.json"
            sentinel.write_text("other run")
            output.symlink_to(locked, target_is_directory=True)
            device = {"model": "p67", "profile": "miwear.watch.p67@3.101.043", "firmware": "fixture",
                      "ap_sha256": "a" * 64, "build_id": 5, "steps": [{"action": "pkg_install"}]}

            def preflight(*_args):
                output.unlink()
                output.symlink_to(foreign, target_is_directory=True)
                return {"devices": [device], "resolved_profiles": []}

            with patch.object(matrix, "preflight", side_effect=preflight), patch.object(matrix, "_warm_storage"), \
                    patch.object(matrix, "_disk_space", return_value={}), \
                    patch.object(sim, "up", side_effect=AtlasError("fixture_up", "Fixture prevented launch")):
                result = matrix.run(sim, root / "recipe", output)
            self.assertEqual(result["path"], str(locked))
            self.assertEqual(result["devices"][0]["steps"][0]["error"]["code"], "fixture_up")
            self.assertEqual(json.loads((locked / "p67/device.json").read_text()), result["devices"][0])
            self.assertEqual(json.loads((locked / "summary.json").read_text()), result)
            self.assertTrue((locked / "report.md").is_file())
            self.assertEqual(list(foreign.iterdir()), [sentinel])
            self.assertEqual(sentinel.read_text(), "other run")

    def test_runtime_and_mcp_ignore_custom_pythonpath_and_site_hooks(self):
        with fixture() as directory:
            root = Path(directory).resolve()
            poison = root / "poison"
            poison.mkdir()
            (poison / "sitecustomize.py").write_text('print("site contamination")')
            package = poison / "atlas_sim"
            package.mkdir()
            (package / "__init__.py").write_text('print("fake SDK")')
            (poison / "runtime_origin.py").write_text('VALUE = "wrong"')
            (root / "runtime_origin.py").write_text('VALUE = "adjacent"')
            runtime = root / "runtime.py"
            runtime.write_text(
                "import json, pathlib, sys\n"
                "sys.path.insert(0, str(pathlib.Path(__file__).parent))\n"
                "from runtime_origin import VALUE\n"
                "print(json.dumps(dict(origin=VALUE, isolated=sys.flags.isolated, "
                "no_site=sys.flags.no_site, no_pyc=sys.dont_write_bytecode)))\n")
            env = Environment(root, root, runtime, root / "registry", Path(sys.executable))
            self.assertEqual(env.command("discover")[1:4], ["-I", "-S", "-B"])
            with patch.dict(os.environ, {"PYTHONPATH": str(poison)}):
                self.assertEqual(env.call("discover", bundled=False),
                                 {"origin": "adjacent", "isolated": 1, "no_site": 1, "no_pyc": True})
            command = Path(__file__).resolve().parents[1] / "bin/atlas-sim"
            result = subprocess.run([str(command), "mcp"], input=json.dumps({
                "jsonrpc": "2.0", "id": 1, "method": "tools/list"}) + "\n",
                env={**os.environ, "PYTHONPATH": str(poison), "ATLAS_SIM_ENGINE": str(root)},
                capture_output=True, text=True, timeout=10, check=True)
            self.assertEqual(result.stderr, "")
            self.assertEqual(len(result.stdout.splitlines()), 1)
            self.assertIn("tools", json.loads(result.stdout)["result"])

    def test_mcp_framing_and_shared_failure(self):
        sim = MagicMock()
        sim.status.return_value = {"state": "running"}
        sim.resolve_session.return_value = {"borrowed": True}
        commands = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "status"}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
             "params": {"name": "pkg_install", "arguments": {"source": "face.bin"}}},
        ]
        output = io.StringIO()
        with patch("atlas_sim.packages.install", side_effect=AtlasError("guest_outcome_unknown", "lost",
                   status="unknown_outcome")) as install:
            mcp_server.serve(sim, io.StringIO("\n".join(map(json.dumps, commands)) + "\n{bad\n"), output)
        replies = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual([item["id"] for item in replies], [1, 2, 3, 4, None])
        self.assertEqual(len(replies[1]["result"]["tools"]), 11)
        self.assertTrue(replies[3]["result"]["isError"])
        self.assertEqual(json.loads(replies[3]["result"]["content"][0]["text"])["status"], "unknown_outcome")
        install.assert_called_once()

    def test_mcp_screenshot_embeds_png_and_metadata(self):
        with fixture() as directory:
            file = Path(directory) / "frame.png"
            image = b"\x89PNG\r\n\x1a\n"
            file.write_bytes(image)
            sim = MagicMock()
            sim.resolve_session.return_value = {"borrowed": True}
            with patch("atlas_sim.vision.capture", return_value={"path": str(file)}):
                reply = mcp_server.call_tool(sim, {"name": "screenshot", "arguments": {"output": str(file)}})
            self.assertEqual(base64.b64decode(reply["content"][0]["data"]), image)
            self.assertEqual(json.loads(reply["content"][1]["text"])["path"], str(file))
