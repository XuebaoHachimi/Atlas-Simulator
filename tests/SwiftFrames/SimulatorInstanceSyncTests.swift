import Darwin
import Foundation
import XCTest
@testable import AzkiSimulator

final class SimulatorInstanceSyncTests: XCTestCase {
    private let profile = "miwear.watch.q66@1"
    private let updatedProfile = "miwear.watch.q66@2"

    private func root() throws -> URL {
        let root = URL(fileURLWithPath: "/private/tmp/azki-sync-test-" + UUID().uuidString, isDirectory: true)
        try StandaloneSandboxFiles.createPrivate(root)
        addTeardownBlock { try FileManager.default.removeItem(at: root) }
        return root
    }

    private func record(_ name: String) -> SimulatorInstanceRecord {
        SimulatorInstanceRecord(name: name, model: "miwear.watch.q66", selectedProfileID: profile)
    }

    func testVersionOneBluetoothRoundTripAndValidation() throws {
        let root = try root()
        let store = SimulatorInstanceRecordStore(rootURL: root)
        var instance = record("蓝牙手表")
        instance.bluetoothMode = .esp32
        instance.esp32Port = "/dev/cu.usbserial-test"
        instance.skipOOBE = false
        try store.save([instance])
        XCTAssertEqual(try store.load(), [instance])
        try store.mutate { $0[0].bluetoothMode = .virtual }
        instance.bluetoothMode = .virtual
        XCTAssertEqual(try store.load(), [instance])
        for port in ["", "bad\nport", String(repeating: "测", count: 171)] {
            XCTAssertThrowsError(try store.mutate { $0[0].esp32Port = port })
        }
        XCTAssertEqual(try store.load(), [instance])

        let file = root.appendingPathComponent("instances.json")
        let malformed = try XCTUnwrap(String(contentsOf: file, encoding: .utf8).replacingOccurrences(
            of: #""virtual""#, with: #""physical""#).data(using: .utf8))
        try malformed.write(to: file)
        XCTAssertThrowsError(try store.load())
        XCTAssertThrowsError(try store.save([instance]))
        XCTAssertEqual(try Data(contentsOf: file), malformed)
    }

    @MainActor func testStaleAppRenameKeepsCLIChangesAndStampProbeSkipsBusyLock() throws {
        let root = try root()
        let appStore = SimulatorInstanceRecordStore(rootURL: root)
        let cliStore = SimulatorInstanceRecordStore(rootURL: root)
        let first = record("手表一"), second = record("CLI 新实例")
        try appStore.save([first])
        let library = SimulatorInstanceLibrary(store: appStore, firmwareRoot: root)
        let stamp = appStore.currentStamp()
        try cliStore.mutate {
            XCTAssertNil(appStore.currentStamp())
            $0.append(second)
            $0[0].skipOOBE = false
        }
        XCTAssertNotEqual(appStore.currentStamp(), stamp)
        try library.rename(first.id, name: "改名")
        let records = try cliStore.load()
        XCTAssertEqual(records.map(\.name), ["改名", "CLI 新实例"])
        XCTAssertEqual(records.first?.skipOOBE, false)
        XCTAssertEqual(library.instances.map(\.id), [first.id, second.id])
    }

    @MainActor func testSameFieldConflictRetainsLatestRecordAndReportsError() async throws {
        let root = try root()
        let store = SimulatorInstanceRecordStore(rootURL: root)
        let cliStore = SimulatorInstanceRecordStore(rootURL: root)
        let original = record("原名称")
        try store.save([original])
        let library = SimulatorInstanceLibrary(store: store, firmwareRoot: root)
        let context = try XCTUnwrap(library.instances.first)

        try cliStore.mutate { $0[0].name = "CLI 名称" }
        let cliStamp = cliStore.currentStamp()
        XCTAssertThrowsError(try library.rename(original.id, name: "App 名称")) { error in
            XCTAssertEqual(error as? SimulatorInstanceStoreError, .conflict("实例名称"))
        }
        XCTAssertEqual(context.record.name, "CLI 名称")
        XCTAssertEqual(store.currentStamp(), cliStamp)
        // A hot refresh must also leave an already-open edit based on its original value.
        XCTAssertThrowsError(try library.rename(original.id, name: "旧草稿", basedOn: original))

        try cliStore.mutate { $0[0].selectedProfileID = updatedProfile }
        let profileStamp = cliStore.currentStamp()
        context.runtime.selectedProfileID = "miwear.watch.q66@3"
        XCTAssertEqual(context.runtime.selectedProfileID, updatedProfile)
        XCTAssertTrue(context.runtime.errorMessage?.contains("固件选择") == true)
        XCTAssertTrue(context.runtime.errorMessage?.contains("冲突") == true)
        XCTAssertEqual(try store.load().first?.selectedProfileID, updatedProfile)
        XCTAssertEqual(store.currentStamp(), profileStamp)

        let baseline = context.record
        let externalPort = "/dev/cu.usbmodem102"
        try cliStore.mutate { $0[0].esp32Port = externalPort }
        try await library.setBluetooth(original.id, mode: .esp32, port: "", basedOn: baseline)
        let latest = try XCTUnwrap(store.load().first)
        XCTAssertEqual(latest.bluetoothMode, .esp32)
        XCTAssertEqual(latest.esp32Port, externalPort)
        XCTAssertEqual(latest.name, "CLI 名称")
        let newerPort = "/dev/cu.usbmodem104"
        try cliStore.mutate { $0[0].esp32Port = newerPort }
        let bluetoothStamp = cliStore.currentStamp()
        do {
            try await library.setBluetooth(original.id, mode: .virtual, port: "/dev/cu.usbmodem103", basedOn: latest)
            XCTFail("旧串口草稿覆盖了 CLI 更新")
        } catch {
            XCTAssertEqual(error as? SimulatorInstanceStoreError, .conflict("ESP32 串口"))
        }
        let saved = try XCTUnwrap(store.load().first)
        XCTAssertEqual(saved.bluetoothMode, .esp32)
        XCTAssertEqual(saved.esp32Port, newerPort)
        XCTAssertEqual(store.currentStamp(), bluetoothStamp)
    }

    @MainActor func testHotRefreshAppliesIdleSettingsWithoutWritingBack() throws {
        let root = try root()
        let store = SimulatorInstanceRecordStore(rootURL: root)
        let original = record("待机设备"), added = record("外部设备")
        try store.save([original])
        let library = SimulatorInstanceLibrary(store: store, firmwareRoot: root)
        let existing = try XCTUnwrap(library.instances.first)
        try store.mutate {
            $0[0].name = "更新名称"
            $0[0].selectedProfileID = updatedProfile
            $0[0].virtualIdentity = try SimulatorVirtualIdentity.generated(for: original.id).validated(model: original.model)
            $0[0].skipOOBE = false
            $0[0].bluetoothMode = .esp32
            $0[0].esp32Port = "/dev/cu.usbmodem101"
            $0.append(added)
        }
        let stamp = store.currentStamp()
        library.refreshInstances()
        XCTAssertTrue(existing === library.instances.first)
        XCTAssertEqual(existing.record.name, "更新名称")
        XCTAssertEqual(existing.runtime.selectedProfileID, updatedProfile)
        XCTAssertEqual(existing.runtime.virtualIdentity, existing.record.virtualIdentity)
        XCTAssertFalse(existing.runtime.skipOOBE)
        XCTAssertEqual(existing.runtime.bluetoothMode, .esp32)
        XCTAssertEqual(existing.runtime.esp32Port, "/dev/cu.usbmodem101")
        XCTAssertEqual(library.instances.map(\.id), [original.id, added.id])
        XCTAssertEqual(store.currentStamp(), stamp)

        existing.runtime.selectedProfileID = profile
        XCTAssertEqual(try store.load().first?.selectedProfileID, profile)
        try store.mutate { $0.removeAll { $0.id == original.id } }
        library.refreshInstances()
        XCTAssertEqual(library.instances.map(\.id), [added.id])
    }

    @MainActor func testCLIViewSurvivesUpdateAndRemovalAndOnlyDetaches() async throws {
        let root = try root()
        let store = SimulatorInstanceRecordStore(rootURL: root)
        let first = record("运行设备"), other = record("其他设备")
        try store.save([first, other])
        let endpoint = try CLITestEndpoint(instanceID: first.id, library: root, profile: profile)
        defer { endpoint.close() }
        let library = SimulatorInstanceLibrary(store: store, firmwareRoot: root)
        await library.refreshExternalSessions()
        guard case .unique(let item)? = library.externalSessions[first.id] else { return XCTFail("应发现唯一 CLI 会话") }
        XCTAssertEqual(item.sessionID, endpoint.sessionID)
        XCTAssertNotEqual(item.sessionID, item.instanceID)
        let context = try XCTUnwrap(library.instances.first)
        await context.runtime.attachBorrowedExternalSession(at: item.directory, expectedSessionID: item.sessionID,
                                                            expectedInstanceID: item.instanceID)
        XCTAssertTrue(context.runtime.isBorrowedExternalSession)
        XCTAssertTrue(context.runtime.runtimeSession.isRunning)
        XCTAssertFalse(SimulatorInstanceActions.canRun(context))
        XCTAssertFalse(SimulatorInstanceActions.canStop(context))
        let reset = await context.runtime.resetInstance()
        let deleted = await library.delete(first.id)
        XCTAssertFalse(reset)
        XCTAssertFalse(deleted)

        try store.mutate {
            $0[0].name = "运行中改名"
            $0[0].selectedProfileID = updatedProfile
            $0[0].skipOOBE = false
        }
        library.refreshInstances()
        XCTAssertTrue(library.instances.first === context)
        XCTAssertEqual(context.record.name, "运行中改名")
        XCTAssertEqual(context.record.selectedProfileID, updatedProfile)
        XCTAssertEqual(context.runtime.selectedProfileID, profile)
        XCTAssertTrue(context.runtime.skipOOBE)
        XCTAssertTrue(context.runtime.runtimeSession.isRunning)

        try store.mutate { $0.removeAll { $0.id == first.id } }
        library.refreshInstances()
        XCTAssertTrue(context.isRemovedFromDisk)
        XCTAssertTrue(context.runtime.runtimeSession.isRunning)
        try library.rename(other.id, name: "保留删除")
        XCTAssertEqual(try store.load().map(\.id), [other.id])
        context.runtime.detach()
        library.runtimeStateChanged()
        XCTAssertEqual(library.instances.map(\.id), [other.id])
        XCTAssertFalse(context.runtime.isBorrowedExternalSession)
        let observed = await ExternalSessionScanner(libraryRoot: root).scan(instanceIDs: [first.id])
        XCTAssertEqual(observed[first.id], .unique(item))
        XCTAssertEqual(Set(endpoint.commands), ["status"])
    }

    @MainActor func testLocallyServingContextDefersUpdatedBootPreferencesUntilStop() async throws {
        let root = try root()
        let first = record("本地运行设备")
        let helper = Process()
        helper.executableURL = URL(fileURLWithPath: "/bin/sleep")
        helper.arguments = ["15"]
        try helper.run()
        defer { if helper.isRunning { helper.terminate() } }
        let runtime = StandaloneRuntimeModel(ownedHelper: helper, modelConstraint: first.model,
                                             instanceID: first.id, firmwareRoot: root)
        let context = SimulatorInstanceContext(record: first, runtime: runtime)
        runtime.onIdle = { [weak context] in context?.applyDeferredDiskPreferences() }
        var updated = first
        updated.name = "本地设备改名"
        updated.selectedProfileID = updatedProfile
        updated.skipOOBE = false
        context.reconcile(updated)
        XCTAssertTrue(helper.isRunning)
        XCTAssertTrue(runtime.isServing)
        XCTAssertEqual(context.record, updated)
        XCTAssertEqual(runtime.selectedProfileID, profile)
        XCTAssertTrue(runtime.skipOOBE)
        let stopped = await runtime.stop()
        XCTAssertTrue(stopped)
        XCTAssertEqual(runtime.selectedProfileID, updatedProfile)
        XCTAssertFalse(runtime.skipOOBE)
    }

    func testScannerRejectsWrongBindingStoppedAndMismatchedStatusAndLimitsCommands() async throws {
        let root = try root(), wrongLibrary = try self.root()
        let instance = UUID()
        let endpoint = try CLITestEndpoint(instanceID: instance, library: root, profile: profile)
        defer { endpoint.close() }
        let scanner = ExternalSessionScanner(libraryRoot: root)
        let wrong = await ExternalSessionScanner(libraryRoot: wrongLibrary).scan(instanceIDs: [instance])
        let unassigned = await scanner.scan(instanceIDs: [endpoint.sessionID])
        XCTAssertTrue(wrong.isEmpty)
        XCTAssertTrue(unassigned.isEmpty)

        let verified = try await scanner.connect(at: endpoint.directory, expectedSessionID: endpoint.sessionID,
                                                expectedInstanceID: instance)
        for command in ["start", "stop", "guest-connect", "external-open"] {
            do {
                _ = try await verified.connection.command(command)
                XCTFail("借用连接允许了 \(command)")
            } catch let error as SimulatorError {
                guard case .remote = error else { return XCTFail("意外错误 \(error)") }
            }
        }
        await verified.connection.close()

        endpoint.setStatus(state: "running", id: UUID())
        let mismatched = await scanner.scan(instanceIDs: [instance])
        XCTAssertTrue(mismatched.isEmpty)
        endpoint.setStatus(state: "stopped", id: endpoint.sessionID)
        let stopped = await scanner.scan(instanceIDs: [instance])
        XCTAssertTrue(stopped.isEmpty)
        endpoint.setStatus(state: "running", id: endpoint.sessionID)
        XCTAssertEqual(chmod(endpoint.directory.path, 0o755), 0)
        let publicDirectory = await scanner.scan(instanceIDs: [instance])
        XCTAssertTrue(publicDirectory.isEmpty)
        XCTAssertEqual(Set(endpoint.commands), ["status"])
    }

    func testScannerRejectsSameSessionIDInTwoActiveDirectories() async throws {
        let root = try root(), instance = UUID()
        let first = try CLITestEndpoint(instanceID: instance, library: root, profile: profile)
        defer { first.close() }
        let scanner = ExternalSessionScanner(libraryRoot: root)
        let initial = await scanner.scan(instanceIDs: [instance])
        guard case .unique(let candidate)? = initial[instance] else { return XCTFail("应发现第一个 CLI 会话") }
        XCTAssertEqual(candidate.sessionID, first.sessionID)

        let second = try CLITestEndpoint(instanceID: instance, library: root, profile: profile,
                                        sessionID: first.sessionID)
        defer { second.close() }
        let result = await scanner.scan(instanceIDs: [instance])
        guard case .ambiguous(let candidates)? = result[instance] else { return XCTFail("相同会话 ID 的不同活跃目录应标为歧义") }
        XCTAssertEqual(candidates.count, 2)
        XCTAssertEqual(Set(candidates.map(\.sessionID)), [first.sessionID])
        XCTAssertEqual(Set(candidates.map(\.directory)), [first.directory, second.directory])
        XCTAssertNotEqual(candidates.first?.directoryIdentity, candidates.last?.directoryIdentity)
        do {
            let attached = try await scanner.connect(at: candidate.directory, expectedSessionID: candidate.sessionID,
                                                     expectedInstanceID: instance)
            await attached.connection.close()
            XCTFail("旧发现结果绕过了附着时的歧义检查")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("多个运行中的 CLI 会话"))
        }
    }

    func testScannerRequiresEveryRunningStatusAndDiskBindingField() async throws {
        let root = try root()
        let scanner = ExternalSessionScanner(libraryRoot: root)
        for (statusField, bindingField) in [("hostProcessRunning", nil), ("profileID", nil),
                                            (nil, "profileID"), (nil, "sessionRoot")] as [(String?, String?)] {
            let instance = UUID()
            let endpoint = try CLITestEndpoint(instanceID: instance, library: root, profile: profile,
                                               omittingStatusField: statusField, omittingBindingField: bindingField)
            defer { endpoint.close() }
            let missing = statusField ?? bindingField ?? ""
            let found = await scanner.scan(instanceIDs: [instance])
            XCTAssertTrue(found.isEmpty, "扫描接受了缺失的 \(missing)")
            do {
                let attached = try await scanner.connect(at: endpoint.directory, expectedSessionID: endpoint.sessionID,
                                                         expectedInstanceID: instance)
                await attached.connection.close()
                XCTFail("附着接受了缺失的 \(missing)")
            } catch {
                XCTAssertTrue(error is SimulatorError || error is DecodingError)
            }
        }
    }

    @MainActor func testExternalOwnerPendingAndFlockBlockDeletionBeforeAnyRecordWrite() async throws {
        let root = try root()
        let libraryRoot = root.appendingPathComponent("FirmwareLibrary")
        let store = SimulatorInstanceRecordStore(rootURL: root.appendingPathComponent("Instances"))
        let instance = record("占用设备")
        try store.save([instance])
        let library = SimulatorInstanceLibrary(store: store, firmwareRoot: libraryRoot)
        let occupancy = SimulatorInstanceOccupancy(library: libraryRoot, instanceID: instance.id)
        let reservation = try occupancy.reserve(session: nil)
        try occupancy.release(reservation)
        let data = libraryRoot.appendingPathComponent("instances/" + instance.id.uuidString.lowercased())
        let owner = data.appendingPathComponent(".owner.json")
        let pending = data.appendingPathComponent("storage/pending.json")
        let marker = SimulatorInstanceOccupancy.Owner(version: 1, owner: "cli", instanceID: instance.id.uuidString.lowercased(),
            library: libraryRoot.path, session: "/private/tmp/atl-00000000/session", sessionID: nil,
            helperPID: getpid(), updatedAt: Date().timeIntervalSince1970)
        _ = try StandaloneSandboxFiles.writeExclusive(JSONEncoder().encode(marker), to: owner)
        let busy = await library.delete(instance.id)
        XCTAssertFalse(busy)
        XCTAssertTrue(library.errorMessage?.contains(SimulatorInstanceOccupancy.externalMessage) == true)
        XCTAssertThrowsError(try occupancy.reserve(session: nil))
        XCTAssertEqual(try store.load(), [instance])
        try FileManager.default.removeItem(at: owner)

        _ = try StandaloneSandboxFiles.writeExclusive(Data("{}".utf8), to: pending)
        let unsettled = await library.delete(instance.id)
        XCTAssertFalse(unsettled)
        XCTAssertTrue(library.errorMessage?.contains("pending.json") == true)
        XCTAssertThrowsError(try occupancy.reserve(session: nil))
        XCTAssertEqual(try store.load(), [instance])
        try FileManager.default.removeItem(at: pending)

        let fd = Darwin.open(data.appendingPathComponent("storage/.lock").path, O_RDWR | O_CLOEXEC)
        XCTAssertGreaterThanOrEqual(fd, 0)
        defer { Darwin.close(fd) }
        XCTAssertEqual(flock(fd, LOCK_EX | LOCK_NB), 0)
        let locked = await library.delete(instance.id)
        XCTAssertFalse(locked)
        XCTAssertEqual(try store.load(), [instance])
        XCTAssertTrue(FileManager.default.fileExists(atPath: data.path))
    }

    @MainActor func testPrepareChecksExternalOwnerBeforeInvokingRuntimeHelper() async throws {
        let root = try root()
        let instance = record("待启动")
        let occupancy = SimulatorInstanceOccupancy(library: root, instanceID: instance.id)
        let app = try occupancy.reserve(session: nil)
        try occupancy.release(app)
        let owner = root.appendingPathComponent("instances/" + instance.id.uuidString.lowercased() + "/.owner.json")
        let cli = SimulatorInstanceOccupancy.Owner(version: 1, owner: "cli", instanceID: instance.id.uuidString.lowercased(),
            library: root.path, session: "/private/tmp/atl-00000000/session", sessionID: nil,
            helperPID: nil, updatedAt: Date().timeIntervalSince1970)
        _ = try StandaloneSandboxFiles.writeExclusive(JSONEncoder().encode(cli), to: owner)

        let firmware = BundledFirmwareItem(id: profile, displayName: "测试固件", device: "手表", model: instance.model,
            firmwareVersion: "1", otaSHA256: String(repeating: "0", count: 64), width: 466, height: 466,
            availability: .init(ready: true, reason: "", missingRoles: []), source: .imported)
        let items = try JSONSerialization.jsonObject(with: JSONEncoder().encode([firmware]))
        let catalog = try JSONSerialization.data(withJSONObject: [
            "version": 1, "runtime": ["ready": true, "reason": ""], "items": items
        ])
        let model = StandaloneRuntimeModel(firmwareService: BundledFirmwareService(run: { arguments in
            XCTAssertEqual(arguments, ["library-catalog"])
            return catalog
        }), modelConstraint: instance.model, instanceID: instance.id, firmwareRoot: root)
        model.selectedProfileID = profile
        await model.loadCatalog()
        XCTAssertTrue(model.canRunSelectedFirmware)
        let prepared = await model.prepareSelectedFirmware()
        XCTAssertFalse(prepared)
        XCTAssertTrue(model.errorMessage?.contains(SimulatorInstanceOccupancy.externalMessage) == true)
        XCTAssertFalse(model.hasInstanceReservation)
    }

    func testOwnedReservationCannotBeClearedUntilStorageSettles() throws {
        let root = try root()
        let instance = UUID()
        let occupancy = SimulatorInstanceOccupancy(library: root, instanceID: instance)
        let path = root.appendingPathComponent("instances/" + instance.uuidString.lowercased())
        let session = URL(fileURLWithPath: "/private/tmp/azki-b-test/session", isDirectory: true)
        let owner = try occupancy.reserve(session: session)
        XCTAssertEqual(owner.owner, "app")
        XCTAssertEqual(owner.appPID, getpid())
        XCTAssertEqual(owner.ownerPID, getpid())
        XCTAssertNil(owner.helperPID)
        XCTAssertThrowsError(try occupancy.checkAvailable())
        let pending = path.appendingPathComponent("storage/pending.json")
        _ = try StandaloneSandboxFiles.writeExclusive(
            JSONSerialization.data(withJSONObject: ["sessionRoot": session.path]), to: pending)
        let id = UUID()
        let running = try occupancy.refresh(owner, sessionID: id, helperPID: getpid())
        XCTAssertEqual(running.sessionID, id.uuidString.lowercased())
        XCTAssertEqual(running.appPID, owner.appPID)
        XCTAssertEqual(running.helperPID, getpid())
        XCTAssertThrowsError(try occupancy.release(running))
        try FileManager.default.removeItem(at: pending)
        try occupancy.release(running)
        XCTAssertFalse(FileManager.default.fileExists(atPath: path.appendingPathComponent(".owner.json").path))
    }

    @MainActor func testActiveResetKeepsStorageBindingAndReportsOccupancy() async throws {
        let root = try root()
        let instance = UUID()
        let occupancy = SimulatorInstanceOccupancy(library: root, instanceID: instance)
        let session = URL(fileURLWithPath: "/private/tmp/azki-b-active-reset/session", isDirectory: true)
        let owner = try occupancy.reserve(session: session)
        let service = ResetTestService(active: true)
        let model = StandaloneRuntimeModel(firmwareService: BundledFirmwareService(run: { try await service.run($0) }),
            instanceID: instance, ownedStorageSession: session, firmwareRoot: root, ownedInstanceReservation: owner)

        let reset = await model.resetInstance()
        XCTAssertFalse(reset)
        XCTAssertTrue(model.errorMessage?.contains("实例仍被占用") == true)
        XCTAssertFalse(model.statusMessage.contains("实例已重置"))
        XCTAssertTrue(model.hasInstanceReservation)
        let marker = root.appendingPathComponent("instances/\(instance.uuidString.lowercased())/.owner.json")
        let restored = try JSONDecoder().decode(SimulatorInstanceOccupancy.Owner.self, from: Data(contentsOf: marker))
        XCTAssertEqual(restored, owner)

        let stopped = await model.stop()
        XCTAssertTrue(stopped)
        let calls = await service.finishArguments
        let expected = ["instance-storage-finish", "--session", session.path, "--instance-id", instance.uuidString.lowercased()]
        XCTAssertEqual(calls, [expected, expected])
        XCTAssertFalse(model.hasInstanceReservation)
    }

    @MainActor func testResetReportsFailureUntilOwnershipReleaseIsConfirmed() async throws {
        let root = try root()
        let instance = UUID()
        let occupancy = SimulatorInstanceOccupancy(library: root, instanceID: instance)
        let session = URL(fileURLWithPath: "/private/tmp/azki-b-release-reset/session", isDirectory: true)
        let owner = try occupancy.reserve(session: session)
        let pending = root.appendingPathComponent("instances/\(instance.uuidString.lowercased())/storage/pending.json")
        _ = try StandaloneSandboxFiles.writeExclusive(
            JSONSerialization.data(withJSONObject: ["sessionRoot": session.path]), to: pending)
        let service = ResetTestService(active: false)
        let model = StandaloneRuntimeModel(firmwareService: BundledFirmwareService(run: { try await service.run($0) }),
            instanceID: instance, ownedStorageSession: session, firmwareRoot: root, ownedInstanceReservation: owner)

        let reset = await model.resetInstance()
        XCTAssertFalse(reset)
        XCTAssertTrue(model.errorMessage?.contains("pending.json") == true)
        XCTAssertFalse(model.statusMessage.contains("实例已重置"))
        XCTAssertTrue(model.hasInstanceReservation)

        try FileManager.default.removeItem(at: pending)
        let retried = await model.resetInstance()
        XCTAssertTrue(retried)
        XCTAssertTrue(model.statusMessage.contains("实例已重置"))
        XCTAssertFalse(model.hasInstanceReservation)
        let calls = await service.finishArguments
        XCTAssertEqual(calls.count, 2)
        XCTAssertEqual(calls.first, calls.last)
    }
}

private actor ResetTestService {
    let active: Bool
    private(set) var finishArguments: [[String]] = []

    init(active: Bool) { self.active = active }

    func run(_ arguments: [String]) throws -> Data {
        switch arguments.first {
        case "instance-storage-finish":
            finishArguments.append(arguments)
            // The first response is missing the commit outcome and cannot
            // authorize dropping the binding before an explicit reset.
            return Data((finishArguments.count == 1 ? #"{"ok":true}"# : #"{"ok":true,"committed":true}"#).utf8)
        case "instance-reset":
            return try JSONSerialization.data(withJSONObject: ["ok": true, "active": active])
        default:
            throw SimulatorError.transport("unexpected command")
        }
    }
}

/// A local, same-UID Unix peer using the Runtime's line-delimited status wire format.
private final class CLITestEndpoint: @unchecked Sendable {
    let sessionID: UUID
    let directory: URL
    private let container: URL
    private let lock = NSLock()
    private var received: [String] = []
    private var state = "running"
    private var statusID: UUID?
    private let omittingStatusField: String?
    private var listener: (any DispatchSourceRead)?
    var commands: [String] { lock.withLock { received } }

    init(instanceID: UUID, library: URL, profile: String, sessionID: UUID = UUID(),
         omittingStatusField: String? = nil, omittingBindingField: String? = nil) throws {
        self.sessionID = sessionID
        self.omittingStatusField = omittingStatusField
        let token = UUID().uuidString.lowercased().prefix(8)
        container = URL(fileURLWithPath: "/private/tmp/atl-" + token, isDirectory: true)
        directory = container.appendingPathComponent("session", isDirectory: true)
        try StandaloneSandboxFiles.createPrivate(container)
        do {
            try StandaloneSandboxFiles.createPrivate(directory)
            var binding = ["instanceID": instanceID.uuidString.lowercased(), "libraryRoot": library.path,
                           "sessionRoot": directory.path, "profileID": profile]
            if let omittingBindingField { binding.removeValue(forKey: omittingBindingField) }
            let descriptor: [String: Any] = [
                "version": 1, "id": sessionID.uuidString.lowercased(), "directory": directory.path,
                "socket": "control.sock", "framebuffer": "frame.raw", "width": 466, "height": 466,
                "capabilities": ["input", "logs", "screenshot"], "profileID": profile,
                "instanceStorage": binding
            ]
            _ = try StandaloneSandboxFiles.writeExclusive(JSONSerialization.data(withJSONObject: descriptor),
                                                          to: directory.appendingPathComponent("session.json"))
            try start(profile: profile)
        } catch {
            try? FileManager.default.removeItem(at: container)
            throw error
        }
    }

    func setStatus(state: String, id: UUID) {
        lock.withLock { self.state = state; statusID = id }
    }

    func close() {
        listener?.cancel()
        listener = nil
        try? FileManager.default.removeItem(at: container)
    }

    private func start(profile: String) throws {
        let path = directory.appendingPathComponent("control.sock").path
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw SimulatorError.disconnected }
        var listening = false
        defer { if !listening { Darwin.close(fd) } }
        let bytes = Array(path.utf8) + [0]
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes) }
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bound == 0, chmod(path, 0o600) == 0, listen(fd, 8) == 0 else { throw SimulatorError.disconnected }
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: DispatchQueue(label: "atlas.sync-tests.socket"))
        source.setEventHandler { [weak self] in self?.respond(on: fd, profile: profile) }
        source.setCancelHandler { Darwin.close(fd) }
        listener = source
        listening = true
        source.resume()
    }

    private func respond(on fd: Int32, profile: String) {
        let client = accept(fd, nil, nil)
        guard client >= 0 else { return }
        defer { Darwin.close(client) }
        var noSignal: Int32 = 1
        var timeout = timeval(tv_sec: 1, tv_usec: 0)
        _ = setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &noSignal, socklen_t(MemoryLayout<Int32>.size))
        _ = setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        var request = Data(), bytes = [UInt8](repeating: 0, count: 1_024)
        while request.count < 4_096, !request.contains(10) {
            let count = Darwin.recv(client, &bytes, bytes.count, 0)
            guard count > 0 else { return }
            request.append(contentsOf: bytes.prefix(count))
        }
        guard let line = request.firstIndex(of: 10),
              let payload = try? JSONDecoder().decode(SimulatorJSON.self, from: Data(request.prefix(upTo: line))),
              let command = payload["command"]?.string else { return }
        let response: SimulatorJSON = lock.withLock {
            received.append(command)
            var status: [String: SimulatorJSON] = [
                "id": .string((statusID ?? sessionID).uuidString.lowercased()), "state": .string(state),
                "hostProcessRunning": .bool(state == "running"), "profileID": .string(profile)
            ]
            if let omittingStatusField { status.removeValue(forKey: omittingStatusField) }
            return .object(["ok": .bool(true), "result": .object(status)])
        }
        guard var reply = try? JSONEncoder().encode(response) else { return }
        reply.append(10)
        _ = reply.withUnsafeBytes { Darwin.send(client, $0.baseAddress, $0.count, 0) }
    }
}
