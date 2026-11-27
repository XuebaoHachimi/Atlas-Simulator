import Darwin
import XCTest
@testable import AzkiSimulator

final class SimulatorESP32LifecycleTests: XCTestCase {
    func testGeneratedSessionDirectoryIsAcceptedByPreparePolicy() throws {
        let directory = ESP32BridgeSession.newSessionDirectory()
        try StandaloneSandboxFiles.createPrivate(directory)
        defer { try? FileManager.default.removeItem(at: directory) }
        let ready = directory.appendingPathComponent("ready.json")
        let socket = directory.appendingPathComponent("hci.sock")
        let data = try JSONSerialization.data(withJSONObject: ["ready": true,
            "port": "/dev/cu.usbserial-test", "hciSocket": socket.path])
        _ = try StandaloneSandboxFiles.writeExclusive(data, to: ready)
        let accepted = try StandaloneProcessSandbox.physicalBluetoothReady(ready.path)
        XCTAssertEqual(accepted.directory.path, directory.path)
        XCTAssertEqual(accepted.socket, socket)
    }

    func testControllerErrorCannotBecomeSuccessfulCleanup() {
        var receipt: [String: Any] = ["closed": true, "stopConfirmed": true,
            "leaseReleased": true, "cleanupComplete": true, "firstError": NSNull(),
            "portOpened": true, "controllerStarted": true]
        XCTAssertTrue(ESP32BridgeSession.cleanupConfirmed(receipt))
        receipt["firstError"] = "native I/O failed"
        XCTAssertFalse(ESP32BridgeSession.cleanupConfirmed(receipt))
        receipt["portOpened"] = false
        XCTAssertFalse(ESP32BridgeSession.cleanupConfirmed(receipt))
        receipt["controllerStarted"] = false
        XCTAssertTrue(ESP32BridgeSession.cleanupConfirmed(receipt))
        receipt["leaseReleased"] = false
        XCTAssertFalse(ESP32BridgeSession.cleanupConfirmed(receipt))
        XCTAssertFalse(ESP32BridgeSession.cleanupConfirmed([:]))
    }

    func testStoppedProcessWithoutHardwareStopReceiptIsNotEnough() {
        let receipt: [String: Any] = ["closed": true, "leaseReleased": true,
            "cleanupComplete": true, "firstError": NSNull(), "exitCode": 0]
        XCTAssertFalse(ESP32BridgeSession.cleanupConfirmed(receipt))
    }

    func testSelectedSerialPortStaysAnExactDevicePath() throws {
        try SimulatorSerialDevice.validatePath("/dev/cu.usbmodem101")
        XCTAssertThrowsError(try SimulatorSerialDevice.validatePath("/dev/cu.usb/other"))
        XCTAssertThrowsError(try SimulatorSerialDevice.validatePath("/tmp/cu.usbmodem101"))
        XCTAssertThrowsError(try SimulatorSerialDevice.validatePath(""))
    }
}

private actor StorageFinishGate {
    private var continuation: CheckedContinuation<Data, Error>?
    private var entered: CheckedContinuation<Void, Never>?
    private var calls = 0
    private let receipt = Data(#"{"committed":true,"norPersistent":true}"#.utf8)

    func run(_ arguments: [String]) async throws -> Data {
        guard arguments.first == "instance-storage-finish" else { throw SimulatorError.transport("unexpected command") }
        calls += 1
        if calls > 1 { return receipt }
        return try await withCheckedThrowingContinuation { continuation in
            self.continuation = continuation
            entered?.resume(); entered = nil
        }
    }
    func waitUntilEntered() async {
        if continuation != nil { return }
        await withCheckedContinuation { entered = $0 }
    }
    func count() -> Int { calls }
    func release(fail: Bool = false) {
        let pending = continuation; continuation = nil
        if fail { pending?.resume(throwing: SimulatorError.transport("storage receipt unavailable")) }
        else { pending?.resume(returning: receipt) }
    }
}

extension SimulatorESP32LifecycleTests {
    @MainActor func testLiveAppKeepsReservationAfterHelperExitUntilFinishReceipt() async throws {
        let root = URL(fileURLWithPath: "/private/tmp/azki-finish-test-" + UUID().uuidString, isDirectory: true)
        try StandaloneSandboxFiles.createPrivate(root)
        defer { try? FileManager.default.removeItem(at: root) }
        let instance = UUID()
        let occupancy = SimulatorInstanceOccupancy(library: root, instanceID: instance)
        let session = root.appendingPathComponent("session", isDirectory: true)
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sleep")
        process.arguments = ["15"]
        try process.run()
        defer { if process.isRunning { process.terminate() } }
        let helperPID = process.processIdentifier
        let prepared = try occupancy.reserve(session: session)
        let owner = try occupancy.refresh(prepared, sessionID: UUID(), helperPID: helperPID)
        let gate = StorageFinishGate()
        let model = StandaloneRuntimeModel(ownedHelper: process,
            firmwareService: BundledFirmwareService(run: { try await gate.run($0) }),
            instanceID: instance, ownedStorageSession: session, firmwareRoot: root, ownedInstanceReservation: owner)
        let stop = Task { await model.stop() }
        await gate.waitUntilEntered()

        XCTAssertFalse(process.isRunning)
        let marker = root.appendingPathComponent("instances/\(instance.uuidString.lowercased())/.owner.json")
        let onDisk = try? JSONDecoder().decode(SimulatorInstanceOccupancy.Owner.self, from: Data(contentsOf: marker))
        XCTAssertEqual(onDisk?.appPID, getpid())
        XCTAssertEqual(onDisk?.ownerPID, getpid())
        XCTAssertEqual(onDisk?.helperPID, helperPID)
        XCTAssertThrowsError(try occupancy.checkAvailable()) { error in
            XCTAssertEqual(error as? SimulatorError, .invalidSession("该实例正由另一个 App 会话占用"))
        }

        await gate.release()
        let stopped = await stop.value
        XCTAssertTrue(stopped)
        XCTAssertFalse(FileManager.default.fileExists(atPath: marker.path))
        XCTAssertNoThrow(try occupancy.checkAvailable())
    }

    @MainActor func testConcurrentStopsWaitForOneStorageFinish() async {
        let gate = StorageFinishGate()
        let model = StandaloneRuntimeModel(
            firmwareService: BundledFirmwareService(run: { try await gate.run($0) }),
            instanceID: UUID(), ownedStorageSession: URL(fileURLWithPath: "/private/tmp/authored-storage-session"))
        let first = Task { await model.stop() }
        await gate.waitUntilEntered()
        var secondReturned = false
        let second = Task { let result = await model.stop(); secondReturned = true; return result }
        try? await Task.sleep(for: .milliseconds(50))
        XCTAssertFalse(secondReturned)
        let count = await gate.count()
        XCTAssertEqual(count, 1)
        await gate.release()
        let firstResult = await first.value
        let secondResult = await second.value
        XCTAssertTrue(firstResult)
        XCTAssertTrue(secondResult)
        XCTAssertTrue(model.instanceStorageMessage.contains("已保存"))
    }

    @MainActor func testStorageFinishFailureRemainsRetryable() async {
        let gate = StorageFinishGate()
        let model = StandaloneRuntimeModel(
            firmwareService: BundledFirmwareService(run: { try await gate.run($0) }),
            instanceID: UUID(), ownedStorageSession: URL(fileURLWithPath: "/private/tmp/authored-storage-session"))
        let first = Task { await model.stop() }
        await gate.waitUntilEntered()
        await gate.release(fail: true)
        let failed = await first.value
        XCTAssertFalse(failed)
        XCTAssertTrue(model.instanceStorageMessage.contains("提交未完成"))
        let retried = await model.stop()
        XCTAssertTrue(retried)
        let count = await gate.count()
        XCTAssertEqual(count, 2)
        XCTAssertTrue(model.instanceStorageMessage.contains("已保存"))
    }
}
