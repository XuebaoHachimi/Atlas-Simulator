import Foundation
import Testing
@testable import AzkiSimulator

@MainActor
struct SimulatorGuestOperationsTests {
    @Test
    func testQuickAppReadbackFailureRetriesOriginalOperationUntilProofMatches() async {
        let model = SimulatorGuestOperationsModel()
        let operation = UUID().uuidString.lowercased()
        let package = "com.example.test"
        let pending = "readback-persistence-failed"
        let readback: [String: SimulatorJSON] = [
            "package_name": .string(package), "version_code": .number(17),
            "actual_fingerprint": .string("aabbcc")
        ]
        var phase = pending
        var saved: SimulatorJSON?
        var askedFor: [String] = []
        model.configure(hostSessionID: UUID(), available: true, packagesAvailable: false, command: { name, arguments in
            let fields: [String: SimulatorJSON] = [
                "operationID": .string(operation), "kind": .string("install"), "state": .string("completed"),
                "phase": .string(phase), "packageKind": .string("quickapp"), "packageID": .string(package)
            ]
            if name == "guest-status" {
                return .object(["profileID": .string("fixture"), "backendKind": .string("guest"),
                                "sessionID": .string("peer"), "generation": .number(2),
                                "authenticated": .bool(true), "transportReady": .bool(true),
                                "operation": .object(fields)])
            }
            #expect(name == "guest-operation")
            askedFor.append(arguments["operationID"]?.string ?? "")
            var receipt: [String: SimulatorJSON] = [
                "operationID": .string(operation), "backendKind": .string("guest"), "state": .string("completed"),
                "packageKind": .string("quickapp"), "guestInstallerAccepted": .bool(true), "guestInstalled": .bool(true),
                "inventoryReadback": .object(readback)
            ]
            if phase == pending { receipt["readbackPersistence"] = .object(["state": .string("failed")]) }
            if let saved { receipt["readbackReceipt"] = saved }
            return .object(fields.merging(["receipt": .object(receipt)]) { _, new in new })
        }, install: { _, _, _ in
            Issue.record("Retry must query the original operation")
            return .null
        })
        defer { model.invalidate() }
        await model.refresh()
        #expect(model.operationID == operation)
        #expect(model.resultMessage == "设备已安装，回执待保存")
        #expect(model.isBusy)
        await model.refresh()
        phase = "completed"
        saved = .object(readback.merging(["operationID": .string(UUID().uuidString)]) { _, new in new })
        await model.refresh()
        #expect(model.operationPhase == pending)
        #expect(model.errorMessage != nil)
        saved = .object(readback.merging(["operationID": .string(operation)]) { _, new in new })
        await model.refresh()
        #expect(model.resultMessage == "应用已安装")
        #expect(model.errorMessage == nil)
        #expect(!model.isBusy)
        await model.refresh()
        #expect(askedFor == Array(repeating: operation, count: 4))
    }
}
