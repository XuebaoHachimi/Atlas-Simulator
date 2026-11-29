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
            "package_name": .string(package), "version_code": .integer(17),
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

    @Test(arguments: [Int64(9_007_199_254_740_992), Int64.max])
    func testQuickAppReadbackUsesExactJSONVersionCode(version: Int64) async throws {
        let model = SimulatorGuestOperationsModel()
        let operation = UUID().uuidString.lowercased()
        let package = "com.example.test"
        let mismatchedVersion = version == .max ? version - 1 : version + 1
        var savedVersion = mismatchedVersion
        model.configure(hostSessionID: UUID(), available: true, packagesAvailable: false, command: { name, _ in
            let fields = """
            "operationID":"\(operation)","kind":"install","state":"completed",
            "phase":"completed","packageKind":"quickapp","packageID":"\(package)"
            """
            let result: String
            if name == "guest-status" {
                result = """
                {"profileID":"fixture","backendKind":"guest","sessionID":"peer","generation":2,
                 "authenticated":true,"transportReady":true,"operation":{\(fields)}}
                """
            } else {
                #expect(name == "guest-operation")
                result = """
                {\(fields),"receipt":{
                  "operationID":"\(operation)","backendKind":"guest","state":"completed","packageKind":"quickapp",
                  "guestInstallerAccepted":true,"guestInstalled":true,
                  "inventoryReadback":{"package_name":"\(package)","version_code":\(version),"actual_fingerprint":"aabbcc"},
                  "readbackReceipt":{"operationID":"\(operation)","package_name":"\(package)",
                    "version_code":\(savedVersion),"actual_fingerprint":"aabbcc"},
                  "afterInventory":[{"id":"\(package)","name":"Test","version":\(version),"fingerprint":"aabbcc"}]}}
                """
            }
            let response = Data("{\"ok\":true,\"result\":\(result)}".utf8)
            return try JSONDecoder().decode(SimulatorBridgeResponse.self, from: response).checkedResult()
        }, install: { _, _, _ in
            Issue.record("Readback verification must not reinstall")
            return .null
        })
        defer { model.invalidate() }

        await model.refresh()
        #expect(model.errorMessage?.contains("应用安装回执未通过核对") == true)
        #expect(model.resultMessage == nil)
        savedVersion = version
        await model.refresh()
        #expect(model.resultMessage == "应用已安装")
        #expect(model.errorMessage == nil)
        #expect(model.applications.first?.version == Int(version))
    }
}
