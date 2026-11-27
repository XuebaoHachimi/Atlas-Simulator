import Darwin
import Foundation

nonisolated struct ExternalSimulatorSession: Equatable, Sendable {
    let directory: URL
    let sessionID: UUID
    let instanceID: UUID
    let profileID: String
}

/// Discover only persistent CLI sessions, using the same authenticated control
/// channel as the display. This scanner never writes to the session.
nonisolated struct ExternalSessionScanner: Sendable {
    static let defaultTemporaryRoot = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
    let libraryRoot: URL
    let temporaryRoot: URL

    init(libraryRoot: URL = SimulatorDataLocations.firmwareRoot, temporaryRoot: URL = Self.defaultTemporaryRoot) {
        self.libraryRoot = libraryRoot
        self.temporaryRoot = temporaryRoot
    }

    func scan(instanceIDs: Set<UUID>) async -> [UUID: ExternalSimulatorSession] {
        guard !instanceIDs.isEmpty,
              let names = try? FileManager.default.contentsOfDirectory(atPath: temporaryRoot.path) else { return [:] }
        var found: [UUID: ExternalSimulatorSession] = [:]
        for name in names.sorted() where Self.isCLIContainer(name) {
            if Task.isCancelled { break }
            let directory = temporaryRoot.appendingPathComponent(name).appendingPathComponent("session", isDirectory: true)
            guard let item = try? descriptor(at: directory), instanceIDs.contains(item.instanceID),
                  found[item.instanceID] == nil,
                  let verified = try? await connect(item) else { continue }
            found[item.instanceID] = item
            await verified.connection.close()
        }
        return found
    }

    func connect(at directory: URL, expectedSessionID: UUID, expectedInstanceID: UUID) async throws
        -> (connection: SimulatorSessionConnection, status: SimulatorJSON) {
        let expected = try descriptor(at: directory)
        guard expected.sessionID == expectedSessionID, expected.instanceID == expectedInstanceID else {
            throw SimulatorError.invalidSession("CLI 会话或实例标识已变化")
        }
        return try await connect(expected)
    }

    private func connect(_ expected: ExternalSimulatorSession) async throws
        -> (connection: SimulatorSessionConnection, status: SimulatorJSON) {
        let directory = expected.directory
        let connection = try SimulatorSessionConnection(directoryURL: directory, borrowed: true)
        do {
            guard connection.manifest.id == expected.sessionID else { throw SimulatorError.disconnected }
            let status = try await connection.command("status", timeoutSeconds: 0.5)
            guard status["id"]?.string.flatMap(UUID.init(uuidString:)) == expected.sessionID,
                  status["state"]?.string == "running", status["hostProcessRunning"]?.bool != false,
                  status["profileID"]?.string.map({ $0 == expected.profileID }) ?? true,
                  status["sessionRoot"]?.string.map({ $0 == directory.path }) ?? true,
                  status["libraryRoot"]?.string.map({ $0 == libraryRoot.path }) ?? true,
                  try descriptor(at: directory) == expected else {
                throw SimulatorError.invalidSession("CLI 会话已停止或身份发生变化")
            }
            return (connection, status)
        } catch {
            await connection.close()
            throw error
        }
    }

    static func isCLIContainer(_ name: String) -> Bool {
        name.range(of: #"^atl-[0-9a-f]{8}$"#, options: .regularExpression) != nil
    }

    private func descriptor(at directory: URL) throws -> ExternalSimulatorSession {
        let container = directory.deletingLastPathComponent()
        guard directory.isFileURL, directory.lastPathComponent == "session",
              container.deletingLastPathComponent().path == temporaryRoot.path,
              Self.isCLIContainer(container.lastPathComponent) else {
            throw SimulatorError.invalidSession("请选择本机 CLI 会话目录")
        }
        for path in [container, directory] {
            let info = try StandaloneSandboxFiles.directory(path, privateOnly: true)
            guard info.st_mode & 0o7777 == 0o700 else { throw SimulatorError.unsafeFile("CLI 会话目录须为 0700") }
        }
        let bytes = try StandaloneSandboxFiles.regular(directory.appendingPathComponent("session.json"),
                                                       limit: 16_384, privateOnly: true)
        let manifest = try SimulatorSessionManifest.decode(bytes)
        let value = try JSONDecoder().decode(Descriptor.self, from: bytes)
        let library = value.instanceStorage.libraryRoot ?? value.libraryRoot
        guard value.directory == directory.path, FirmwareLibraryValidation.identifier(value.profileID),
              library == libraryRoot.path,
              value.libraryRoot == nil || value.libraryRoot == library,
              value.instanceStorage.sessionRoot == nil || value.instanceStorage.sessionRoot == directory.path,
              value.instanceStorage.profileID == nil || value.instanceStorage.profileID == value.profileID else {
            throw SimulatorError.invalidSession("CLI 会话的目录、固件或固件库不匹配")
        }
        return ExternalSimulatorSession(directory: directory, sessionID: manifest.id,
                                        instanceID: value.instanceStorage.instanceID, profileID: value.profileID)
    }

    private struct Descriptor: Decodable {
        struct Binding: Decodable {
            let instanceID: UUID
            let libraryRoot: String?
            let profileID: String?
            let sessionRoot: String?
        }
        let directory: String
        let profileID: String
        let libraryRoot: String?
        let instanceStorage: Binding
    }
}
