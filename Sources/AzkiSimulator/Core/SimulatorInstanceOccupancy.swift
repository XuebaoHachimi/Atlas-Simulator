import Darwin
import Foundation

/// The storage helper takes this same flock itself. Hold it for each ownership
/// decision and marker update, then let the helper perform its own transaction.
nonisolated struct SimulatorInstanceOccupancy: Sendable {
    static let externalMessage = "该实例正由外部 CLI 运行，请直接连接画面或先在 CLI 中停止"
    private static let pendingMessage = "该实例存在未结算的存储事务（pending.json），请先在原会话中完成停机结算"

    let library: URL
    let instanceID: UUID
    private var identifier: String { instanceID.uuidString.lowercased() }
    private var directory: URL { library.appendingPathComponent("instances/" + identifier, isDirectory: true) }
    private var storage: URL { directory.appendingPathComponent("storage", isDirectory: true) }
    private var pending: URL { storage.appendingPathComponent("pending.json") }
    private var marker: URL { directory.appendingPathComponent(".owner.json") }

    struct Owner: Codable, Equatable, Sendable {
        let version: Int
        let owner: String
        let instanceID: String
        let library: String
        let session: String?
        let sessionID: String?
        let appPID: Int32?
        let helperPID: Int32?
        // Bundled Runtime v1 reads the host process under this key.
        let ownerPID: Int32?
        let updatedAt: Double

        init(version: Int, owner: String, instanceID: String, library: String, session: String?,
             sessionID: String?, appPID: Int32? = nil, helperPID: Int32?, updatedAt: Double) {
            self.version = version
            self.owner = owner
            self.instanceID = instanceID
            self.library = library
            self.session = session
            self.sessionID = sessionID
            self.appPID = appPID
            self.helperPID = helperPID
            self.ownerPID = appPID
            self.updatedAt = updatedAt
        }

        func encode(to encoder: Encoder) throws {
            var values = encoder.container(keyedBy: CodingKeys.self)
            try values.encode(version, forKey: .version)
            try values.encode(owner, forKey: .owner)
            try values.encode(instanceID, forKey: .instanceID)
            try values.encode(library, forKey: .library)
            try values.encode(session, forKey: .session)
            try values.encode(sessionID, forKey: .sessionID)
            try values.encodeIfPresent(appPID, forKey: .appPID)
            try values.encode(helperPID, forKey: .helperPID)
            try values.encodeIfPresent(ownerPID, forKey: .ownerPID)
            try values.encode(updatedAt, forKey: .updatedAt)
        }
    }

    func reserve(session: URL?, recoveringAppStorage: Bool = false) throws -> Owner {
        try withLock(requireIdleDirectory: true) {
            try checkVacant(recoveringAppStorage: recoveringAppStorage)
            let owner = Owner(version: 1, owner: "app", instanceID: identifier, library: library.path,
                              session: session?.path, sessionID: nil, appPID: getpid(), helperPID: nil,
                              updatedAt: Date().timeIntervalSince1970)
            try publish(owner)
            return owner
        }
    }

    func refresh(_ owner: Owner, sessionID: UUID, helperPID: Int32? = nil) throws -> Owner {
        try withLock {
            guard try readOwner() == owner else { throw SimulatorError.invalidSession(Self.externalMessage) }
            if try exists(pending) {
                guard let session = owner.session, try pendingSession() == session else {
                    throw SimulatorError.invalidSession(Self.pendingMessage)
                }
            }
            let replacement = Owner(version: owner.version, owner: owner.owner, instanceID: identifier,
                                    library: library.path, session: owner.session, sessionID: sessionID.uuidString.lowercased(),
                                    appPID: owner.appPID ?? owner.ownerPID, helperPID: helperPID ?? owner.helperPID,
                                    updatedAt: Date().timeIntervalSince1970)
            try publish(replacement)
            return replacement
        }
    }

    /// The Runtime admits its parent App's explicit reset under a session-less
    /// claim. Other maintenance still sees the live App process as owner.
    func reserveReset(_ owner: Owner) throws -> Owner {
        let appPID = owner.appPID ?? owner.ownerPID
        guard owner.owner == "app", appPID == getpid(), !Self.isLiveProcess(owner.helperPID) else {
            throw SimulatorError.invalidSession("实例仍被占用，无法重置")
        }
        let reservation = Owner(version: owner.version, owner: owner.owner, instanceID: identifier,
                                library: library.path, session: nil, sessionID: nil, appPID: appPID,
                                helperPID: nil, updatedAt: Date().timeIntervalSince1970)
        try replaceOwner(owner, with: reservation)
        return reservation
    }

    func restoreReservation(_ owner: Owner, replacing reservation: Owner) throws {
        try replaceOwner(reservation, with: owner)
    }

    private func replaceOwner(_ owner: Owner, with replacement: Owner) throws {
        try withLock {
            guard try readOwner() == owner else { throw SimulatorError.invalidSession("实例占用标记已变化") }
            try publish(replacement)
        }
    }

    func release(_ owner: Owner) throws {
        try withLock {
            guard try !exists(pending) else { throw SimulatorError.invalidSession(Self.pendingMessage) }
            guard let current = try readOwner() else { return }
            guard current == owner else { throw SimulatorError.invalidSession("实例占用标记已变化") }
            guard unlink(marker.path) == 0 || errno == ENOENT else {
                throw SimulatorError.transport("无法清理实例占用标记（errno \(errno)）")
            }
        }
    }

    /// Drop the record and move its data together under the storage lock. A
    /// private, fresh UUID lets the existing discard helper clean up without
    /// ever opening a replacement instance at the original pathname.
    func retire(removingRecord: () throws -> Void) throws -> UUID {
        try withLock(requireIdleDirectory: true) {
            try checkVacant()
            try removingRecord()
            let retired = UUID()
            let target = directory.deletingLastPathComponent().appendingPathComponent(retired.uuidString.lowercased())
            guard renameatx_np(AT_FDCWD, directory.path, AT_FDCWD, target.path, UInt32(RENAME_EXCL)) == 0 else {
                throw SimulatorError.transport("实例记录已删除，无法移出实例数据目录（errno \(errno)）")
            }
            return retired
        }
    }

    func checkAvailable() throws {
        try withLock(requireIdleDirectory: true) { try checkVacant() }
    }

    private func withLock<T>(requireIdleDirectory: Bool = false, _ body: () throws -> T) throws -> T {
        try StandaloneSandboxFiles.ensureLibrary(storage)
        let instanceFD = Darwin.open(directory.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY | O_CLOEXEC)
        guard instanceFD >= 0 else { throw SimulatorError.unsafeFile("无法打开实例数据目录") }
        defer { Darwin.close(instanceFD) }
        let storageFD = openat(instanceFD, "storage", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard storageFD >= 0 else { throw SimulatorError.unsafeFile("无法打开实例存储目录") }
        defer { Darwin.close(storageFD) }
        let fd = Self.openLock(in: storageFD)
        guard fd >= 0 else { throw SimulatorError.unsafeFile("无法安全打开实例存储锁") }
        defer { Darwin.close(fd) }
        var info = stat(), visible = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_uid == geteuid(),
              info.st_mode & 0o7777 == 0o600, info.st_nlink == 1, info.st_size == 0 else {
            throw SimulatorError.unsafeFile("实例存储锁权限或类型无效")
        }
        for (descriptor, path) in [(instanceFD, directory.path), (storageFD, storage.path)] {
            var held = stat(), current = stat()
            guard fstat(descriptor, &held) == 0, held.st_uid == geteuid(), held.st_mode & 0o7777 == 0o700,
                  lstat(path, &current) == 0, held.st_dev == current.st_dev, held.st_ino == current.st_ino else {
                throw SimulatorError.unsafeFile("实例数据目录身份或权限无效")
            }
        }
        guard flock(fd, LOCK_EX | LOCK_NB) == 0 else {
            if errno == EWOULDBLOCK { throw SimulatorError.invalidSession(Self.externalMessage) }
            throw SimulatorError.transport("无法取得实例存储锁（errno \(errno)）")
        }
        guard lstat(storage.appendingPathComponent(".lock").path, &visible) == 0,
              visible.st_dev == info.st_dev, visible.st_ino == info.st_ino else {
            throw SimulatorError.unsafeFile("实例存储锁已被替换")
        }
        // CLI holds a directory flock while its own preparation/teardown
        // invokes Runtime, which locks storage/.lock independently.
        if requireIdleDirectory, flock(instanceFD, LOCK_EX | LOCK_NB) != 0 {
            if errno == EWOULDBLOCK { throw SimulatorError.invalidSession(Self.externalMessage) }
            throw SimulatorError.transport("无法取得实例操作锁（errno \(errno)）")
        }
        return try body()
    }

    private static func openLock(in storage: Int32) -> Int32 {
        let flags = O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC
        for _ in 0..<5 {
            let existing = openat(storage, ".lock", flags)
            if existing >= 0 || errno != ENOENT { return existing }
            let created = openat(storage, ".lock", flags | O_CREAT | O_EXCL, 0o600)
            if created >= 0 || errno != EEXIST { return created }
        }
        return -1
    }

    private func checkVacant(recoveringAppStorage: Bool = false) throws {
        if let owner = try readOwner(), isLive(owner) {
            throw SimulatorError.invalidSession(owner.owner == "cli" ? Self.externalMessage : "该实例正由另一个 App 会话占用")
        }
        if try exists(pending) {
            let session = try? pendingSession()
            if let session, Self.hasLiveControlSocket(session) { throw SimulatorError.invalidSession(Self.externalMessage) }
            guard recoveringAppStorage, let session,
                  session.hasPrefix("/private/tmp/azki-b-"), session.hasSuffix("/session") else {
                throw SimulatorError.invalidSession(Self.pendingMessage)
            }
        }
    }

    private func pendingSession() throws -> String? {
        let data = try StandaloneSandboxFiles.regular(pending, limit: 131_072, privateOnly: true)
        return try JSONDecoder().decode(SimulatorJSON.self, from: data)["sessionRoot"]?.string
    }

    private func readOwner() throws -> Owner? {
        guard try exists(marker) else { return nil }
        let data = try StandaloneSandboxFiles.regular(marker, limit: 8_192, privateOnly: true)
        let owner = try JSONDecoder().decode(Owner.self, from: data)
        guard owner.version == 1, ["app", "cli"].contains(owner.owner), owner.instanceID == identifier,
              owner.library == library.path, owner.updatedAt.isFinite, owner.updatedAt > 0,
              owner.appPID.map({ $0 > 1 }) ?? true, owner.ownerPID.map({ $0 > 1 }) ?? true,
              owner.appPID == nil || owner.ownerPID == nil || owner.appPID == owner.ownerPID,
              owner.helperPID.map({ $0 > 1 }) ?? true,
              owner.sessionID.map({ UUID(uuidString: $0) != nil }) ?? true else {
            throw SimulatorError.unsafeFile("实例占用标记无效")
        }
        return owner
    }

    private func publish(_ owner: Owner) throws {
        let stage = directory.appendingPathComponent(".owner-" + UUID().uuidString.lowercased() + ".tmp")
        _ = try StandaloneSandboxFiles.writeExclusive(JSONEncoder().encode(owner), to: stage)
        defer { _ = unlink(stage.path) }
        guard rename(stage.path, marker.path) == 0 else {
            throw SimulatorError.transport("无法登记实例占用标记（errno \(errno)）")
        }
    }

    private func exists(_ url: URL) throws -> Bool {
        var info = stat()
        if lstat(url.path, &info) == 0 { return true }
        if errno == ENOENT { return false }
        throw SimulatorError.unsafeFile("无法检查实例占用文件")
    }

    private func isLive(_ owner: Owner) -> Bool {
        if Self.isLiveProcess(owner.appPID ?? owner.ownerPID) || Self.isLiveProcess(owner.helperPID) { return true }
        if let session = owner.session, Self.hasLiveControlSocket(session) { return true }
        // A CLI may publish its claim before it has a helper PID or socket.
        return owner.owner == "cli" && owner.helperPID == nil && Date().timeIntervalSince1970 - owner.updatedAt < 120
    }

    private static func isLiveProcess(_ pid: Int32?) -> Bool {
        guard let pid else { return false }
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        return proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size
            && info.pbi_uid == geteuid() && info.pbi_status != SZOMB
    }

    private static func hasLiveControlSocket(_ session: String) -> Bool {
        guard let root = try? StandaloneSandboxFiles.canonicalURL(session),
              (try? StandaloneSandboxFiles.directory(root, privateOnly: true)) != nil else { return false }
        let path = root.appendingPathComponent("control.sock").path
        var before = stat(), after = stat()
        guard lstat(path, &before) == 0, before.st_mode & S_IFMT == S_IFSOCK,
              before.st_uid == geteuid(), before.st_mode & 0o7777 == 0o600 else {
            return false
        }
        do {
            let fd = try SimulatorSessionConnection.connectPeer(path, deadline: ProcessInfo.processInfo.systemUptime + 0.15)
            Darwin.close(fd)
        } catch is SimulatorConnectionTimeout { return true }
        catch { return false }
        return lstat(path, &after) == 0 && before.st_dev == after.st_dev && before.st_ino == after.st_ino
    }
}
