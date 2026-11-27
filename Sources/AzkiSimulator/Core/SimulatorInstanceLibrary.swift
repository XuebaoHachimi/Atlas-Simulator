import Foundation
import Observation

@MainActor @Observable
final class SimulatorInstanceContext: Identifiable {
    let id: UUID
    var record: SimulatorInstanceRecord
    private(set) var isRemovedFromDisk = false
    var isDeleting = false
    let runtime: StandaloneRuntimeModel
    let sharing = HostStatusSharingModel()
    let recording = SimulatorRecordingModel()
    let bluetooth: BluetoothExternalSession
    let guestOperations = SimulatorGuestOperationsModel()
    let logStream = SimulatorLogStreamModel()
    /// Set by Run in the menu/toolbar when the selected firmware still needs a fingerprint review.
    var runReview: SimulatorRunReview?
    private var diskPreferencesPending = false
    var allowsOwnershipActions: Bool { !isRemovedFromDisk && !isDeleting && !runtime.isBorrowedExternalSession }
    var retainsRuntime: Bool {
        runtime.isBusy || runtime.isServing || runtime.hasInstanceReservation || runtime.runtimeSession.isRunning
            || runtime.runtimeSession.isConnecting
            || sharing.isSharing || sharing.isBusy || sharing.sessionURL != nil
    }

    init(record: SimulatorInstanceRecord, maximumRuntimeSeconds: Int = StandaloneRunLimits.unlimited,
         firmwareRoot: URL = SimulatorDataLocations.firmwareRoot, runtime: StandaloneRuntimeModel? = nil) {
        self.id = record.id
        self.record = record
        self.runtime = runtime ?? StandaloneRuntimeModel(maximumRuntimeSeconds: maximumRuntimeSeconds,
            modelConstraint: record.model, instanceID: record.id, firmwareRoot: firmwareRoot)
        let session = self.runtime.runtimeSession
        bluetooth = BluetoothExternalSession { [weak session] request in
            guard let session else { throw SimulatorError.disconnected }
            return try await session.externalBluetooth(request)
        }
        applyDiskPreferences()
    }

    func reconcile(_ updated: SimulatorInstanceRecord?) {
        isRemovedFromDisk = updated == nil
        runtime.isInstanceRecordRemoved = isRemovedFromDisk
        if let updated, record != updated {
            diskPreferencesPending = diskPreferencesPending || record.selectedProfileID != updated.selectedProfileID
                || record.virtualIdentity != updated.virtualIdentity || record.skipOOBE != updated.skipOOBE
                || record.bluetoothMode != updated.bluetoothMode || record.esp32Port != updated.esp32Port
            record = updated
        }
        applyDeferredDiskPreferences()
    }

    func applyDeferredDiskPreferences() {
        guard diskPreferencesPending, !isRemovedFromDisk, !runtime.isBusy, !runtime.isServing,
              runtime.runtimeSession.manifest == nil, !runtime.runtimeSession.isConnecting else { return }
        applyDiskPreferences()
        diskPreferencesPending = false
    }

    private func applyDiskPreferences() {
        runtime.applyDiskProfileSelection(record.selectedProfileID)
        runtime.virtualIdentity = record.virtualIdentity
        runtime.skipOOBE = record.skipOOBE ?? true
        runtime.bluetoothMode = record.bluetoothMode ?? .virtual
        runtime.esp32Port = record.esp32Port ?? ""
    }
}

struct SimulatorRunReview: Identifiable {
    let id = UUID()
    let summary: String
    let runLimitSeconds: Int
}

/// Instance ownership is independent from selection: changing the sidebar never
/// stops another runtime or borrows another instance's session/IPC endpoints.
@MainActor @Observable
final class SimulatorInstanceLibrary {
    private(set) var instances: [SimulatorInstanceContext] = []
    /// The sidebar selection survives relaunches (a convenience, not state).
    var selectedID: UUID? {
        didSet { if oldValue != selectedID { UserDefaults.standard.set(selectedID?.uuidString, forKey: Self.selectionKey) } }
    }
    var errorMessage: String?
    private(set) var storageAvailable = true
    /// Set by the New menu command (⌘N); the manager view presents the sheet.
    var creationRequested = false
    var requestedIdentityID: UUID?
    var requestedResetID: UUID?
    var requestedDeleteID: UUID?
    let catalog: StandaloneRuntimeModel
    @ObservationIgnored private let store: SimulatorInstanceRecordStore
    @ObservationIgnored private let externalScanner: ExternalSessionScanner
    @ObservationIgnored private var processedStamp: SimulatorInstanceRecordStore.DocumentStamp?
    @ObservationIgnored private var scanningSessions = false
    private(set) var externalSessions: [UUID: ExternalSessionMatch] = [:]
    @ObservationIgnored private let maximumRuntimeSeconds: Int
    @ObservationIgnored private var launchMaintenance: Task<Void, Never>?
    private static let selectionKey = "AzkiSimulator.selectedInstanceID"
    /// Upper bound for stopping one instance. The reaper, broker and storage
    /// commit are each bounded; this guards the sum and any unknown hang.
    static let stopTimeoutSeconds = 45.0

    init(store: SimulatorInstanceRecordStore = SimulatorInstanceRecordStore(),
         maximumRuntimeSeconds: Int = StandaloneRunLimits.unlimited,
         catalog: StandaloneRuntimeModel? = nil, firmwareRoot: URL = SimulatorDataLocations.firmwareRoot) {
        self.store = store
        self.maximumRuntimeSeconds = maximumRuntimeSeconds
        self.catalog = catalog ?? StandaloneRuntimeModel()
        self.externalScanner = ExternalSessionScanner(libraryRoot: firmwareRoot)
        loadInstances()
    }

    private func loadInstances() {
        do {
            let saved = UserDefaults.standard.string(forKey: Self.selectionKey).flatMap(UUID.init(uuidString:))
            let snapshot = try store.loadStamped()
            reconcile(snapshot.records)
            processedStamp = snapshot.stamp
            storageAvailable = true
            storageFailure = nil
            selectedID = instances.contains { $0.id == saved } ? saved : instances.first?.id
        } catch {
            storageAvailable = false
            // Shown inline in the empty state with a retry, not as a modal.
            storageFailure = "无法读取设备实例：\(error.localizedDescription)"
        }
    }

    /// Why the instance list could not be read; nil when storage is usable.
    private(set) var storageFailure: String?

    /// Retry reading the instance list after a transient failure (e.g. a
    /// locked or briefly unavailable data folder). Never rewrites the file.
    func reloadInstances() {
        guard !storageAvailable else { return }
        storageFailure = nil
        loadInstances()
        if storageAvailable { beginLaunchMaintenance(force: true) }
    }

    func refreshInstances() {
        runtimeStateChanged()
        guard let stamp = store.currentStamp(), stamp != processedStamp else { return }
        if !storageAvailable { reloadInstances(); return }
        guard let snapshot = try? store.loadStamped() else { return }
        reconcile(snapshot.records)
        processedStamp = snapshot.stamp
    }

    func refreshExternalSessions() async {
        guard !scanningSessions else { return }
        scanningSessions = true
        defer { scanningSessions = false }
        let ids = Set(instances.filter { !$0.isRemovedFromDisk }.map(\.id))
        let scanner = externalScanner
        let found = await Task.detached(priority: .utility) { await scanner.scan(instanceIDs: ids) }.value
        let current = Set(instances.filter { !$0.isRemovedFromDisk }.map(\.id))
        let verified = found.filter { current.contains($0.key) }
        if externalSessions != verified { externalSessions = verified }
    }

    func runtimeStateChanged() {
        for instance in instances { instance.applyDeferredDiskPreferences() }
        let expired = instances.filter { $0.isRemovedFromDisk && !$0.retainsRuntime }
        if !expired.isEmpty {
            for instance in expired { instance.runtime.detach() }
            let ids = Set(expired.map(\.id))
            instances.removeAll { ids.contains($0.id) }
            repairSelection()
        }
    }

    private func reconcile(_ records: [SimulatorInstanceRecord]) {
        var existing = Dictionary(uniqueKeysWithValues: instances.map { ($0.id, $0) })
        var next = records.map { record in
            if let context = existing.removeValue(forKey: record.id) {
                context.reconcile(record)
                return context
            }
            let context = SimulatorInstanceContext(record: record, maximumRuntimeSeconds: maximumRuntimeSeconds,
                                                   firmwareRoot: externalScanner.libraryRoot)
            context.runtime.onUserProfileSelection = { [weak self, weak context] original, selected in
                guard let self, let context else { return }
                try self.persistSelection(context, replacing: original, with: selected)
            }
            context.runtime.onIdle = { [weak self] in self?.runtimeStateChanged() }
            return context
        }
        for context in instances where existing[context.id] != nil {
            context.reconcile(nil)
            if context.retainsRuntime { next.append(context) }
            else { context.runtime.detach() }
        }
        if instances.map(\.id) != next.map(\.id) { instances = next }
        repairSelection()
    }

    private func repairSelection() {
        if !instances.contains(where: { $0.id == selectedID }) { selectedID = instances.first?.id }
    }

    private func applyMutation(_ transform: (inout [SimulatorInstanceRecord]) throws -> Void) throws {
        let records = try store.mutate { records in
            try transform(&records)
            return records
        }
        reconcile(records)
    }

    private func updateRecord(_ id: UUID, basedOn baseline: SimulatorInstanceRecord? = nil,
                              _ transform: (inout SimulatorInstanceRecord) throws -> Void) throws {
        guard storageAvailable else { throw SimulatorInstanceStoreError.unsafe("实例存储不可用") }
        guard let instance = instances.first(where: { $0.id == id }), instance.allowsOwnershipActions else {
            throw SimulatorInstanceStoreError.invalid("当前实例无法修改")
        }
        let original = baseline ?? instance.record
        guard original.id == id else { throw SimulatorInstanceStoreError.invalid("编辑副本的实例标识不匹配") }
        var edited = original
        try transform(&edited)
        do {
            try applyMutation { records in
                guard let index = records.firstIndex(where: { $0.id == id }) else {
                    throw SimulatorInstanceStoreError.invalid("实例已从磁盘移除")
                }
                var current = records[index]
                func merge<Value: Equatable>(_ field: WritableKeyPath<SimulatorInstanceRecord, Value>, _ name: String) throws {
                    let previous = original[keyPath: field]
                    let next = edited[keyPath: field]
                    guard next != previous else { return }
                    guard current[keyPath: field] == previous else { throw SimulatorInstanceStoreError.conflict(name) }
                    current[keyPath: field] = next
                }
                try merge(\.name, "实例名称")
                try merge(\.selectedProfileID, "固件选择")
                try merge(\.virtualIdentity, "虚拟设备身份")
                try merge(\.skipOOBE, "跳过首次设置")
                try merge(\.bluetoothMode, "蓝牙连接方式")
                try merge(\.esp32Port, "ESP32 串口")
                records[index] = current
            }
        } catch SimulatorInstanceStoreError.conflict(let field) {
            refreshInstances()
            throw SimulatorInstanceStoreError.conflict(field)
        }
    }

    /// Once per launch: remove stale session roots, then let every instance
    /// repair its own folder. Each step is non-fatal and scoped to its
    /// instance; a failure never blocks the list or other instances.
    func beginLaunchMaintenance(force: Bool = false) {
        guard launchMaintenance == nil || force else { return }
        if StandaloneRuntimeModel.launchCleanup == nil {
            let catalog = catalog
            StandaloneRuntimeModel.launchCleanup = Task { @MainActor in
                await catalog.cleanupStaleSessions()
            }
        }
        let targets = instances
        launchMaintenance = Task { @MainActor in
            // The library-wide pass settles each instance once; per-instance
            // resets must not race it for the same storage lock.
            await StandaloneRuntimeModel.waitForLaunchCleanup()
            await withTaskGroup(of: Void.self) { group in
                for instance in targets { group.addTask { @MainActor in await instance.runtime.resetAtLaunch() } }
            }
        }
    }

    var runningCount: Int { instances.filter { $0.runtime.isServing || $0.runtime.runtimeSession.isRunning }.count }
    var selected: SimulatorInstanceContext? { instances.first { $0.id == selectedID } }
    /// Hardware presets come from the built-in device metadata. Firmware is
    /// always the user's own import, so a preset never implies a version.
    var deviceModels: [BundledDevicePreset] {
        let tail: [String: Int] = ["miwear.watch.p65": 0, "miwear.watch.q65": 1]
        let sorted = catalog.devicePresets.sorted {
            let left = tail[$0.model]
            let right = tail[$1.model]
            if (left != nil) != (right != nil) { return left == nil }
            if let left, let right, left != right { return left < right }
            return $0.displayName.localizedStandardCompare($1.displayName) == .orderedAscending
        }
        // The Genshin edition belongs directly below the ceramic edition,
        // not wherever localized display-name order happens to place it.
        guard let genshin = sorted.first(where: { $0.model == "miwear.watch.q66ys" }) else { return sorted }
        var result = sorted.filter { $0.model != "miwear.watch.q66ys" }
        if let ceramicIndex = result.firstIndex(where: { $0.model == "miwear.watch.q66tc" }) {
            result.insert(genshin, at: result.index(after: ceramicIndex))
        } else {
            result.append(genshin)
        }
        return result
    }

    @discardableResult func create(model: String, name: String) -> SimulatorInstanceContext? {
        do { return try createNamed(model: model, name: name) }
        catch { errorMessage = "无法创建实例：\(error.localizedDescription)"; return nil }
    }

    /// Both naming operations validate/save a candidate document before changing
    /// observable objects. Failure leaves the sheet draft and original data intact.
    @discardableResult func createNamed(model: String, name: String, identity: SimulatorVirtualIdentity? = nil, skipOOBE: Bool = true) throws -> SimulatorInstanceContext {
        guard storageAvailable else { throw SimulatorInstanceStoreError.unsafe("实例存储不可用") }
        guard deviceModels.contains(where: { $0.model == model }) else {
            throw SimulatorInstanceStoreError.invalid("请选择目录中的设备型号")
        }
        let id = UUID()
        let identity = try (identity ?? .generated(for: id)).validated(model: model)
        let record = SimulatorInstanceRecord(id: id, name: name.trimmingCharacters(in: .whitespacesAndNewlines),
            model: model, selectedProfileID: nil, createdAt: Date(), virtualIdentity: identity, skipOOBE: skipOOBE)
        try applyMutation { $0.append(record) }
        selectedID = id
        return instances.first { $0.id == id }!
    }

    func rename(_ id: UUID, name: String, basedOn baseline: SimulatorInstanceRecord? = nil) throws {
        try updateRecord(id, basedOn: baseline) { $0.name = name.trimmingCharacters(in: .whitespacesAndNewlines) }
    }

    /// Delete one instance: stop it, drop its record, then remove its own data.
    /// Imported firmware belongs to the library and is never touched here.
    @discardableResult func delete(_ id: UUID) async -> Bool {
        guard storageAvailable else { errorMessage = "实例存储不可用"; return false }
        guard let instance = instances.first(where: { $0.id == id }), let occupancy = instance.runtime.occupancy,
              !instance.isRemovedFromDisk, !instance.isDeleting else { return false }
        if instance.runtime.isBorrowedExternalSession {
            errorMessage = SimulatorInstanceOccupancy.externalMessage
            return false
        }
        instance.isDeleting = true
        defer { instance.isDeleting = false }
        if !instance.runtime.hasInstanceReservation {
            do { try occupancy.checkAvailable() }
            catch { errorMessage = "无法删除实例：\(error.localizedDescription)"; return false }
        }
        // A starting, checking or running instance is stopped first; stop()
        // also cancels its in-flight helper commands.
        if instance.retainsRuntime || instance.runtime.runtimeSession.isAttached {
            guard await Self.stopInstance(instance) else {
                errorMessage = "未能确认「\(instance.record.name)」已停止，实例未删除。请稍后重试，或先对它使用「重置实例」。"
                return false
            }
        }
        // The record goes first: a failed cleanup must not leave a record that
        // points at data which is already gone.
        let retiredID: UUID
        do {
            retiredID = try occupancy.retire {
                try applyMutation { $0.removeAll { $0.id == id } }
            }
        } catch { errorMessage = "无法删除实例：\(error.localizedDescription)"; return false }
        if !(await instance.runtime.discardInstanceData(retiredID: retiredID)) { errorMessage = instance.runtime.errorMessage }
        return true
    }

    func retireUnregisteredData(_ id: UUID) throws -> UUID {
        guard storageAvailable, instances.first(where: { $0.id == id })?.retainsRuntime != true else {
            throw SimulatorInstanceStoreError.unsafe("实例仍在使用，或实例列表不可用")
        }
        let occupancy = SimulatorInstanceOccupancy(library: externalScanner.libraryRoot, instanceID: id)
        return try occupancy.retire {
            guard try !store.load().contains(where: { $0.id == id }) else {
                throw SimulatorInstanceStoreError.invalid("该实例已登记，请从实例列表删除")
            }
        }
    }

    /// Recovery for one instance: stop it and reset its runtime state. Errors
    /// stay on that instance; the list and other instances are unaffected.
    func resetInstance(_ id: UUID) async {
        guard let instance = instances.first(where: { $0.id == id }), !instance.isRemovedFromDisk,
              !instance.isDeleting, !instance.runtime.isBorrowedExternalSession else { return }
        instance.bluetooth.stop()
        await instance.recording.stop()
        _ = await instance.sharing.disable()
        _ = await SimulatorDeadline.bounded(Self.stopTimeoutSeconds + 30, fallback: false) {
            await instance.runtime.resetInstance()
        }
    }

    /// Stop one instance's external connections and core, bounded in time.
    static func stopInstance(_ instance: SimulatorInstanceContext) async -> Bool {
        await SimulatorDeadline.bounded(stopTimeoutSeconds, fallback: false) {
            instance.bluetooth.stop()
            await instance.recording.stop()
            guard await instance.sharing.disable() else { return false }
            let stopped = await instance.runtime.stop()
            if stopped { instance.runtime.detach() }
            return stopped
        }
    }

    func defaultName(for model: String) -> String {
        let title = deviceModels.first(where: { $0.model == model }).map(Self.deviceName) ?? model
        return "\(title) \(instances.count + 1)"
    }

    /// Non-blocking toast notice displayed softly in the active stage.
    var toastMessage: String?
    var toastIsError = false
    @ObservationIgnored private var toastTask: Task<Void, Never>?

    func showToast(_ message: String, isError: Bool = false, durationSeconds: Double = 3.2) {
        toastTask?.cancel()
        toastMessage = message
        toastIsError = isError
        toastTask = Task { @MainActor [weak self] in
            try? await Task.sleep(for: .seconds(durationSeconds))
            guard let self, !Task.isCancelled else { return }
            self.toastMessage = nil
        }
    }

    func dismissToast() {
        toastTask?.cancel()
        toastMessage = nil
    }

    /// Refresh firmware catalog across the shared catalog and every instance
    /// after an import so newly imported firmware is immediately selectable.
    func refreshAllCatalogs(excluding instanceID: UUID? = nil) async {
        await catalog.loadCatalog()
        await withTaskGroup(of: Void.self) { group in
            for item in instances where item.id != instanceID {
                group.addTask { @MainActor in
                    await item.runtime.loadCatalog()
                }
            }
        }
    }

    func setVirtualIdentity(_ id: UUID, identity: SimulatorVirtualIdentity, basedOn baseline: SimulatorInstanceRecord? = nil) throws {
        try updateRecord(id, basedOn: baseline) { $0.virtualIdentity = try identity.validated(model: $0.model) }
    }

    private func persistSelection(_ instance: SimulatorInstanceContext, replacing original: String?, with selected: String?) throws {
        var baseline = instance.record
        baseline.selectedProfileID = original
        try updateRecord(instance.id, basedOn: baseline) { $0.selectedProfileID = selected }
    }

    func setSkipOOBE(_ id: UUID, enabled: Bool) throws {
        try updateRecord(id) { $0.skipOOBE = enabled }
    }

    func setBluetooth(_ id: UUID, mode: SimulatorBluetoothMode, port: String, basedOn baseline: SimulatorInstanceRecord? = nil) async throws {
        guard storageAvailable, let instance = instances.first(where: { $0.id == id }) else {
            throw SimulatorInstanceStoreError.invalid("实例存储不可用")
        }
        let baseline = baseline ?? instance.record
        if !port.isEmpty { try SimulatorSerialDevice.validatePath(port) }
        // Only release idle bridge handles immediately; when the device is
        // running, persist the new preference so it takes effect on next boot.
        if !instance.runtime.isServing && !instance.runtime.runtimeSession.isAttached {
            _ = await instance.runtime.stop()
            instance.bluetooth.stop()
        }
        try updateRecord(id, basedOn: baseline) {
            if mode != ($0.bluetoothMode ?? .virtual) { $0.bluetoothMode = mode }
            $0.esp32Port = port.isEmpty ? nil : port
        }
    }

    /// Names of instances whose stop could not be confirmed (empty on success).
    /// Concurrent and individually bounded: a slow or stuck guest neither
    /// postpones its peers nor holds Quit forever.
    func stopAll() async -> [String] {
        await withTaskGroup(of: String?.self, returning: [String].self) { group in
            for instance in instances {
                group.addTask { @MainActor in await Self.stopInstance(instance) ? nil : instance.record.name }
            }
            var failed: [String] = []
            for await name in group { if let name { failed.append(name) } }
            return failed
        }
    }

    static func deviceName(_ preset: BundledDevicePreset) -> String {
        preset.displayName.components(separatedBy: " · ").first ?? preset.model
    }
}

/// An empty field always shows and uses the selected model's default name, so
/// clearing the text returns to following the model instead of freezing it.
nonisolated struct SimulatorInstanceNameDraft: Equatable {
    private(set) var text = ""
    private(set) var defaultName: String

    init(defaultName: String) { self.defaultName = defaultName }
    var name: String { text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? defaultName : text }
    mutating func edit(_ value: String) { text = value }
    mutating func updateDefault(_ value: String) { defaultName = value }
}
