import Foundation

/// How far adding one device has got, for the Add a device sheet. It follows the device behind the
/// code that was ready when the sheet opened: that device keeps its id when it's claimed, by a
/// download from the page or its first handshake, and is listed from then on. A scanned code is
/// claimed only by the handshake, so its last steps tick together. Foundation only, so
/// `swift test` covers it.
struct AddDeviceProgress: Equatable {
    enum Step: Equatable {
        case toDo
        /// The device is listed and its tunnel isn't on yet.
        case waiting
        case done
    }

    /// The device, once it's listed.
    let device: WireGuardSetup.Peer?
    /// Something is on the hotspot. Ferry can't tell which device it is.
    let joined: Step
    let config: Step
    let tunnel: Step

    var finished: Bool { tunnel == .done }

    /// The sheet's four steps in order: join the hotspot, install WireGuard, get the config into
    /// it, turn it on. Ferry can't see the app installed, so the install step ticks with the
    /// config: only WireGuard can use it.
    var steps: [Step] { [joined, config, config, tunnel] }
    /// The first step that isn't done, 1 to 4, the one the person is on. Nil once it connects.
    var current: Int? { steps.firstIndex { $0 != .done }.map { $0 + 1 } }
    /// Listed with its config but waiting for approval, so it passes no traffic until it's
    /// approved. The sheet says so instead of waiting for a connection that can't pass traffic.
    /// (Its handshake still counts as connected, so `finished` can be true at the same time.)
    var heldByApproval: Bool { device?.approval == .pending }
    /// The sheet keeps the screen on until then: the page hands out the config only while Ferry
    /// is on screen, and a locked iPhone isn't.
    var keepsScreenAwake: Bool { !finished }

    /// What VoiceOver says when steps tick off by themselves since `old`, nil when none did.
    /// Otherwise a VoiceOver user doesn't hear the sheet move on. A scan ticks the last three
    /// steps at once, and the connection says it all.
    func announcement(after old: AddDeviceProgress) -> String? {
        if finished, !old.finished, let device { return "\(device.name) is connected" }
        let before = old.steps, now = steps
        let ticked = now.indices.filter { now[$0] == .done && before[$0] != .done }.map { String($0 + 1) }
        guard let last = ticked.last else { return nil }
        if ticked.count == 1 { return "Step \(last) done" }
        return "Steps \(ticked.dropLast().joined(separator: ", ")) and \(last) done"
    }

    init(ready: WireGuardSetup.Peer.ID?, peers: [WireGuardSetup.Peer], connected: Set<String>, hotspotOn: Bool) {
        device = ready.flatMap { id in peers.first { $0.id == id } }
        let isConnected = device.map { connected.contains($0.address) } ?? false
        joined = hotspotOn || isConnected ? .done : .toDo
        config = device == nil ? .toDo : .done
        tunnel = isConnected ? .done : device == nil ? .toDo : .waiting
    }
}

/// The device Add a device follows: the one behind the code that was ready when the sheet opened.
/// Until it's claimed, a new code (after starting over, say) takes its place. See
/// `AddDeviceProgress` for how far it has got.
struct AddDeviceFollow {
    private(set) var ready: WireGuardSetup.Peer.ID?

    init(ready: WireGuardSetup.Peer.ID?) {
        self.ready = ready
    }

    func progress(peers: [WireGuardSetup.Peer], connected: Set<String>, hotspotOn: Bool) -> AddDeviceProgress {
        AddDeviceProgress(ready: ready, peers: peers, connected: connected, hotspotOn: hotspotOn)
    }

    /// A new ready code takes the device's place while it isn't listed: not claimed yet, or removed.
    mutating func readyChanged(to new: WireGuardSetup.Peer.ID?, peers: [WireGuardSetup.Peer]) {
        if !peers.contains(where: { $0.id == ready }) { ready = new }
    }
}

/// A name typed for a device, on Add a device once it connects.
enum DeviceName {
    /// Longer names are cut, which still fits a list row.
    static let maxLength = 40

    /// The name as it's saved: without the spaces around it, and cut to `maxLength`.
    static func saved(_ typed: String) -> String {
        String(typed.trimmingCharacters(in: .whitespacesAndNewlines).prefix(maxLength))
    }

    /// What to save, or nil when there's nothing to: a blank field, or the name it has once it's
    /// cut. Done without a change saves nothing, so a store that can't save doesn't say a rename
    /// failed, and a name saved by Done isn't saved again when the sheet goes.
    static func toSave(typed: String, current: String) -> String? {
        let name = saved(typed)
        return name.isEmpty || name == current ? nil : name
    }
}

/// Add a device's naming step, from the moment the code's device first connects. It stays with
/// that device while its tunnel drops and comes back, so the draft is filled once, and a close
/// while it's down still saves it.
struct AddDeviceNaming: Equatable {
    private(set) var device: WireGuardSetup.Peer.ID?
    var draft = ""

    /// Starts the step, with the device's name, the first time it connects. Later changes leave it be.
    mutating func follow(_ progress: AddDeviceProgress) {
        guard device == nil, progress.finished, let peer = progress.device else { return }
        device = peer.id
        draft = peer.name
    }

    /// The device and the name to save, or nil when there's nothing to save: no step yet, no
    /// change (see `DeviceName.toSave`), or the device was removed meanwhile.
    func change(in peers: [WireGuardSetup.Peer]) -> (id: WireGuardSetup.Peer.ID, name: String)? {
        guard let device, let peer = peers.first(where: { $0.id == device }),
              let name = DeviceName.toSave(typed: draft, current: peer.name) else { return nil }
        return (device, name)
    }
}
