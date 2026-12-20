import Foundation

/// What the Shortcuts actions (Shortcuts.swift) say back. Foundation only, so `swift test` covers it.
enum ShortcutReply {
    /// Where Ferry stands. `problem` is why WireGuard isn't running, see `Model.wireGuardProblem`.
    struct State: Equatable {
        var running: Bool
        var connected: Int
        var problem: String?
        /// The hotspot is on and WireGuard runs. `running` alone is only the hotspot.
        var sharing: Bool { running && problem == nil }
    }

    /// After Start Ferry. `keptAlive` is false when the silent sound couldn't start, and then iOS
    /// suspends Ferry again as soon as the action ends. `idleLimit` is the idle timeout
    /// setting (nil is "Never"), so what Start Ferry promises matches what Ferry does.
    static func start(_ state: State, keptAlive: Bool, idleLimit: TimeInterval? = KeepAlivePolicy.grace) -> String {
        if !keptAlive { return "Ferry couldn't keep running in the background. Open it once." }
        if state.running { return status(state) }
        guard let idleLimit else {
            return "Ferry is ready. It starts sharing when a device joins Personal Hotspot."
        }
        let minutes = Int(idleLimit / 60)
        return "Ferry is ready. It starts sharing when a device joins Personal Hotspot in the next \(minutes) minutes."
    }

    static func status(_ state: State) -> String {
        if state.running, let problem = state.problem { return "Personal Hotspot is on, but WireGuard isn't running. \(problem)" }
        // iOS makes the hotspot's network only while a device is on it, so no device and the hotspot off look the same.
        guard state.running else { return "Ferry is waiting for a device to join Personal Hotspot." }
        switch state.connected {
        case 0: return "Ferry is sharing. No device is using it yet."
        case 1: return "Ferry is sharing with 1 device."
        case let n: return "Ferry is sharing with \(n) devices."
        }
    }
}

extension ShortcutReply {
    /// One device in Ferry's list, for List Ferry Devices and the device picker in
    /// Pause and Resume Ferry Device. `status` is what its row says. Only the id,
    /// name and status travel: no keys, guest-pass or otherwise.
    struct Device: Equatable {
        var id: UUID
        var name: String
        var status: String
    }

    /// How long Pause Ferry Device pauses for, the choices of the Pause menu on a
    /// device's screen.
    enum PauseLength: CaseIterable {
        case quarterHour, hour, untilTomorrow, untilResumed

        /// When the pause ends, from `now`. Until resumed is the distant future,
        /// the way a hand pause with no end is kept (see Model).
        func until(from now: Date, calendar: Calendar = .current) -> Date {
            switch self {
            case .quarterHour: return now.addingTimeInterval(15 * 60)
            case .hour: return now.addingTimeInterval(3600)
            case .untilTomorrow: return AccessControl.startOfNextDay(after: now, calendar: calendar)
            case .untilResumed: return .distantFuture
            }
        }
    }

    /// After List Ferry Devices: one line each, in the words of the device rows.
    /// Nil for a saved list that can't be read now.
    static func devices(_ devices: [Device]?) -> String {
        guard let devices else { return unreadable }
        guard !devices.isEmpty else { return "Ferry has no devices yet. Add one in Ferry." }
        return devices.map { "\($0.name): \($0.status)" }.joined(separator: "\n")
    }

    /// After Pause Ferry Device. `until` is when the pause ends, as the row says it,
    /// nil for one that lasts until it's resumed. A device already paused takes the
    /// new length. Pausing never approves: a device waiting for approval stays
    /// waiting, and the reply says so.
    static func paused(_ name: String, until: String?, wasPaused: Bool, waitingForApproval: Bool = false) -> String {
        let how = until.map { "until \($0)" } ?? "until you resume it"
        var reply = wasPaused ? "\(name) was already paused. It's now paused \(how)."
                              : "\(name) is paused \(how)."
        if waitingForApproval {
            reply += " It is still waiting for approval, so it can't connect either way."
        }
        return reply
    }

    /// After Resume Ferry Device. Resuming lifts the pause only: a device waiting
    /// for approval, or at a cap, still can't pass traffic, and the reply says so.
    static func resumed(_ name: String, waitingForApproval: Bool = false) -> String {
        waitingForApproval
            ? "\(name) is no longer paused, but it is still waiting for approval, so it can't connect yet."
            : "\(name) can connect again."
    }

    static func notPaused(_ name: String) -> String { "\(name) isn't paused." }

    /// The saved devices can't be read now: before the first unlock after a restart,
    /// or saved by a version this one can't read. Ferry's screen says which.
    static let unreadable = "Ferry can't read its devices right now. Open Ferry to see why."

    /// Removed since the shortcut picked it, by the name the shortcut has for it.
    static func gone(_ name: String) -> String { "Ferry has no device called \(name) any more." }

    /// The pause or resume couldn't be saved, so nothing changed.
    static let notSaved = "Ferry couldn't save the change. Try again on the device's screen in Ferry."
}
