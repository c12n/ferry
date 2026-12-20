import AppIntents

// Actions for the Shortcuts app, Siri, Spotlight and the Action button. iOS suspends Ferry
// once nothing has been on the hotspot for the idle timeout (KeepAlivePolicy; 10 minutes by
// default, adjustable in Settings), and Shortcuts has no trigger for Personal Hotspot
// turning on. So a shortcut turns the hotspot on with Shortcuts' own Set Personal Hotspot
// action, then runs Start Ferry, which wakes Ferry in the background without opening it.

/// AudioPlaybackIntent like the control intents: Ferry keeps itself alive with
/// silent audio, and declaring playback is what lets iOS keep it running in the
/// background after the action ends.
struct StartTetherIntent: AppIntent, AudioPlaybackIntent {
    static var title: LocalizedStringResource = "Start Ferry"
    static var description = IntentDescription(
        "Wakes Ferry in the background, the same as opening it. It shares as soon as a device joins Personal Hotspot. Put it after Set Personal Hotspot.")

    @MainActor
    func perform() async throws -> some IntentResult & ReturnsValue<Bool> & ProvidesDialog {
        let model = Model.shared
        // Through the sharing controller, like every other outside start. Ready
        // and waiting for a device to join is a started Ferry, not a failure.
        let started = await model.controller.requestStart(waitingCounts: true)
        let keptAlive = model.keepAliveSounding
        let state = model.shortcutState()
        return .result(value: started, dialog: "\(ShortcutReply.start(state, keptAlive: keptAlive, idleLimit: model.idleLimit))")
    }
}

struct TetherStatusIntent: AppIntent {
    static var title: LocalizedStringResource = "Is Ferry Sharing?"
    static var description = IntentDescription(
        "True while Ferry is sharing Personal Hotspot, for an If in a shortcut. It also says how many devices are connected.")

    @MainActor
    func perform() async throws -> some IntentResult & ReturnsValue<Bool> & ProvidesDialog {
        let model = Model.shared
        // Read-only: a status query must not undo a Stop or start sharing on a
        // cold launch. It only looks, the way the watcher would.
        model.lookAtHotspot()
        let state = model.shortcutState()
        return .result(value: state.sharing, dialog: "\(ShortcutReply.status(state))")
    }
}

/// Ready in Shortcuts, Siri and Spotlight as soon as Ferry is installed, with nothing to set up.
struct TetherShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(intent: StartTetherIntent(),
                    phrases: ["Start \(.applicationName)", "Share internet with \(.applicationName)"],
                    shortTitle: "Start Ferry", systemImageName: "link")
        AppShortcut(intent: TetherStatusIntent(),
                    phrases: ["Is \(.applicationName) sharing", "\(.applicationName) status"],
                    shortTitle: "Is Ferry Sharing?", systemImageName: "link.circle")
        // Pause and Resume need a device, so they stay actions with no phrase.
        AppShortcut(intent: ListFerryDevicesIntent(),
                    phrases: ["List \(.applicationName) devices"],
                    shortTitle: "List Ferry Devices", systemImageName: "laptopcomputer.and.iphone")
    }
}

/// A device in Ferry's list, for List Ferry Devices and the device in Pause and
/// Resume Ferry Device. Picked from the list, or typed by its name. It carries
/// the id, name and status only: no keys, guest-pass or otherwise.
struct FerryDeviceEntity: AppEntity {
    static var typeDisplayRepresentation: TypeDisplayRepresentation = "Ferry Device"
    static var defaultQuery = FerryDeviceQuery()

    var id: UUID
    @Property(title: "Name") var name: String
    @Property(title: "Status") var status: String

    init(_ device: ShortcutReply.Device) {
        id = device.id
        name = device.name
        status = device.status
    }

    var displayRepresentation: DisplayRepresentation {
        DisplayRepresentation(title: "\(name)", subtitle: "\(status)")
    }
}

struct FerryDeviceQuery: EntityStringQuery {
    @MainActor
    func entities(for identifiers: [UUID]) async throws -> [FerryDeviceEntity] {
        devices().filter { identifiers.contains($0.id) }
    }

    @MainActor
    func entities(matching name: String) async throws -> [FerryDeviceEntity] {
        devices().filter { $0.name.localizedCaseInsensitiveContains(name) }
    }

    @MainActor
    func suggestedEntities() async throws -> [FerryDeviceEntity] {
        devices()
    }

    /// A launch for the action hasn't read the saved list yet.
    @MainActor
    private func devices() -> [FerryDeviceEntity] {
        let model = Model.shared
        model.syncWithHotspot()
        return (model.shortcutDevices() ?? []).map(FerryDeviceEntity.init)
    }
}

/// How long Pause Ferry Device pauses for, the choices of the Pause menu on a
/// device's screen.
enum FerryPauseLength: String, AppEnum {
    case quarterHour, hour, untilTomorrow, untilResumed

    static var typeDisplayRepresentation: TypeDisplayRepresentation = "Pause Length"
    static var caseDisplayRepresentations: [FerryPauseLength: DisplayRepresentation] = [
        .quarterHour: "For 15 minutes",
        .hour: "For 1 hour",
        .untilTomorrow: "Until tomorrow",
        .untilResumed: "Until I resume it",
    ]

    var length: ShortcutReply.PauseLength {
        switch self {
        case .quarterHour: return .quarterHour
        case .hour: return .hour
        case .untilTomorrow: return .untilTomorrow
        case .untilResumed: return .untilResumed
        }
    }
}

struct ListFerryDevicesIntent: AppIntent {
    static var title: LocalizedStringResource = "List Ferry Devices"
    static var description = IntentDescription(
        "Every device in Ferry's list, and whether it's connected, paused or waiting for approval, in the words of its row in Ferry.")

    @MainActor
    func perform() async throws -> some IntentResult & ReturnsValue<[FerryDeviceEntity]> & ProvidesDialog {
        let model = Model.shared
        model.syncWithHotspot() // a cold launch for this action hasn't read the saved list yet
        let devices = model.shortcutDevices()
        return .result(value: (devices ?? []).map(FerryDeviceEntity.init),
                       dialog: "\(ShortcutReply.devices(devices))")
    }
}

struct PauseFerryDeviceIntent: AppIntent {
    static var title: LocalizedStringResource = "Pause Ferry Device"
    static var description = IntentDescription(
        "Pauses a device's traffic through Ferry for a while, or until it's resumed, as Pause on its screen in Ferry does. A device waiting for approval stays waiting.")

    @Parameter(title: "Device") var device: FerryDeviceEntity
    @Parameter(title: "For", default: .untilResumed) var length: FerryPauseLength

    static var parameterSummary: some ParameterSummary { Summary("Pause \(\.$device) \(\.$length)") }

    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        let model = Model.shared
        model.syncWithHotspot()
        return .result(dialog: "\(model.shortcutPause(device.id, named: device.name, for: length.length))")
    }
}

struct ResumeFerryDeviceIntent: AppIntent {
    static var title: LocalizedStringResource = "Resume Ferry Device"
    static var description = IntentDescription(
        "Lets a paused device pass traffic through Ferry again, as Resume on its screen in Ferry does. It doesn't approve a device that is waiting for approval.")

    @Parameter(title: "Device") var device: FerryDeviceEntity

    static var parameterSummary: some ParameterSummary { Summary("Resume \(\.$device)") }

    @MainActor
    func perform() async throws -> some IntentResult & ProvidesDialog {
        let model = Model.shared
        model.syncWithHotspot()
        return .result(dialog: "\(model.shortcutResume(device.id, named: device.name))")
    }
}
