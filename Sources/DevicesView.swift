import CoreImage.CIFilterBuiltins
import SwiftUI

/// Add a device, on the main screen. The code itself lives in the sheet: it works only while
/// Add a device is open and for 10 minutes after, so a photo of an old code can't connect later
/// (see AddWindow).
struct AddDeviceSection: View {
    @ObservedObject var model: Model
    let first: Bool
    @State private var showingAdd = false

    var body: some View {
        Section {
            Button {
                showingAdd = true
            } label: {
                Label(first ? "Add a device" : "Add another device", systemImage: "plus.circle")
            }
            .accessibilityIdentifier("add.open")
        } footer: {
            Text("Scan a QR code with WireGuard on a phone, open Ferry's page in a computer's browser, or share the file with a router. The code works while Add a device is open and for 10 minutes after.")
                .accessibilityIdentifier("add.steps")
        }
        .sheet(isPresented: $showingAdd) {
            AddDeviceSheet(model: model)
        }
    }
}

/// Why WireGuard isn't running, with the way out when the saved keys can't be read.
struct WireGuardProblemSection: View {
    @ObservedObject var model: Model

    var body: some View {
        if let problem = model.wireGuardProblem {
            Section {
                Label(problem, systemImage: "exclamationmark.triangle")
                    .accessibilityIdentifier("wireguard.problem")
                if model.wireGuardNeedsReset {
                    Button("Start over with new keys", role: .destructive) { model.resetWireGuard() }
                        .accessibilityIdentifier("wireguard.reset")
                }
            } header: {
                Text("WireGuard isn't running")
            }
        }
    }
}

/// One device: whether it's connected, what it has used, its cap, its access (permanent,
/// guest, paused), and removing it. Tapping the title renames it.
struct DeviceView: View {
    @ObservedObject var model: Model
    let peer: WireGuardSetup.Peer
    @State private var confirmRemove = false
    @Environment(\.dismiss) private var dismiss

    /// The saved device, so a new name shows at once.
    private var current: WireGuardSetup.Peer { model.wireGuardPeers.first { $0.id == peer.id } ?? peer }
    private var connected: Bool { model.wireGuardConnected.contains(peer.address) }

    private static let capOptions: [(label: String, bytes: UInt64?)] = [
        ("Off", nil), ("500 MB", 500_000_000), ("1 GB", 1_000_000_000),
        ("2 GB", 2_000_000_000), ("5 GB", 5_000_000_000), ("10 GB", 10_000_000_000),
    ]

    private var capBinding: Binding<UInt64?> {
        Binding(get: { current.capBytes }, set: { model.setWireGuardDeviceCap(current, to: $0) })
    }

    private var kindBinding: Binding<WireGuardSetup.Kind> {
        Binding(get: { current.kind }, set: { model.setWireGuardDeviceKind(current, to: $0) })
    }

    /// Speed limits in Mbit/s, as the record keeps them in bytes per second
    /// (1 Mbit/s is 125,000 bytes per second).
    private static let speedOptions: [(label: String, bps: UInt64?)] = [
        ("Off", nil), ("1 Mbit/s", 125_000), ("2 Mbit/s", 250_000), ("5 Mbit/s", 625_000),
        ("10 Mbit/s", 1_250_000), ("25 Mbit/s", 3_125_000), ("50 Mbit/s", 6_250_000),
    ]

    private var downLimitBinding: Binding<UInt64?> {
        Binding(get: { current.downLimitBps }, set: { model.setWireGuardDeviceSpeedLimits(current, down: $0, up: current.upLimitBps) })
    }

    private var upLimitBinding: Binding<UInt64?> {
        Binding(get: { current.upLimitBps }, set: { model.setWireGuardDeviceSpeedLimits(current, down: current.downLimitBps, up: $0) })
    }

    /// The status line for a blocked device.
    private func blockText(_ block: AccessBlock) -> String {
        switch block {
        case .notApproved: return "Waiting for approval"
        case .paused(let until):
            return until == .distantFuture ? "Paused" : "Paused until \(Format.dateTime(until))"
        case .dailyCap: return "Paused · data cap reached"
        case .monthlyCap: return "Paused · monthly cap reached"
        case .guestAccessEnded: return "Guest access ended"
        case .keptOutWithoutVPN(let onlyFamily):
            return VPNText.keptOutDetail(onlyFamily: onlyFamily)
        }
    }

    /// The Access picker speaks in hours from now (0 is permanent), while the record
    /// keeps a date: the getter finds the closest choice to the time actually left.
    private var accessBinding: Binding<Int> {
        Binding(get: {
            guard let expires = current.expiresAt else { return 0 }
            let left = expires.timeIntervalSinceNow
            return [1, 4, 24].min(by: { abs(Double($0) * 3600 - left) < abs(Double($1) * 3600 - left) }) ?? 24
        }, set: { hours in
            model.setWireGuardDeviceExpiry(current, to: hours == 0 ? nil : Date().addingTimeInterval(Double(hours) * 3600))
        })
    }

    var body: some View {
        List {
            Section {
                if let block = model.block(for: current) {
                    Label(blockText(block), systemImage: block == .notApproved ? "hand.raised.fill" : "pause.circle.fill")
                        .foregroundStyle(.orange)
                        .accessibilityIdentifier("device.status")
                } else {
                    ConnectedLabel(connected: connected)
                        .accessibilityIdentifier("device.status")
                }
                if model.needsNewConfig(current) {
                    Label("Needs a new config. Its saved config points at an old hotspot address, so it can't connect. Remove this device, then add it again with the QR code.", systemImage: "exclamationmark.triangle")
                        .foregroundStyle(.orange)
                        .accessibilityIdentifier("device.needsNewConfig")
                }
                if current.approval == .pending {
                    HStack(spacing: 12) {
                        Button("Approve") { model.setWireGuardDeviceApproval(current, .approved) }
                            .buttonStyle(.borderedProminent)
                            .accessibilityIdentifier("device.approve")
                        Button("Deny", role: .destructive) {
                            model.resolveApproval(id: current.id, fingerprint: current.keyFingerprint, approve: false)
                            dismiss()
                        }
                        .buttonStyle(.bordered)
                        .accessibilityIdentifier("device.deny")
                    }
                }
                if let handshake = model.lastHandshake(for: current) {
                    LabeledContent("Last handshake", value: Format.dateTime(handshake))
                }
                if let seen = model.lastSeen(for: current) {
                    LabeledContent("Last seen", value: Format.dateTime(seen))
                }
                if let pass = current.guestPass {
                    if let used = pass.consumedAt {
                        LabeledContent("Guest pass used", value: Format.dateTime(used))
                        LabeledContent("Access ends", value: Format.dateTime(pass.accessExpiresAt))
                    } else {
                        LabeledContent("Guest pass", value: "Not used yet")
                        LabeledContent("Code expires", value: Format.dateTime(pass.qrExpiresAt))
                    }
                }
            }

            Section {
                let today = model.usageToday(for: current)
                LabeledContent("Downloaded today", value: Format.bytes(today.down))
                LabeledContent("Uploaded today", value: Format.bytes(today.up))
                LabeledContent("This session", value: Format.bytes(model.usageSession(for: current).total))
                LabeledContent("All time", value: Format.bytes(model.usageAllTime(for: current).total))
                let speed = model.speed(for: current)
                if speed.down + speed.up > 0 {
                    LabeledContent("Now", value: "↓ \(Format.speed(speed.down))  ↑ \(Format.speed(speed.up))")
                }
            } header: {
                Text("Usage")
            }

            Section {
                if let link = model.linkQuality(for: current) {
                    ForEach(link.rows, id: \.id) { row in
                        LabeledContent(row.label, value: row.value)
                            .accessibilityElement(children: .combine)
                            .accessibilityIdentifier("link.\(row.id)")
                    }
                } else {
                    LabeledContent("Ping", value: connected ? "Measuring" : "Not connected")
                        .accessibilityIdentifier("link.ping")
                }
                if connected, model.block(for: current) == nil,
                   model.linkQuality(for: current)?.measuring != true {
                    Button(model.linkQuality(for: current)?.at == nil ? "Measure" : "Measure again") {
                        model.measureLink(for: current)
                    }
                    .accessibilityIdentifier("link.measure")
                }
            } header: {
                Text("Link to this iPhone")
            } footer: {
                if let footer = model.linkQuality(for: current)?.footer(name: current.name) {
                    Text(footer).accessibilityIdentifier("link.footer")
                } else {
                    Text("Ping, jitter and loss between this device and this iPhone, measured through the tunnel while this screen shows.")
                }
            }

            Section {
                Picker("Data cap for today", selection: capBinding) {
                    ForEach(Self.capOptions, id: \.label) { option in
                        Text(option.label).tag(option.bytes)
                    }
                }
                .accessibilityIdentifier("device.cap")
                if let cap = current.capBytes {
                    let used = model.usageToday(for: current).total
                    ProgressView(value: min(1, Double(used) / Double(max(cap, 1)))) {
                        Text("\(Format.bytes(used)) of \(Format.bytes(cap))")
                    }
                    if model.block(for: current) == .dailyCap {
                        Text("Cap reached. The device is paused until tomorrow, or until you raise the cap.")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                }
            } header: {
                Text("Data cap")
            } footer: {
                Text("Counts everything the device uses today, up and down together. At the cap the device pauses until tomorrow.")
            }

            Section {
                Picker("Device type", selection: kindBinding) {
                    ForEach(WireGuardSetup.Kind.allCases, id: \.self) { kind in
                        Label(kind.label, systemImage: kind.symbol).tag(kind)
                    }
                }
                .accessibilityIdentifier("device.kind")
                // A guest pass has its own fixed end (shown above): the picker
                // would call it Permanent and could not extend it, so it isn't
                // offered for one.
                if current.guestPass == nil {
                    Picker("Access", selection: accessBinding) {
                        Text("Permanent").tag(0)
                        Text("Guest · 1 hour").tag(1)
                        Text("Guest · 4 hours").tag(4)
                        Text("Guest · 24 hours").tag(24)
                    }
                    .accessibilityIdentifier("device.access")
                }
                if current.guestPass == nil, let expires = current.expiresAt {
                    LabeledContent("Guest until", value: Format.dateTime(expires))
                    Text(Format.remaining(until: expires, now: Date()))
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                if current.isPaused(now: Date()) {
                    if let until = current.pausedUntil, until != .distantFuture {
                        LabeledContent("Paused until", value: Format.dateTime(until))
                    }
                    Button("Resume device") { model.setWireGuardDevicePausedUntil(current, nil) }
                        .accessibilityIdentifier("device.pause")
                } else {
                    Menu {
                        Button("For 15 minutes") { model.setWireGuardDevicePausedUntil(current, Date().addingTimeInterval(15 * 60)) }
                        Button("For 1 hour") { model.setWireGuardDevicePausedUntil(current, Date().addingTimeInterval(3600)) }
                        Button("Until tomorrow") { model.setWireGuardDevicePausedUntil(current, AccessControl.startOfNextDay(after: Date())) }
                        Button("Until I resume it") { model.setWireGuardDevicePausedUntil(current, .distantFuture) }
                    } label: {
                        Text("Pause device")
                    }
                    .accessibilityIdentifier("device.pause")
                }
            } header: {
                Text("Access")
            } footer: {
                if current.guestPass != nil {
                    Text("This guest pass ends on its own at the time above. A paused device keeps its key and settings but can't pass traffic.")
                } else {
                    Text("A guest is removed for good when its time is up. A paused device keeps its key and settings but can't pass traffic. A timed pause ends on its own; a data-cap pause lifts tomorrow.")
                }
            }

            Section {
                Picker("Download limit", selection: downLimitBinding) {
                    ForEach(Self.speedOptions, id: \.label) { option in
                        Text(option.label).tag(option.bps)
                    }
                }
                .accessibilityIdentifier("device.speedDown")
                Picker("Upload limit", selection: upLimitBinding) {
                    ForEach(Self.speedOptions, id: \.label) { option in
                        Text(option.label).tag(option.bps)
                    }
                }
                .accessibilityIdentifier("device.speedUp")
            } header: {
                Text("Speed limits")
            } footer: {
                Text("Limits apply to this device only, in the tunnel. Ferry's own speeds are not limited.")
            }

            Section {
                Button("Remove device", role: .destructive) { confirmRemove = true }
                    .accessibilityIdentifier("device.remove")
            } footer: {
                Text("It can't connect any more. Delete its tunnel in its WireGuard app too.")
            }
        }
        .onAppear {
            if model.wireGuardPeers.contains(where: { $0.id == peer.id }) {
                model.measureLink(for: current)
            } else {
                dismiss()
            }
        }
        .onChange(of: model.wireGuardPeers.map(\.id)) { _, ids in
            if !ids.contains(peer.id) { dismiss() }
        }
        .navigationTitle(Binding(get: { current.name }, set: { model.renameWireGuardDevice(peer.id, to: $0) }))
        .navigationBarTitleDisplayMode(.inline)
        .toolbarRole(.editor)
        .confirmationDialog("Remove \(current.name)?", isPresented: $confirmRemove, titleVisibility: .visible) {
            Button("Remove", role: .destructive) {
                model.removeWireGuardDevice(peer.id)
                dismiss()
            }
        }
    }
}

/// "Connected" or "Not connected". The text keeps the normal colours, since green text on the
/// grouped background fails the contrast audit. The icon carries the green.
struct ConnectedLabel: View {
    let connected: Bool

    var body: some View {
        Label {
            Text(connected ? "Connected" : "Not connected")
                .foregroundStyle(connected ? .primary : .secondary)
        } icon: {
            Image(systemName: connected ? "checkmark.circle.fill" : "circle.dashed")
                .foregroundStyle(connected ? .green : .secondary)
        }
    }
}

/// The ready device's QR code and file, made once for each ready device at each hotspot address
/// (the IPv6 one changes). The main screen redraws
/// every second with the speeds, and making them on each redraw cost a CIContext and a file write
/// every second.
@MainActor
enum ReadyCode {
    private static var made: (id: WireGuardSetup.Peer.ID, host: String, qr: UIImage?, file: URL?)?

    static func `for`(_ peer: WireGuardSetup.Peer, host: String, config: () -> String) -> (qr: UIImage?, file: URL?) {
        // The system may clear the temporary directory, so a missing file is written again.
        if let made, made.id == peer.id, made.host == host, made.file.map({ FileManager.default.fileExists(atPath: $0.path) }) ?? false {
            return (made.qr, made.file)
        }
        let text = config()
        let code = (id: peer.id, host: host, qr: QRCode.image(text), file: ConfigFile.write(text, named: ""))
        made = code
        return (code.qr, code.file)
    }

    /// Add a device is done with the code: the shared file, which holds a private key, goes,
    /// and the next open makes a fresh code and file.
    static func forget() {
        made = nil
        ConfigFile.removeAll()
    }
}

enum QRCode {
    /// One context for every code: making a CIContext is the expensive part.
    private static let context = CIContext()

    static func image(_ text: String) -> UIImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.utf8)
        filter.correctionLevel = "M"
        guard let output = filter.outputImage,
              let cg = context.createCGImage(output, from: output.extent) else { return nil }
        return UIImage(cgImage: cg)
    }
}
