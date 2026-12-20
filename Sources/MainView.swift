import Charts
import SwiftUI

struct MainView: View {
    @ObservedObject private var model = Model.shared
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    var body: some View {
        NavigationStack {
            List {
                Section {
                    StatusCard(model: model)
                }
                .listRowBackground(Color.clear)
                .listRowInsets(EdgeInsets())

                if let warning = model.expiryWarning {
                    Section {
                        Label {
                            Text(warning)
                        } icon: {
                            Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                        }
                        .accessibilityElement(children: .combine)
                        .accessibilityIdentifier("app.expiry")
                    }
                }

                // Above Add a device, so a reason it doesn't work and the way out are both here.
                WireGuardProblemSection(model: model)

                if model.localNetworkDenied {
                    Section {
                        LocalNetworkWarning(id: "localNetwork")
                    } header: {
                        Text("Local Network is off for Ferry")
                    }
                }

                if model.staleConfigShown {
                    Section {
                        Label("A device is trying to connect with a config that no longer works. Delete its tunnel in WireGuard and add it again.",
                              systemImage: "exclamationmark.triangle")
                            .foregroundStyle(.orange)
                            .accessibilityIdentifier("staleConfig")
                    }
                }

                if model.blockedWithoutVPN {
                    Section {
                        Label {
                            VStack(alignment: .leading, spacing: 4) {
                                Text(VPNText.keptOutLine(onlyFamily: model.vpnReading.onlyFamily))
                                Text(VPNText.blocked(onlyFamily: model.vpnReading.onlyFamily))
                                    .font(.footnote).foregroundStyle(.secondary)
                            }
                        } icon: {
                            Image(systemName: "lock.shield").foregroundStyle(.orange)
                        }
                        .accessibilityElement(children: .combine)
                        .accessibilityIdentifier("vpn.keptOut")
                    } header: {
                        Text("Devices kept out")
                    }
                }

                if model.batteryBlocked {
                    Section {
                        Label {
                            Text("Sharing stopped to save battery. Plug in, or resume. The guard stays off until the battery recovers.")
                        } icon: {
                            Image(systemName: "battery.25").foregroundStyle(.orange)
                        }
                        Button("Resume sharing") { model.resumeAfterBatteryGuard() }
                            .accessibilityIdentifier("battery.resume")
                    } header: {
                        Text("Battery guard")
                    }
                }

                if model.sharing {
                    Section {
                        SpeedRow(down: model.downSpeed, up: model.upSpeed)
                        Button("Stop sharing", role: .destructive) { model.stopSharingNow(reason: "manual") }
                            .accessibilityIdentifier("sharing.stop")
                    } footer: {
                        Text("Stops Ferry only. Personal Hotspot stays on, and sharing starts again when the hotspot is next turned on, or when you open Ferry.")
                    }

                    CarrierSection(model: model)
                }

                if !model.pendingDevices.isEmpty {
                    Section {
                        ForEach(model.pendingDevices) { peer in
                            VStack(alignment: .leading, spacing: 6) {
                                Label(peer.name, systemImage: "hand.raised")
                                HStack(spacing: 12) {
                                    Button("Approve") { model.setWireGuardDeviceApproval(peer, .approved) }
                                        .buttonStyle(.borderedProminent)
                                        .accessibilityIdentifier("approval.approve.\(peer.name)")
                                    Button("Deny", role: .destructive) { model.resolveApproval(id: peer.id, fingerprint: peer.keyFingerprint, approve: false) }
                                        .buttonStyle(.bordered)
                                        .accessibilityIdentifier("approval.deny.\(peer.name)")
                                }
                            }
                            .padding(.vertical, 2)
                        }
                    } header: {
                        Text("Waiting for approval")
                    } footer: {
                        Text("A waiting device can connect to the tunnel but passes no traffic until you approve it. Denying removes it and refuses its key for good.")
                    }
                }

                if !model.wireGuardPeers.isEmpty {
                    Section("Devices") {
                        ForEach(model.wireGuardPeers) { peer in
                            NavigationLink { DeviceView(model: model, peer: peer) } label: {
                                deviceRow(peer)
                            }
                            .accessibilityIdentifier("device.\(peer.name)")
                        }
                    }
                }

                // Kept reachable while retained history exists, even with no
                // devices left: the history and its CSV are the record of what
                // was used, and removing the last device must not hide them.
                if !model.wireGuardPeers.isEmpty || !model.history.isEmpty
                    || model.usageTodayTotal.total > 0 {
                    Section("Usage") {
                        LabeledContent("Today", value: Format.bytes(model.usageTodayTotal.total))
                        LabeledContent("This session", value: Format.bytes(model.usage.sessionTotal().total))
                        LabeledContent("Billing cycle", value: cycleValue)
                        NavigationLink {
                            UsageHistoryView(model: model)
                        } label: {
                            Label("Usage history", systemImage: "chart.bar")
                        }
                        .accessibilityIdentifier("usage.history")
                    }
                }

                if model.speedHistory.count > 1 {
                    Section("Speed history") {
                        SpeedHistoryChart(samples: model.speedHistory)
                    }
                }

                if !model.hotspotNeighbors.isEmpty {
                    Section {
                        ForEach(model.hotspotNeighbors, id: \.self) { address in
                            Label(address, systemImage: "wifi")
                                .accessibilityIdentifier("neighbor.\(address)")
                        }
                    } header: {
                        Text("On the hotspot, not using Ferry")
                    } footer: {
                        Text("These devices joined the hotspot but aren't using Ferry, so their traffic isn't shared. Add them with Add a device, or leave them be.")
                    }
                }

                AddDeviceSection(model: model, first: model.wireGuardPeers.isEmpty)

                GuestPassSection(model: model)

                Section {
                    Toggle("Approve new devices", isOn: $model.approvalMode)
                        .accessibilityIdentifier("settings.approvalMode")
                    Picker("Billing cycle starts", selection: $model.billingDay) {
                        ForEach(1...31, id: \.self) { day in
                            Text("Day \(day)").tag(day)
                        }
                    }
                    .accessibilityIdentifier("settings.billingDay")
                    Picker("Monthly data cap", selection: monthlyCapBinding) {
                        Text("Off").tag(nil as UInt64?)
                        Text("10 GB").tag(UInt64(10_000_000_000) as UInt64?)
                        Text("25 GB").tag(UInt64(25_000_000_000) as UInt64?)
                        Text("50 GB").tag(UInt64(50_000_000_000) as UInt64?)
                        Text("100 GB").tag(UInt64(100_000_000_000) as UInt64?)
                    }
                    .accessibilityIdentifier("settings.monthlyCap")
                    Picker("DNS server", selection: $model.dnsChoice) {
                        ForEach(DNSChoice.allCases, id: \.self) { choice in
                            Text(choice.label).tag(choice)
                        }
                    }
                    .accessibilityIdentifier("settings.dns")
                    if model.dnsChoice == .other {
                        TextField("DNS servers", text: $model.dnsOther)
                            .keyboardType(.numbersAndPunctuation)
                            .autocorrectionDisabled()
                            .textInputAutocapitalization(.never)
                            .accessibilityIdentifier("settings.dnsOther")
                        if !model.dnsOther.isEmpty, DNSChoice.servers(typed: model.dnsOther) == nil {
                            Text("One or two IPv4 addresses, like 9.9.9.10. Until then, Ferry asks 1.1.1.1.")
                                .font(.footnote).foregroundStyle(.orange)
                                .accessibilityIdentifier("settings.dnsOtherProblem")
                        }
                    }
                    if model.dnsChoice == .controlD {
                        TextField("Control D profile", text: $model.dnsControlD)
                            .autocorrectionDisabled()
                            .textInputAutocapitalization(.never)
                            .accessibilityIdentifier("settings.dnsControlD")
                        if !model.dnsControlD.isEmpty, DNSChoice.controlD(typed: model.dnsControlD) == nil {
                            Text("The profile ID from your Control D dashboard, like ab12cd34ef. Until then, Ferry asks 1.1.1.1.")
                                .font(.footnote).foregroundStyle(.orange)
                                .accessibilityIdentifier("settings.dnsControlDProblem")
                        }
                    }
                    Toggle("Only share through a VPN", isOn: $model.onlyThroughVPN)
                        .accessibilityIdentifier("settings.onlyThroughVPN")
                    if model.onlyThroughVPN {
                        LabeledContent("Now", value: VPNText.now(vpn: model.vpnReading.vpn != nil, onlyFamily: model.vpnReading.onlyFamily, onlyThroughVPN: model.onlyThroughVPN))
                            .accessibilityIdentifier("settings.vpnNow")
                    }
                    Toggle("Reach the iPhone's local networks", isOn: $model.localNetworksAllowed)
                        .accessibilityIdentifier("settings.localNetworks")
                    Toggle("Proxy for paired devices", isOn: $model.proxyOn)
                        .accessibilityIdentifier("settings.proxy")
                    if model.proxyOn {
                        ForEach(Array(model.pageHosts.enumerated()), id: \.offset) { index, host in
                            LabeledContent(index == 0 ? "Proxy server" : "Proxy server (IPv6)",
                                           value: ProxyAddress.server(host: host))
                                .textSelection(.enabled)
                                .accessibilityIdentifier(index == 0 ? "settings.proxyServer" : "settings.proxyServer6")
                        }
                        LabeledContent("Proxy port", value: String(ProxyAddress.port))
                            .textSelection(.enabled)
                            .accessibilityIdentifier("settings.proxyPort")
                        if let host = model.pageHosts.first {
                            LabeledContent("Automatic proxy (PAC)", value: ProxyAddress.pacURL(host: host))
                                .textSelection(.enabled)
                                .accessibilityIdentifier("settings.proxyPAC")
                        }
                        if model.proxyStats.cantListen {
                            Text("Something else has the proxy port, so the proxy isn't listening. It tries again while sharing is on.")
                                .font(.footnote).foregroundStyle(.orange)
                                .accessibilityIdentifier("settings.proxyCantListen")
                        } else if model.sharing {
                            LabeledContent("Proxy connections", value: String(model.proxyStats.open))
                                .accessibilityIdentifier("settings.proxyOpen")
                        }
                    }
                    NavigationLink {
                        BackupView(model: model)
                    } label: {
                        Label("Backup and restore", systemImage: "externaldrive")
                    }
                    .accessibilityIdentifier("settings.backup")
                } header: {
                    Text("Sharing")
                } footer: {
                    Text("Approve new devices: a device that connects with the QR code waits, passing no traffic, until you approve it. The monthly cap counts Ferry usage across all devices in the billing cycle; at the cap every device pauses until the next cycle. DNS server: devices ask Ferry, and Ferry asks this server, so a change reaches every device at once. A device added before this kept the server its config names. Only share through a VPN: while no VPN carries this iPhone's internet, devices stay connected to Ferry but pass no traffic. Local networks off: devices reach the internet, but not this iPhone's Wi-Fi network, a VPN's private addresses or a Tailscale network. The hotspot itself and Ferry's own addresses are always out of reach. Proxy for paired devices: a device that can set an HTTP or SOCKS5 proxy, but can't run WireGuard, points it at the proxy server and port above, with no login, or at the PAC address for automatic setup. Add the device with Add a device first, so Ferry knows it: only a paired device Ferry allows can use the proxy, under the same approval, pause, caps and speed limits, and its proxy bytes count as its usage. Apps, games and calls that skip the proxy still go out as hotspot data; WireGuard covers the whole device.")
                }

                Section {
                    Picker("Idle timeout", selection: $model.idleTimeoutMinutes) {
                        Text("5 minutes").tag(5)
                        Text("10 minutes").tag(10)
                        Text("30 minutes").tag(30)
                        Text("Never").tag(0)
                    }
                    .accessibilityIdentifier("settings.idleTimeout")
                    Picker("Battery guard", selection: $model.batteryThresholdPercent) {
                        Text("Off").tag(0)
                        ForEach(BatteryGuard.levels, id: \.self) { level in
                            Text(BatteryGuard.label(for: level)).tag(level)
                        }
                    }
                    .accessibilityIdentifier("settings.batteryGuard")
                    Toggle("A device connects", isOn: $model.notifyJoins)
                    Toggle("A device disconnects", isOn: $model.notifyLeaves)
                    Toggle("Sharing stops", isOn: $model.notifyStopped)
                    NavigationLink {
                        DiagnosticsView(model: model)
                    } label: {
                        Label("Diagnostics", systemImage: "stethoscope")
                    }
                    .accessibilityIdentifier("settings.diagnostics")
                } header: {
                    Text("Settings")
                } footer: {
                    Text("Idle timeout: how long Ferry keeps waiting after the hotspot goes before iOS suspends it. Battery guard stops sharing at the chosen level while on battery. When unplugged shares only while charging: unplugging stops sharing, and plugging in starts it again.")
                }
            }
            // The status card says what this screen is, so the root drops the big title. It's still set,
            // because the screens pushed from here use it for their back button.
            .navigationTitle("Ferry")
            .toolbar(.hidden, for: .navigationBar)
            .onOpenURL { model.openBackup($0) }
            .sheet(item: $model.openedBackup) { file in
                RestoreSheet(model: model, file: file)
            }
            .sheet(item: $model.sessionSummaryToShow) { record in
                SessionSummaryView(record: record)
            }
            .sheet(isPresented: $model.showsLocalNetworkIntro) {
                LocalNetworkIntroView(model: model)
            }
        }
    }

    /// "12.3 GB of 50 GB · Nov 15 to Dec 14", or just the dates with no cap.
    private var cycleValue: String {
        let range = model.cycleRange()
        let used = Format.bytes(model.cycleUsageTotal(now: Date()))
        // The range is half-open; the label names the last day in it.
        let dates = "\(Self.dayText(range.start)) to \(Self.dayText(BillingCycle.inclusiveEnd(of: range)))"
        if let cap = model.monthlyCapBytes, cap > 0 {
            return "\(used) of \(Format.bytes(cap)) · \(dates)"
        }
        return "\(used) · \(dates)"
    }

    private var monthlyCapBinding: Binding<UInt64?> {
        Binding(get: { model.monthlyCapBytes }, set: { model.monthlyCapBytes = $0 })
    }

    private static let dayFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.dateFormat = "MMM d"
        return formatter
    }()

    private static func dayText(_ date: Date) -> String {
        dayFormatter.string(from: date)
    }
}

/// The short word a blocked device's row shows.
extension MainView {
    /// One device row: icon, name and caption, then its status. A plain row:
    /// LabeledContent with a Label on its right grows several rows tall inside a
    /// NavigationLink on iOS 27. At accessibility text sizes the status drops
    /// under the name instead of squeezing both onto one line.
    @ViewBuilder
    fileprivate func deviceRow(_ peer: WireGuardSetup.Peer) -> some View {
        let name = VStack(alignment: .leading, spacing: 2) {
            Text(peer.name)
            let caption = deviceCaption(peer, model: model)
            if !caption.isEmpty {
                if model.block(for: peer) != nil || model.needsNewConfig(peer) {
                    Text(caption)
                        .font(.caption)
                        .foregroundStyle(.orange)
                } else {
                    Text(caption)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
        let status = Group {
            if peer.approval == .pending {
                Label("Waiting", systemImage: "hand.raised.fill")
                    .font(.subheadline)
                    .foregroundStyle(.orange)
            } else if model.needsNewConfig(peer) {
                Label("Needs a new config", systemImage: "exclamationmark.triangle")
                    .font(.subheadline)
                    .foregroundStyle(.orange)
            } else if let block = model.block(for: peer) {
                Label(blockLabel(block), systemImage: "pause.circle.fill")
                    .font(.subheadline)
                    .foregroundStyle(.orange)
            } else {
                ConnectedLabel(connected: model.wireGuardConnected.contains(peer.address))
                    .font(.subheadline)
            }
        }
        HStack(spacing: 12) {
            Image(systemName: peer.kind.symbol)
                .foregroundStyle(.secondary)
                .frame(width: 24)
                .accessibilityHidden(true)
            if dynamicTypeSize.isAccessibilitySize {
                VStack(alignment: .leading, spacing: 4) {
                    name
                    status
                }
            } else {
                name
                Spacer()
                status
            }
        }
    }
}

func blockLabel(_ block: AccessBlock) -> String {
    switch block {
    case .notApproved: return "Waiting"
    case .paused: return "Paused"
    case .dailyCap: return "Cap reached"
    case .monthlyCap: return "Monthly cap"
    case .guestAccessEnded: return "Guest ended"
    case .keptOutWithoutVPN: return "Kept out"
    }
}

/// This iPhone's link to the internet while sharing: the data line's network and ping,
/// jitter and loss to the devices' DNS server, measured when the main screen shows and on
/// Measure again (see CarrierQuality). The series ends when the card goes away.
struct CarrierSection: View {
    @ObservedObject var model: Model

    var body: some View {
        let carrier = model.carrierQuality
        Section {
            ForEach(carrier.rows, id: \.id) { row in
                LabeledContent(row.label, value: row.value)
                    .accessibilityElement(children: .combine)
                    .accessibilityIdentifier("carrier.\(row.id)")
            }
            if !carrier.measuring {
                Button(carrier.at == nil && !carrier.noAddress ? "Measure" : "Measure again") {
                    model.measureCarrier()
                }
                .accessibilityIdentifier("carrier.measure")
            }
        } header: {
            Text("Carrier")
        } footer: {
            if let footer = carrier.footer() {
                Text(footer).accessibilityIdentifier("carrier.footer")
            }
        }
        .onAppear { model.measureCarrier() }
        .onDisappear { model.carrierCardHidden() }
    }
}

/// How a finished session went, shown when sharing was stopped from inside the app.
struct SessionSummaryView: View {
    let record: SessionRecord
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            List {
                Section {
                    LabeledContent("Shared for", value: SessionSummary.durationText(record.duration(now: Date())))
                    LabeledContent("Devices that used data", value: "\(record.devicesWithTraffic)")
                    LabeledContent("Used", value: Format.bytes(record.totalUsage.total))
                }
            }
            .navigationTitle("Session summary")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
        .presentationDetents([.medium])
    }
}

/// The small line under a device's name: why it is blocked, its guest time, what it
/// used today and its speed, as much of that as applies.
@MainActor
private func deviceCaption(_ peer: WireGuardSetup.Peer, model: Model) -> String {
    if let block = model.block(for: peer) {
        switch block {
        case .notApproved:
            return "Waiting for approval"
        case .paused(let until):
            if until == .distantFuture { return "Paused" }
            return "Paused until \(Format.dateTime(until))"
        case .dailyCap:
            return "Paused · data cap reached"
        case .monthlyCap:
            return "Paused · monthly cap reached"
        case .guestAccessEnded:
            return "Guest access ended"
        case .keptOutWithoutVPN:
            return "Kept out · no VPN"
        }
    }
    var parts: [String] = []
    if model.needsNewConfig(peer) { parts.append("Needs a new config") }
    if let pass = peer.guestPass {
        if pass.consumedAt != nil {
            parts.append("Guest pass · ends \(Format.dateTime(pass.accessExpiresAt))")
        } else {
            parts.append("Guest pass · code expires \(Format.dateTime(pass.qrExpiresAt))")
        }
    } else if let expires = peer.expiresAt {
        parts.append("Guest · \(Format.remaining(until: expires, now: Date()))")
    }
    let today = model.usageToday(for: peer).total
    if today > 0 { parts.append("\(Format.bytes(today)) today") }
    let speed = model.speed(for: peer)
    if speed.down + speed.up > 0 {
        parts.append("↓ \(Format.speed(speed.down)) ↑ \(Format.speed(speed.up))")
    }
    return parts.joined(separator: " · ")
}

extension SessionRecord: Identifiable {
    var id: Date { startedAt }
}

/// The session's speeds as a graph, down in the accent colour and up in the upload
/// colour — the same colours as everywhere else speeds show.
struct SpeedHistoryChart: View {
    let samples: [Model.SpeedSample]

    /// At most 300 points, so a second of samples an hour long stays cheap to draw.
    private var points: [Model.SpeedSample] {
        let step = max(1, samples.count / 300)
        return samples.enumerated().filter { $0.offset % step == 0 }.map(\.element)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Chart {
                ForEach(points) { sample in
                    LineMark(x: .value("Time", sample.date),
                             y: .value("Speed", sample.down / 1e6),
                             series: .value("Direction", "Down"))
                        .foregroundStyle(Direction.download)
                    LineMark(x: .value("Time", sample.date),
                             y: .value("Speed", sample.up / 1e6),
                             series: .value("Direction", "Up"))
                        .foregroundStyle(Direction.upload)
                }
            }
            .chartYAxisLabel("Mbit/s")
            .frame(height: 120)
            .accessibilityLabel("Speed history graph for this session")
            HStack(spacing: 16) {
                Label("Down", systemImage: "arrow.down").foregroundStyle(Direction.download)
                Label("Up", systemImage: "arrow.up").foregroundStyle(Direction.upload)
            }
            .font(.caption)
        }
        .padding(.vertical, 4)
    }
}

/// How fast data moves right now, down and up.
struct SpeedRow: View {
    let down: Double
    let up: Double

    var body: some View {
        HStack(spacing: 16) {
            Text("\(Image(systemName: "arrow.down")) \(Format.speed(down))")
                .foregroundStyle(Direction.download)
            Text("\(Image(systemName: "arrow.up")) \(Format.speed(up))")
                .foregroundStyle(Direction.upload)
        }
        .font(.headline.monospacedDigit())
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Download \(Format.speed(down)), upload \(Format.speed(up))")
        .accessibilityIdentifier("traffic.speeds")
    }
}

/// Download and upload colours, the same in every speed and card. Orange and red stay for warnings.
enum Direction {
    static let download = Color.accentColor
    /// Darker than the system teal in light mode and lighter in dark mode, so the upload speed
    /// keeps a 4.5:1 contrast on the card in both.
    static let upload = Color(uiColor: UIColor { traits in
        traits.userInterfaceStyle == .dark
            ? UIColor(red: 0.35, green: 0.85, blue: 0.80, alpha: 1)
            : UIColor(red: 0.0, green: 0.47, blue: 0.48, alpha: 1)
    })
}

/// The one-second answer: is this phone sharing right now, and is anyone using it. Turning off
/// Personal Hotspot is how sharing stops, so it says that instead of having a switch.
struct StatusCard: View {
    @ObservedObject var model: Model

    private var tint: Color { model.sharing ? .green : .orange }
    private var sharing: Bool { model.sharing }
    /// Grows with the text size, like the title under it.
    @ScaledMetric(relativeTo: .title) private var iconSize: CGFloat = 44

    /// Sharing gets the brand's two colours, softly. Waiting stays orange, the warning colour.
    private var background: some ShapeStyle {
        sharing
            ? AnyShapeStyle(LinearGradient(colors: [Direction.download.opacity(0.22), Direction.upload.opacity(0.18)],
                                           startPoint: .topLeading, endPoint: .bottomTrailing))
            : AnyShapeStyle(tint.opacity(0.15))
    }

    /// Opens Settings at its main screen, where Personal Hotspot is near the top. Nothing goes
    /// straight to the Personal Hotspot page any more: on iOS 27, App-prefs:INTERNET_TETHERING and
    /// every App-prefs spelling of it open Settings > Apps, and iOS refuses prefs:root= links from apps.
    static func openHotspotSettings() {
        UIApplication.shared.open(URL(string: "App-prefs:")!)
    }

    private var headline: String {
        switch model.wireGuardConnected.count {
        case 0: return "Hotspot is on, no device is using Ferry yet"
        case 1: return "Sharing with 1 device"
        case let n: return "Sharing with \(n) devices"
        }
    }

    var body: some View {
        VStack(spacing: 8) {
            Image(systemName: "link")
                .font(.system(size: iconSize, weight: .semibold))
                .foregroundStyle(.tint)
                .overlay(alignment: .bottomTrailing) {
                    Circle()
                        .fill(tint)
                        .frame(width: 16, height: 16)
                        .overlay(Circle().stroke(Color(.systemBackground), lineWidth: 3))
                        .offset(x: 6, y: 4)
                }
                .accessibilityHidden(true)
            Text(sharing ? "Sharing" : model.running ? "Ferry can't share yet" : "Turn on Personal Hotspot")
                .font(.title.bold())
                .multilineTextAlignment(.center)
                .accessibilityIdentifier("status.title")
            if sharing {
                Text(headline)
                    .font(.headline)
                    .multilineTextAlignment(.center)
                    .accessibilityIdentifier("status.headline")
                Text("To stop, turn off Personal Hotspot.")
                    .font(.subheadline)
                    .multilineTextAlignment(.center)
                    .accessibilityIdentifier("status.stopHint")
            } else if model.running {
                // The WireGuard section under the card says why, and what to do.
                Text("Personal Hotspot is on, but WireGuard isn't running.")
                    .font(.headline)
                    .multilineTextAlignment(.center)
                    .accessibilityIdentifier("status.headline")
            } else {
                Button(action: Self.openHotspotSettings) {
                    // The tint fails contrast on the orange card, so the text is the label colour and the underline
                    // says "tap". Color.primary, because inside a button `.primary` is the button's tint.
                    Text("Settings > Personal Hotspot > Allow Others to Join")
                        .font(.subheadline)
                        .underline()
                        .multilineTextAlignment(.center)
                        .foregroundStyle(Color.primary)
                }
                .accessibilityIdentifier("status.hotspotPath")
                .accessibilityHint("Opens Settings")
            }
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 24)
        .padding(.horizontal)
        .background(background, in: RoundedRectangle(cornerRadius: 24, style: .continuous))
        .animation(.smooth, value: sharing)
    }
}

#Preview("Sharing") {
    let model = Model()
    model.running = true
    model.wireGuardConnected = ["10.7.0.2"]
    return StatusCard(model: model).padding()
}

#Preview("Hotspot on, no device") {
    let model = Model()
    model.running = true
    return StatusCard(model: model).padding()
}

#Preview("Waiting") {
    StatusCard(model: Model()).padding()
}

#Preview("Main screen") {
    MainView()
}
