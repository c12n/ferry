import SwiftUI
import UIKit

/// Add a device: join the hotspot, install WireGuard, get the config into it, turn it on. The
/// steps tick off by themselves (see AddDeviceProgress). While this sheet is open, and for 10
/// minutes after it closes, the code works: the QR code for a phone, the page on the hotspot
/// for a computer, the file for a router (see AddWindow and ConfigPage). Closing it forgets the
/// shared config file, which holds a private key.
struct AddDeviceSheet: View {
    @ObservedObject var model: Model
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase
    @State private var follow = AddDeviceFollow(ready: nil)
    @State private var naming = AddDeviceNaming()
    @State private var kind = Kind.phone
    @State private var captured = UIScreen.main.isCaptured
    @State private var copied = false

    enum Kind: Hashable {
        case phone, android, computer, router
    }

    private var progress: AddDeviceProgress {
        follow.progress(peers: model.wireGuardPeers, connected: model.wireGuardConnected,
                        hotspotOn: model.running)
    }

    var body: some View {
        NavigationStack {
            List {
                if model.localNetworkDenied, !progress.finished {
                    Section {
                        LocalNetworkWarning(id: "add.localNetwork")
                    }
                }
                Section {
                    step(1, title: "Join this iPhone's hotspot") {
                        if progress.joined == .done {
                            note("The hotspot is on. Join it on the new device too.")
                        } else {
                            note("Turn on Personal Hotspot in Settings, then join it on the new device.")
                        }
                    }
                    step(2, title: "Install WireGuard on it") {
                        note("The app is free: App Store, Google Play, or wireguard.com/install.")
                            .accessibilityIdentifier("add.install")
                    }
                    step(3, title: kind == .computer || kind == .router ? "Get the file into WireGuard" : "Scan the code with WireGuard") {
                        config
                    }
                    step(4, title: "Turn it on in WireGuard") {
                        turnOnNote
                    }
                }
                if model.proxyOn, let host = model.pageHosts.first {
                    Section {
                        note("Or use Ferry's proxy: add this device above first, so Ferry knows it. Then set its HTTP or SOCKS5 proxy to \(ProxyAddress.server(host: host)), port \(ProxyAddress.port), with no login. Or point its automatic proxy setting at \(ProxyAddress.pacURL(host: host)). Only a paired device Ferry allows can use it.")
                            .accessibilityIdentifier("add.proxy")
                    }
                }
                if naming.device != nil || progress.heldByApproval {
                    Section {
                        if progress.heldByApproval, let device = progress.device {
                            Label("\(device.name) is connected and waiting for your approval. It passes no traffic until you approve it on the main screen.",
                                  systemImage: "hand.raised.fill")
                                .foregroundStyle(.orange)
                                .accessibilityIdentifier("add.waitingApproval")
                        } else if let device = progress.device {
                            Label("\(device.name) is connected", systemImage: "checkmark.circle.fill")
                                .foregroundStyle(.green)
                                .accessibilityIdentifier("add.connected")
                        }
                        if naming.device != nil {
                            TextField("Device name", text: $naming.draft)
                                .accessibilityIdentifier("add.name")
                        }
                    }
                }
            }
            .navigationTitle("Add a device")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button(naming.device != nil ? "Done" : "Close") { dismiss() }
                        .accessibilityIdentifier("add.done")
                }
            }
        }
        .onAppear {
            model.openAddWindow()
            follow.readyChanged(to: model.wireGuardReady?.id, peers: model.wireGuardPeers)
            updateIdleTimer()
        }
        .onDisappear {
            saveName()
            model.closeAddWindow()
            UIApplication.shared.isIdleTimerDisabled = false
        }
        .onChange(of: model.wireGuardReady?.id) { _, new in
            follow.readyChanged(to: new, peers: model.wireGuardPeers)
        }
        .onChange(of: progress) { old, new in
            naming.follow(new)
            updateIdleTimer()
            if let announcement = new.announcement(after: old) {
                UIAccessibility.post(notification: .announcement, argument: announcement)
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: UIScreen.capturedDidChangeNotification)) { _ in
            captured = UIScreen.main.isCaptured
        }
    }

    /// The page hands out the config only while Ferry is on screen, and a locked iPhone isn't:
    /// the screen stays on until the device connects.
    private func updateIdleTimer() {
        UIApplication.shared.isIdleTimerDisabled = progress.keepsScreenAwake
    }

    private func saveName() {
        if let change = naming.change(in: model.wireGuardPeers) {
            model.renameWireGuardDevice(change.id, to: change.name)
        }
    }

    private func note(_ text: String) -> some View {
        Text(text)
            .font(.subheadline)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
    }

    /// One step: its mark (done, current, later), its title, and what to do.
    private func step<Content: View>(_ number: Int, title: String,
                                     @ViewBuilder content: () -> Content) -> some View {
        let state = progress.steps[number - 1]
        let current = progress.current ?? 5
        return VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 10) {
                Image(systemName: state == .done ? "checkmark.circle.fill"
                      : number == current ? "circle.dotted" : "circle")
                    .foregroundStyle(state == .done ? .green : number == current ? .accentColor : .secondary)
                    .accessibilityHidden(true)
                Text(title)
                    .font(.headline)
                    .foregroundStyle(state == .done ? .secondary : .primary)
            }
            .accessibilityElement(children: .combine)
            .accessibilityLabel("Step \(number) of 4: \(title)\(state == .done ? ", done" : number == current ? ", current step" : "")")
            .accessibilityIdentifier("add.step\(number)")
            content()
        }
        .padding(.vertical, 4)
    }

    @ViewBuilder
    private var turnOnNote: some View {
        switch (progress.tunnel, progress.device) {
        case (.done, _):
            note("Connected")
        case _ where model.localNetworkDenied:
            note("Waiting for Local Network to be on")
        case _ where model.staleConfigShown:
            Text("A device is trying to connect with a config that no longer works. If it's this one, delete its tunnel in WireGuard and scan the code or get the file again.")
                .font(.subheadline)
                .foregroundStyle(.orange)
                .accessibilityIdentifier("add.stale")
        case (.waiting, let device?):
            note("Waiting for \(device.name) to connect")
        default:
            note("In WireGuard, turn on the tunnel you just added. This ticks off by itself when it connects. Then edit the tunnel and turn On-Demand on for this iPhone's hotspot only.")
        }
    }

    @ViewBuilder
    private var config: some View {
        if let device = progress.device {
            note("\(device.name) has it")
        } else if let ready = model.wireGuardReady, let host = model.deviceHost,
                  let text = model.wireGuardConfig(for: ready) {
            let code = ReadyCode.for(ready, host: host) { text }
            VStack(alignment: .leading, spacing: 14) {
                Picker("Kind of device", selection: $kind) {
                    Text("iPhone").tag(Kind.phone)
                    Text("Android").tag(Kind.android)
                    Text("Computer").tag(Kind.computer)
                    Text("Router").tag(Kind.router)
                }
                .pickerStyle(.segmented)
                .accessibilityIdentifier("add.kind")
                switch kind {
                case .phone, .android:
                    scan(code.qr)
                case .computer:
                    download(file: code.file)
                case .router:
                    router(file: code.file)
                }
            }
        } else if model.wireGuardReady != nil {
            Label("Join this iPhone's hotspot first. Your carrier gives this iPhone IPv6 only, so the code appears once a device has joined and Ferry knows its hotspot address.",
                  systemImage: "wifi")
                .font(.subheadline)
                .accessibilityIdentifier("add.joinFirst")
        } else {
            note("Ferry couldn't make a new code right now. Close this and open Add a device again.")
                .accessibilityIdentifier("add.codeProblem")
        }
    }

    @ViewBuilder
    private func scan(_ qr: UIImage?) -> some View {
        if captured {
            Label("The code is hidden while the screen is captured or recorded.", systemImage: "eye.slash")
                .font(.subheadline)
                .accessibilityIdentifier("add.hidden")
        } else if let qr {
            Image(uiImage: qr)
                .interpolation(.none)
                .resizable()
                .scaledToFit()
                .frame(maxWidth: 220)
                // Blank, at the same size, while the scene is inactive or in the background, so
                // the app switcher's snapshot has no config in it. No animation: the snapshot
                // mustn't catch it halfway.
                .opacity(QRCodeVisibility.opacity(sceneActive: scenePhase == .active))
                .animation(nil, value: scenePhase)
                .padding(16)
                .background(.white, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
                .frame(maxWidth: .infinity)
                .accessibilityLabel("QR code for the next device")
                .accessibilityIdentifier("add.qr")
        }
        note(kind == .android
             ? "In WireGuard, tap + and Scan from QR code."
             : "In WireGuard, tap + and Create from QR code. An iPad works the same way.")
            .frame(maxWidth: .infinity)
            .multilineTextAlignment(.center)
            .accessibilityIdentifier("add.scan")
        windowNote
    }

    @ViewBuilder
    private func download(file: URL?) -> some View {
        if model.pageHosts.isEmpty {
            note("The address to open in the computer's browser shows up here once it's on the hotspot.")
                .accessibilityIdentifier("add.laptopLater")
        } else {
            note("Open this in the computer's browser while Ferry is on screen:")
                .accessibilityIdentifier("add.laptop")
            ForEach(Array(model.pageHosts.enumerated()), id: \.offset) { index, host in
                addressRow(ConfigPage.url(host: host),
                           caption: index == 0 ? nil : "On a Mac, or if that one doesn't open:",
                           id: index == 0 ? "add.address" : "add.addressMac")
            }
            if model.pageHosts.count > 1 {
                note("Your carrier gives this iPhone IPv6 only, so the second address is the one a Mac reaches.")
            }
        }
        if let file {
            shareFile(file, text: "AirDrop it to a Mac, then open it in WireGuard.")
        }
        windowNote
    }

    @ViewBuilder
    private func router(file: URL?) -> some View {
        note("On a travel router, import the file in its VPN settings, under WireGuard, then turn its VPN on.")
            .accessibilityIdentifier("add.router")
        if let file {
            shareFile(file, text: nil)
        }
        windowNote
    }

    private func shareFile(_ file: URL, text: String?) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            ShareLink(item: file) {
                Label("Share the file", systemImage: "square.and.arrow.up")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.bordered)
            .controlSize(.large)
            .accessibilityIdentifier("add.share")
            if let text {
                note(text)
                    .frame(maxWidth: .infinity)
                    .multilineTextAlignment(.center)
                    .accessibilityIdentifier("add.airdrop")
            }
        }
    }

    private func addressRow(_ address: String, caption: String?, id: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            if let caption { note(caption) }
            HStack(spacing: 10) {
                Text(address)
                    .font(.title3.weight(.semibold))
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .accessibilityLabel("Page address")
                    .accessibilityValue(address)
                    .accessibilityIdentifier(id)
                Button {
                    UIPasteboard.general.string = address
                    copied = true
                } label: {
                    Label(copied ? "Copied" : "Copy", systemImage: copied ? "checkmark" : "doc.on.doc")
                }
                .accessibilityIdentifier("\(id).copy")
            }
        }
    }

    private var windowNote: some View {
        note("This code works while Add a device is open and for 10 minutes after it closes. For another device, open Add a device again.")
            .frame(maxWidth: .infinity)
            .multilineTextAlignment(.center)
            .accessibilityIdentifier("add.codeWindow")
    }
}
