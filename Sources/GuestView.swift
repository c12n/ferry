import SwiftUI
import UIKit

/// One-time guest passes, on the main screen: make one, see the ones still out
/// there, take one back. A pass is a device like any other once used; while unused
/// it is a code with a deadline, and its key lives in memory only (see Model).
struct GuestPassSection: View {
    @ObservedObject var model: Model
    @State private var shownPass: WireGuardSetup.Peer?

    private var passes: [WireGuardSetup.Peer] {
        model.wireGuardPeers.filter { $0.guestPass != nil }
    }

    var body: some View {
        Section {
            ForEach(passes) { peer in
                if let pass = peer.guestPass {
                    HStack(spacing: 12) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(peer.name)
                            Text(pass.consumedAt != nil
                                 ? "Used · access ends \(Format.dateTime(pass.accessExpiresAt))"
                                 : "Not used · code expires \(Format.dateTime(pass.qrExpiresAt))")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        if pass.consumedAt == nil {
                            if model.guestKeyIDs.contains(peer.id) {
                                Button("Show code") { shownPass = peer }
                                    .font(.subheadline)
                            }
                            Button("Revoke", role: .destructive) { model.revokeGuestPass(peer) }
                                .font(.subheadline)
                        }
                    }
                }
            }
            Button {
                shownPass = model.createGuestPass()
            } label: {
                Label("New one-time guest code", systemImage: "qrcode")
            }
            .disabled(model.wireGuardPeers.filter { $0.guestPass != nil && $0.guestPass?.consumedAt == nil }.count >= Model.maxUnusedGuestPasses)
            .accessibilityIdentifier("guest.new")
        } header: {
            Text("Guest passes")
        } footer: {
            Text("A guest code works once, for one device, and only for 10 minutes. Whoever uses it gets access until 4 hours after the code was made. The code can't be shown again once its screen is closed, and a code that lapses unused can never be used.")
        }
        .sheet(item: $shownPass) { peer in
            GuestQRView(model: model, peer: peer)
        }
    }
}

/// The guest code itself, while it can still be shown: the QR code, its countdown,
/// and the ways out. The code is blanked while the screen is being captured or
/// recorded, and after a screenshot the person is offered a fresh code, since the
/// old one may now be in a photo. Closing this screen forgets the key for good.
///
/// The screen follows the live pass, not the copy it was opened with: once the
/// code is used, lapses or is revoked, the QR goes away and the screen says what
/// happened instead of showing a dead credential.
struct GuestQRView: View {
    @ObservedObject var model: Model
    let peer: WireGuardSetup.Peer
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase
    @State private var captured = UIScreen.main.isCaptured
    @State private var tookScreenshot = false
    @State private var replacement: WireGuardSetup.Peer?
    @State private var revokeFailed = false
    /// The QR image, made once per config: this screen redraws every second for
    /// the countdown, and rendering the code each time cost a CIContext a second.
    @State private var qr: (config: String, image: UIImage?)?

    /// The pass as it is now, or nil once it has been removed.
    private var live: WireGuardSetup.Peer? {
        model.wireGuardPeers.first { $0.id == peer.id }
    }

    private var pass: WireGuardSetup.GuestPass? { live?.guestPass ?? peer.guestPass }

    var body: some View {
        NavigationStack {
            TimelineView(.periodic(from: .now, by: 1)) { context in
                List {
                    Section {
                        stateRow(now: context.date)
                    }
                    if let pass, live?.guestPass?.consumedAt == nil, replacement == nil {
                        Section {
                            LabeledContent("Code expires", value: Format.dateTime(pass.qrExpiresAt))
                            LabeledContent("Time left", value: Format.remaining(until: pass.qrExpiresAt, now: context.date))
                            LabeledContent("Access after use", value: "Until \(Format.dateTime(pass.accessExpiresAt))")
                        }
                    }
                    if tookScreenshot, replacement == nil, live?.guestPass?.consumedAt == nil {
                        Section {
                            Text("You took a screenshot. If the code is in it, anyone with the photo can use it first.")
                            Button("Replace this code with a new one") {
                                replacement = model.regenerateGuestPass(peer)
                                if replacement == nil { revokeFailed = true }
                            }
                            .accessibilityIdentifier("guest.regenerate")
                        }
                    }
                    if revokeFailed {
                        Section {
                            Label("That couldn't be saved, so this pass is blocked but still listed. Try again.", systemImage: "exclamationmark.triangle")
                                .foregroundStyle(.orange)
                                .accessibilityIdentifier("guest.revokeFailed")
                        }
                    }
                    if replacement == nil, live?.guestPass?.consumedAt == nil {
                        Section {
                            Button("Revoke this pass", role: .destructive) {
                                if model.revokeGuestPass(peer) {
                                    dismiss()
                                } else {
                                    revokeFailed = true
                                }
                            }
                            .accessibilityIdentifier("guest.revoke")
                        }
                    }
                }
            }
            .navigationTitle("One-time guest code")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: UIScreen.capturedDidChangeNotification)) { _ in
            captured = UIScreen.main.isCaptured
        }
        .onReceive(NotificationCenter.default.publisher(for: UIApplication.userDidTakeScreenshotNotification)) { _ in
            tookScreenshot = true
        }
        // The replacement opens over this screen, so its code is shown at once
        // instead of the sheet closing on the person who asked for it.
        .sheet(item: $replacement) { newPeer in
            GuestQRView(model: model, peer: newPeer)
        }
        .onDisappear {
            model.discardGuestKey(peer.id)
        }
    }

    /// What the top of the screen shows: the code while it can still be used,
    /// and what happened to it once it can't.
    @ViewBuilder
    private func stateRow(now: Date) -> some View {
        if replacement != nil {
            Label("This code was replaced. The new one is on the screen over this one.", systemImage: "arrow.triangle.2.circlepath")
                .accessibilityIdentifier("guest.replaced")
        } else if let live, let pass = live.guestPass, pass.consumedAt != nil {
            Label(live.approval == .pending
                  ? "The guest connected and is waiting for your approval. Access ends \(Format.dateTime(pass.accessExpiresAt))."
                  : "The guest connected. Access ends \(Format.dateTime(pass.accessExpiresAt)).",
                  systemImage: "checkmark.circle.fill")
                .accessibilityIdentifier("guest.connected")
        } else if live == nil {
            Label("This code is no longer valid. Make a new one.", systemImage: "exclamationmark.triangle")
                .accessibilityIdentifier("guest.gone")
        } else if let pass, now > pass.qrExpiresAt {
            Label("This code expired unused and can never be used. Make a new one.", systemImage: "clock.badge.xmark")
                .accessibilityIdentifier("guest.expired")
        } else if captured {
            Label("The code is hidden while the screen is captured or recorded.", systemImage: "eye.slash")
                .accessibilityIdentifier("guest.hidden")
        } else if let config = model.guestConfig(for: peer) {
            if let image = qr?.config == config ? qr?.image : nil {
                Image(uiImage: image)
                    .interpolation(.none)
                    .resizable()
                    .scaledToFit()
                    .frame(maxWidth: 240)
                    // Blank while the scene is inactive, so the app switcher's
                    // snapshot has no code in it.
                    .opacity(QRCodeVisibility.opacity(sceneActive: scenePhase == .active))
                    .animation(nil, value: scenePhase)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 8)
                    .accessibilityLabel("One-time guest QR code")
                    .accessibilityIdentifier("guest.qr")
            } else {
                // Made off the redraw path, once for this config.
                Label("Making the code…", systemImage: "qrcode")
                    .task(id: config) { qr = (config, QRCode.image(config)) }
            }
        } else if model.guestKeyInMemory(peer) {
            Label("Join this iPhone's hotspot first. Your carrier gives this iPhone IPv6 only, so the code appears once a device has joined and Ferry knows its hotspot address.", systemImage: "wifi")
                .accessibilityIdentifier("guest.joinFirst")
        } else {
            Label("This code can no longer be shown. Make a new one.", systemImage: "exclamationmark.triangle")
        }
    }
}
