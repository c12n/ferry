import XCTest
@testable import TetherCore

/// Phase 3: DNS choice, the local-networks settle, kept out without a VPN, share only
/// while charging, and the new settings in a backup.
final class DNSChoiceTests: XCTestCase {
    func testTheDefaultIsCloudflareThroughFerry() {
        XCTAssertEqual(DNSChoice.saved(in: UserDefaults(suiteName: "phase3-empty")!), .cloudflare)
        XCTAssertEqual(DNSChoice.upstream(choice: .cloudflare, other: "", controlD: ""),
                       .servers(["1.1.1.1", "1.0.0.1"]))
        XCTAssertEqual(WireGuardSetup.dns, "10.7.0.1", "configs name Ferry, Ferry asks the picked server")
    }

    func testPresetsAndControlD() {
        XCTAssertEqual(DNSChoice.upstream(choice: .quad9, other: "", controlD: ""),
                       .servers(["9.9.9.9", "149.112.112.112"]))
        XCTAssertEqual(DNSChoice.upstream(choice: .controlD, other: "", controlD: "ab12cd34ef"),
                       .doh(URL(string: "https://dns.controld.com/ab12cd34ef")!))
    }

    func testUnusableTypedTextFallsBackToCloudflare() {
        XCTAssertEqual(DNSChoice.upstream(choice: .other, other: "not an address", controlD: ""),
                       .servers(["1.1.1.1", "1.0.0.1"]))
        XCTAssertEqual(DNSChoice.upstream(choice: .controlD, other: "", controlD: "a b/c"),
                       .servers(["1.1.1.1", "1.0.0.1"]))
    }

    func testTypedServersAreValidated() {
        XCTAssertEqual(DNSChoice.servers(typed: "9.9.9.10, 149.112.112.10"), "9.9.9.10, 149.112.112.10")
        XCTAssertNil(DNSChoice.servers(typed: "172.20.10.1"), "the hotspot itself is refused")
        XCTAssertNil(DNSChoice.servers(typed: "10.7.0.1"), "the tunnel is refused")
        XCTAssertNil(DNSChoice.servers(typed: "127.0.0.1"))
        XCTAssertNil(DNSChoice.servers(typed: "1.1.1.1 1.0.0.1 9.9.9.9"), "at most two")
    }
}

final class LocalNetworksTests: XCTestCase {
    private func defaults() -> UserDefaults {
        let suite = "phase3-local-\(UUID().uuidString)"
        return UserDefaults(suiteName: suite)!
    }

    func testAnExistingSetupKeepsReachingLocalNetworks() {
        let defaults = defaults()
        LocalNetworks.settle(in: defaults, introduced: false) { Data() }
        XCTAssertTrue(LocalNetworks.allowed(in: defaults))
        LocalNetworks.settle(in: defaults, introduced: false) { nil }
        XCTAssertTrue(LocalNetworks.allowed(in: defaults), "settled once: a later launch keeps the answer")
    }

    func testAFreshSetupStartsKeptOut() {
        let defaults = defaults()
        LocalNetworks.settle(in: defaults, introduced: false) { nil }
        XCTAssertFalse(LocalNetworks.allowed(in: defaults))
        let introduced = self.defaults()
        LocalNetworks.settle(in: introduced, introduced: true) { nil }
        XCTAssertTrue(LocalNetworks.allowed(in: introduced), "the Local Network screen passed means set up")
    }

    func testAnUnreadableKeychainSettlesNothing() {
        let defaults = defaults()
        LocalNetworks.settle(in: defaults, introduced: false) { throw CocoaError(.fileReadNoPermission) }
        XCTAssertNil(defaults.object(forKey: LocalNetworks.key), "nothing is saved")
        LocalNetworks.settle(in: defaults, introduced: false) { nil }
        XCTAssertFalse(LocalNetworks.allowed(in: defaults), "the next readable launch settles it")
    }
}

final class KeptOutWithoutVPNTests: XCTestCase {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    private func block(approval: WireGuardSetup.Approval = .approved, pausedUntil: Date? = nil,
                       keptOut: Interfaces.Family?? = nil) -> AccessBlock? {
        AccessControl.block(approval: approval, pausedUntil: pausedUntil, guestAccessExpiresAt: nil,
                            capBytes: nil, usedToday: 0, monthlyCapReached: false, now: now,
                            keptOutWithoutVPN: keptOut)
    }

    func testKeptOutBlocksAnOrdinaryDevice() {
        XCTAssertEqual(block(keptOut: .some(nil)), .keptOutWithoutVPN(onlyFamily: nil))
        XCTAssertEqual(block(keptOut: .some(.ipv4)), .keptOutWithoutVPN(onlyFamily: .ipv4))
        XCTAssertNil(block(), "the setting off blocks nobody")
    }

    func testADevicesOwnReasonIsNamedFirst() {
        XCTAssertEqual(block(approval: .pending, keptOut: .some(nil)), .notApproved)
        XCTAssertEqual(block(pausedUntil: .distantFuture, keptOut: .some(nil)), .paused(until: .distantFuture))
    }

    func testTheWordsExplainAnIPv4OnlyVPN() {
        XCTAssertEqual(VPNText.keptOutLine(onlyFamily: .ipv4), "Your VPN carries only IPv4")
        XCTAssertTrue(VPNText.blocked(onlyFamily: .ipv4).contains("IPv6"))
        XCTAssertEqual(VPNText.now(vpn: false, onlyFamily: nil, onlyThroughVPN: true),
                       "No VPN, devices kept out")
    }
}

final class ShareOnlyWhileChargingTests: XCTestCase {
    func testWhenUnpluggedStopsAtAnyLevelAndRecoversOnPlugIn() {
        let level = BatteryGuard.unplugged
        XCTAssertTrue(BatteryGuard.levels.contains(level))
        XCTAssertTrue(BatteryGuard.shouldStop(level: 1.0, isCharging: false, thresholdPercent: level))
        XCTAssertTrue(BatteryGuard.shouldStop(level: 0.5, isCharging: false, thresholdPercent: level))
        XCTAssertFalse(BatteryGuard.shouldStop(level: 0.5, isCharging: true, thresholdPercent: level))
        XCTAssertFalse(BatteryGuard.shouldWarn(level: 0.5, isCharging: false, thresholdPercent: level),
                       "no warning on the way to a level that's already here")
        XCTAssertTrue(BatteryGuard.recovered(level: 0.5, isCharging: true, thresholdPercent: level))
        XCTAssertFalse(BatteryGuard.recovered(level: 1.0, isCharging: false, thresholdPercent: level))
        XCTAssertEqual(BatteryGuard.label(for: level), "When unplugged")
        XCTAssertEqual(BatteryGuard.label(for: 30), "Stop at 30%")
    }
}

final class Phase3BackupTests: XCTestCase {
    func testNewSettingsRoundTripAndOldBackupsStillDecode() throws {
        var settings = FerryBackup.SettingsEntry(
            idleTimeoutMinutes: 10, batteryThresholdPercent: BatteryGuard.unplugged,
            notifyJoins: true, notifyLeaves: true, notifyStopped: true, approvalMode: false,
            billingDay: 1, monthlyCapBytes: nil, dnsChoice: DNSChoice.quad9.rawValue,
            dnsOther: "9.9.9.10", dnsControlD: "ab12cd34ef", onlyThroughVPN: true,
            localNetworksAllowed: false)
        let data = try JSONEncoder().encode(settings)
        XCTAssertEqual(try JSONDecoder().decode(FerryBackup.SettingsEntry.self, from: data), settings)

        // A backup from before these settings: the new fields are simply absent.
        let old = """
        {"idleTimeoutMinutes":10,"batteryThresholdPercent":0,"notifyJoins":true,"notifyLeaves":true,
         "notifyStopped":true,"approvalMode":false,"billingDay":1}
        """
        let decoded = try JSONDecoder().decode(FerryBackup.SettingsEntry.self, from: Data(old.utf8))
        XCTAssertNil(decoded.dnsChoice)
        XCTAssertNil(decoded.onlyThroughVPN)
        XCTAssertNil(decoded.localNetworksAllowed)

        settings.dnsChoice = "no-such-choice"
        settings.dnsOther = "9.9.9.10\u{0007}extra"
        var backup = FerryBackup(formatVersion: 1, appVersion: "1.4.0", createdAt: Date(),
                                 includesKeys: false, serverPrivateKey: nil, peers: [],
                                 deniedKeys: [], settings: settings)
        // A settings-only file may not carry the Control D profile: that is a
        // secret, and secrets only travel in the encrypted backup.
        XCTAssertThrowsError(try backup.validated(encrypted: false))
        backup.settings.dnsControlD = nil
        let cleaned = try backup.validated(encrypted: false)
        XCTAssertNil(cleaned.settings.dnsChoice, "an unknown choice is dropped, not restored")
        XCTAssertFalse(cleaned.settings.dnsOther?.contains("\u{0007}") ?? true)
    }
}

final class VPNReadingTests: XCTestCase {
    private let addresses = ["pdp_ip0: 10.0.0.2", "pdp_ip0: 2607:7700::2", "utun4: 10.8.0.2", "utun4: fd00::2"]

    func testATunnelCarryingEverythingCounts() {
        let reading = Interfaces.reading(nat64: { nil }, addresses: addresses) { _ in .local("10.8.0.2") }
        XCTAssertEqual(reading.vpn, "utun4")
    }

    func testAnIPv4OnlyVPNDoesNotCountAndSaysWhy() {
        let reading = Interfaces.reading(nat64: { nil }, addresses: addresses) { host in
            host.contains(":") ? .local("2607:7700::2") : .local("10.8.0.2")
        }
        XCTAssertNil(reading.vpn)
        XCTAssertEqual(reading.onlyFamily, .ipv4)
    }

    func testNoVPNAtAll() {
        let reading = Interfaces.reading(nat64: { nil }, addresses: ["pdp_ip0: 10.0.0.2", "pdp_ip0: 2607:7700::2"]) { host in
            host.contains(":") ? .local("2607:7700::2") : .local("10.0.0.2")
        }
        XCTAssertNil(reading.vpn)
        XCTAssertNil(reading.onlyFamily)
    }
}
