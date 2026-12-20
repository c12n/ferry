import XCTest
@testable import TetherCore

final class BackupTests: XCTestCase {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    private var settings: FerryBackup.SettingsEntry {
        FerryBackup.SettingsEntry(idleTimeoutMinutes: 10, batteryThresholdPercent: 0,
                                  notifyJoins: true, notifyLeaves: true, notifyStopped: true,
                                  approvalMode: false, billingDay: 15, monthlyCapBytes: nil)
    }

    /// A matched key pair by default, as validation now requires; passing a
    /// public key alone makes a keyless entry, like a paired device's.
    private func peerEntry(name: String = "iPad", address: String = "10.7.0.2",
                           publicKey: Data? = nil,
                           host: String? = nil) -> FerryBackup.PeerEntry {
        let privateKey = Data(repeating: 9, count: 32)
        return FerryBackup.PeerEntry(id: UUID(), name: name,
                              publicKey: publicKey ?? WireGuardSetup.publicKey(of: privateKey),
                              privateKey: publicKey == nil ? privateKey : nil, address: address,
                              kind: "ipad", approval: "approved", capBytes: nil,
                              downLimitBps: nil, upLimitBps: nil, expiresAt: nil,
                              pausedUntil: nil, guestConsumed: false, host: host)
    }

    private func backup(peers: [FerryBackup.PeerEntry], serverKey: Data? = Data(repeating: 3, count: 32),
                        version: Int = 1, denied: [Data] = []) -> FerryBackup {
        FerryBackup(formatVersion: version, appVersion: "1.2.0", createdAt: now, includesKeys: serverKey != nil,
                    serverPrivateKey: serverKey, peers: peers, deniedKeys: denied, settings: settings)
    }

    func testAValidBackupRestores() throws {
        let doc = try backup(peers: [peerEntry()]).validated()
        let setup = try doc.makeSetup(currentDeniedKeys: [], now: now)
        XCTAssertEqual(setup.serverPrivateKey, Data(repeating: 3, count: 32))
        XCTAssertEqual(setup.peers.count, 1)
        XCTAssertEqual(setup.peers[0].name, "iPad")
        XCTAssertEqual(setup.peers[0].address, "10.7.0.2")
        XCTAssertNotNil(setup.ready, "a restored setup makes a fresh ready device")
    }

    func testMakingABackupFromASetup() throws {
        var setup = WireGuardSetup.new()
        let peer = setup.addPeer(name: "iPad")!
        setup.prepareReady()
        let doc = FerryBackup.make(from: setup, settings: settings, includesKeys: true, appVersion: "1.2.0", now: now)
        XCTAssertEqual(doc.peers.map(\.id), [peer.id], "the ready device is not exported")
        XCTAssertEqual(doc.peers[0].privateKey, peer.privateKey)
        let plain = FerryBackup.make(from: setup, settings: settings, includesKeys: false, appVersion: "1.2.0", now: now)
        XCTAssertNil(plain.serverPrivateKey, "the plain export holds no keys")
        XCTAssertTrue(plain.peers.isEmpty, "and no device records either: settings only")
        XCTAssertTrue(plain.deniedKeys.isEmpty)
    }

    func testADeviceHostSurvivesABackup() throws {
        let host = "2600:1000:2000:3000:4000:5000:6000:7000"
        let doc = try backup(peers: [peerEntry(host: host)]).validated()
        let setup = try doc.makeSetup(currentDeniedKeys: [], now: now)
        XCTAssertEqual(setup.peers[0].host, host)
        var made = WireGuardSetup.new()
        var peer = made.addPeer(name: "Mac")!
        made.removePeer(peer.id)
        peer.host = host
        made.peers.append(peer)
        let exported = FerryBackup.make(from: made, settings: settings, includesKeys: true, appVersion: "1.4.0", now: now)
        XCTAssertEqual(exported.peers[0].host, host)
    }

    func testAPlantedHostIsRejected() {
        for host in ["evil.example", "172.20.10.1\nAllowedIPs = 0.0.0.0/0", "[::1]:51820", "999.1.1.1", ""] {
            XCTAssertThrowsError(try backup(peers: [peerEntry(host: host)]).validated(), host) {
                XCTAssertEqual($0 as? BackupError, .badValue(field: "host"))
            }
        }
    }

    func testAnUnknownVersionIsRejected() {
        XCTAssertThrowsError(try backup(peers: [], version: 2).validated()) { error in
            XCTAssertEqual(error as? BackupError, .unsupportedVersion(2))
        }
    }

    func testBadKeysAreRejected() {
        XCTAssertThrowsError(try backup(peers: [peerEntry(publicKey: Data(repeating: 1, count: 16))]).validated()) {
            XCTAssertEqual($0 as? BackupError, .badPeerKey(name: "iPad"))
        }
        XCTAssertThrowsError(try backup(peers: [], serverKey: Data(repeating: 1, count: 8)).validated()) {
            XCTAssertEqual($0 as? BackupError, .badServerKey)
        }
        var shortPrivate = peerEntry()
        shortPrivate.privateKey = Data(repeating: 1, count: 4)
        XCTAssertThrowsError(try backup(peers: [shortPrivate]).validated()) {
            XCTAssertEqual($0 as? BackupError, .badPeerKey(name: "iPad"))
        }
        XCTAssertThrowsError(try backup(peers: [], denied: [Data(repeating: 1, count: 3)]).validated()) {
            XCTAssertEqual($0 as? BackupError, .badDeniedKey)
        }
    }

    func testAddressesMustBeOneTunnelAddressEach() {
        for bad in ["0.0.0.0", "0.0.0.0/0", "10.7.0.2/32", "10.7.0.1", "10.7.0.255", "10.7.1.2",
                    "192.168.1.5", "10.7.0.300", "10.7.0", "10.7.0.02", "10.7.0.2 ", "a.b.c.d", ""] {
            XCTAssertThrowsError(try backup(peers: [peerEntry(address: bad)]).validated(),
                                 "address \(bad) must be refused") {
                XCTAssertEqual($0 as? BackupError, .badAddress(bad))
            }
        }
        XCTAssertNoThrow(try backup(peers: [peerEntry(address: "10.7.0.254")]).validated())
    }

    func testDuplicateAddressesAreRejected() {
        // wireguard-go gives a shared prefix to the last device added with it, so a
        // duplicate would silently hand one device's traffic to another.
        let a = peerEntry(address: "10.7.0.2")
        var b = peerEntry(name: "Mac", address: "10.7.0.2")
        b.publicKey = Data(repeating: 8, count: 32)
        XCTAssertThrowsError(try backup(peers: [a, b]).validated()) {
            XCTAssertEqual($0 as? BackupError, .duplicateAddress("10.7.0.2"))
        }
    }

    func testNamesAreSanitizedSoAPlantedFileCantInjectLines() throws {
        // A name is free text in the file. A newline in one is how it would try to
        // inject a line into a config; validation strips control characters.
        let doc = try backup(peers: [peerEntry(name: "Evil\nreplace_peers=true")]).validated()
        XCTAssertEqual(doc.peers[0].name, "Evilreplace_peers=true")
        XCTAssertFalse(doc.peers[0].name.contains("\n"))
        XCTAssertEqual(BackupValidation.sanitizedName("  A\r\nB  "), "AB")
        XCTAssertEqual(BackupValidation.sanitizedName(String(repeating: "x", count: 100)).count, 40)
        XCTAssertEqual(BackupValidation.sanitizedName("   "), "Device")
        XCTAssertEqual(BackupValidation.sanitizedName("Kitchen iPad"), "Kitchen iPad")
    }

    func testUnknownKindsAndApprovalsAreRejected() {
        var badKind = peerEntry()
        badKind.kind = "toaster"
        XCTAssertThrowsError(try backup(peers: [badKind]).validated()) {
            XCTAssertEqual($0 as? BackupError, .badValue(field: "kind"))
        }
        var badApproval = peerEntry()
        badApproval.approval = "maybe"
        XCTAssertThrowsError(try backup(peers: [badApproval]).validated()) {
            XCTAssertEqual($0 as? BackupError, .badValue(field: "approval"))
        }
    }

    func testASettingsOnlyBackupCantMakeASetup() throws {
        var entry = peerEntry()
        entry.privateKey = nil
        let doc = try backup(peers: [entry], serverKey: nil).validated()
        XCTAssertThrowsError(try doc.makeSetup(currentDeniedKeys: [], now: now)) {
            XCTAssertEqual($0 as? BackupError, .settingsOnly)
        }
    }

    func testTheDenylistIsMergedAndWins() throws {
        let deniedKey = peerEntry().publicKey // the peer entry's key
        let otherDenied = Data(repeating: 42, count: 32)
        let doc = try backup(peers: [peerEntry()], denied: [otherDenied]).validated()
        let setup = try doc.makeSetup(currentDeniedKeys: [deniedKey], now: now)
        XCTAssertTrue(setup.peers.isEmpty, "a device denied since the backup stays out")
        XCTAssertEqual(Set(setup.deniedKeys), [deniedKey, otherDenied], "the lists are unioned, never replaced")
    }

    func testExpiredGuestsAreDroppedAndUsedGuestPassesComeBackUsed() throws {
        var expired = peerEntry(name: "Old guest")
        expired.expiresAt = now.addingTimeInterval(-3600)
        var guest = peerEntry(name: "Guest", address: "10.7.0.3")
        guest.publicKey = Data(repeating: 11, count: 32)
        guest.privateKey = nil
        guest.guestConsumed = true
        guest.expiresAt = now.addingTimeInterval(3600)
        let setup = try backup(peers: [expired, guest]).validated().makeSetup(currentDeniedKeys: [], now: now)
        XCTAssertEqual(setup.peers.map(\.name), ["Guest"], "the expired guest is dropped")
        XCTAssertNotNil(setup.peers[0].guestPass?.consumedAt, "a used guest pass comes back used")
        XCTAssertEqual(setup.peers[0].guestPass?.accessExpiresAt, now.addingTimeInterval(3600))
        XCTAssertEqual(setup.peers[0].privateKey, Data(), "and keyless")
    }

    func testEncryptionRoundTrips() throws {
        let plain = Data("the backup document".utf8)
        let sealed = try BackupCrypto.seal(plain, password: "correct horse", iterations: 1_000)
        XCTAssertTrue(BackupCrypto.isEncrypted(sealed))
        XCTAssertFalse(BackupCrypto.isEncrypted(plain))
        XCTAssertEqual(try BackupCrypto.open(sealed, password: "correct horse"), plain)
        XCTAssertThrowsError(try BackupCrypto.open(sealed, password: "wrong")) {
            XCTAssertEqual($0 as? BackupError, .wrongPasswordOrCorrupt)
        }
        var tampered = sealed
        tampered[tampered.count - 1] ^= 0xff
        XCTAssertThrowsError(try BackupCrypto.open(tampered, password: "correct horse"),
                             "a changed byte fails the GCM tag") {
            XCTAssertEqual($0 as? BackupError, .wrongPasswordOrCorrupt)
        }
        XCTAssertThrowsError(try BackupCrypto.open(plain, password: "x")) {
            XCTAssertEqual($0 as? BackupError, .notABackup)
        }
    }

    // MARK: - Restore preview

    func testCutOffNamesWhatStopsConnecting() throws {
        var here = WireGuardSetup.new()
        let kept = here.addPeer(name: "iPad")!
        let lost = here.addPeer(name: "Pixel")!
        // The backup is this setup's own, so nothing is cut off.
        let own = try FerryBackup.make(from: here, settings: settings, includesKeys: true,
                                       appVersion: "1.4.0", now: now).validated()
        XCTAssertEqual(own.cutOff(from: here), [])

        // A backup without the Pixel cuts it off, and only it.
        var smaller = here
        smaller.removePeer(lost.id)
        let without = try FerryBackup.make(from: smaller, settings: settings, includesKeys: true,
                                           appVersion: "1.4.0", now: now).validated()
        XCTAssertEqual(without.cutOff(from: here).map(\.name), ["Pixel"])
        XCTAssertEqual(without.cutOff(from: here).first?.reason, .notInBackup)

        // The same devices under another server key: both need a new config.
        var other = FerryBackup.make(from: here, settings: settings, includesKeys: true,
                                     appVersion: "1.4.0", now: now)
        other.serverPrivateKey = Data(repeating: 4, count: 32)
        let otherKey = try other.validated()
        XCTAssertEqual(Set(otherKey.cutOff(from: here).map(\.reason)), [.otherServerKey])

        // The iPad at another address in the backup.
        var moved = FerryBackup.make(from: here, settings: settings, includesKeys: true,
                                     appVersion: "1.4.0", now: now)
        moved.peers[0].address = "10.7.0.9"
        let movedDoc = try moved.validated()
        XCTAssertEqual(movedDoc.cutOff(from: here).map(\.name), [kept.name])
        XCTAssertEqual(movedDoc.cutOff(from: here).first?.reason, .otherAddress)

        // A settings-only backup replaces no setup, so it cuts off nothing.
        let plain = try FerryBackup.make(from: here, settings: settings, includesKeys: false,
                                         appVersion: "1.4.0", now: now).validated()
        XCTAssertEqual(plain.cutOff(from: here), [])
    }

    func testDroppedDevicesAreDeniedAndExpired() throws {
        var expired = peerEntry(name: "Guest", address: "10.7.0.3",
                                publicKey: Data(repeating: 8, count: 32))
        expired.expiresAt = now.addingTimeInterval(-60)
        let doc = try backup(peers: [peerEntry(), expired],
                             denied: [peerEntry().publicKey]).validated()
        XCTAssertEqual(doc.droppedDevices(currentDeniedKeys: [], now: now), ["iPad", "Guest"])
        let plain = try backup(peers: [expired], serverKey: nil).validated()
        XCTAssertEqual(plain.droppedDevices(currentDeniedKeys: [], now: now), [],
                       "a settings-only backup restores no devices")
    }

    func testSettingsChangesListOnlyWhatChanges() throws {
        var next = settings
        next.idleTimeoutMinutes = 30
        next.approvalMode = true
        next.notifyJoins = false
        next.dnsChoice = DNSChoice.quad9.rawValue
        var doc = backup(peers: [])
        doc.settings = next
        let changes = try doc.validated().settingsChanges(from: settings)
        XCTAssertEqual(changes.map(\.title),
                       ["Idle timeout", "Approve new devices", "DNS server", "A device connects"])
        XCTAssertEqual(changes[0].shown, "10 minutes → 30 minutes")
        XCTAssertEqual(changes[0].spoken, "Idle timeout, 10 minutes, changes to 30 minutes")
        XCTAssertTrue(changes[3].notice)
        // The same settings change nothing, and a backup that leaves the Phase 3
        // settings out doesn't touch them either.
        XCTAssertEqual(try backup(peers: []).validated().settingsChanges(from: settings), [])
    }

    func testSettingsChangesNeverShowTheControlDProfile() throws {
        var current = settings
        current.dnsChoice = DNSChoice.controlD.rawValue
        current.dnsControlD = "old-profile-id"
        var next = current
        next.dnsControlD = "new-profile-id"
        var doc = backup(peers: [])
        doc.settings = next
        let changes = try doc.validated().settingsChanges(from: current)
        XCTAssertEqual(changes.count, 1)
        XCTAssertFalse(changes[0].shown.contains("profile-id"), "the profile is named, never shown")
    }

    func testConfirmationNamesTheCutOffDevices() {
        let cut = [FerryBackup.CutOff(name: "Pixel", publicKey: Data(), reason: .notInBackup),
                   FerryBackup.CutOff(name: "Mac", publicKey: Data(), reason: .otherServerKey)]
        XCTAssertTrue(FerryBackup.confirmation(cutOff: cut, settingsOnly: false)
            .contains("Pixel and Mac stop connecting."))
        XCTAssertTrue(FerryBackup.confirmation(cutOff: [], settingsOnly: false)
            .contains("Connected devices drop"))
        XCTAssertTrue(FerryBackup.confirmation(cutOff: cut, settingsOnly: true)
            .contains("only its settings are restored"))
    }

    func testAnOpenedBackupIsReadAndTheInboxCopyDeleted() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("ferry-restore-test-\(UUID().uuidString)", isDirectory: true)
        let inbox = dir.appendingPathComponent("Inbox", isDirectory: true)
        try FileManager.default.createDirectory(at: inbox, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let handed = inbox.appendingPathComponent("Ferry-backup.ferrybackup")
        try Data("backup bytes".utf8).write(to: handed)
        let opened = RestoreFile.opened(handed, inbox: inbox)
        XCTAssertEqual(opened?.name, "Ferry-backup.ferrybackup")
        XCTAssertEqual(try opened?.contents.get(), Data("backup bytes".utf8))
        XCTAssertFalse(FileManager.default.fileExists(atPath: handed.path),
                       "the copy Mail or AirDrop handed over doesn't stay behind")

        // A file lent in place (Files) is read and left where it is.
        let lent = dir.appendingPathComponent("Ferry-settings.ferrybackup")
        try Data("settings".utf8).write(to: lent)
        XCTAssertNotNil(RestoreFile.opened(lent, inbox: inbox))
        XCTAssertTrue(FileManager.default.fileExists(atPath: lent.path))

        XCTAssertNil(RestoreFile.opened(URL(string: "https://example.com/backup")!, inbox: inbox),
                     "a link isn't a backup")
    }
}

final class SessionRecordTests: XCTestCase {
    private let start = Date(timeIntervalSince1970: 1_800_000_000)

    private func record(seconds: TimeInterval, used: UInt64 = 0, reason: String? = nil) -> SessionRecord {
        var record = SessionRecord(startedAt: start, lastHeartbeatAt: start.addingTimeInterval(seconds))
        if used > 0 { record.perPeer["a"] = DeviceUsage(up: 0, down: used) }
        record.endedAt = start.addingTimeInterval(seconds)
        record.endReason = reason
        return record
    }

    func testShortOrEmptySessionsDontPost() {
        XCTAssertFalse(SessionSummary.shouldPost(record(seconds: 59, used: 1_000), now: start))
        XCTAssertFalse(SessionSummary.shouldPost(record(seconds: 3_600, used: 0), now: start),
                       "an hour of nothing is still nothing")
        XCTAssertTrue(SessionSummary.shouldPost(record(seconds: 60, used: 1), now: start))
    }

    func testDevicesMeansDevicesThatMovedData() {
        var record = SessionRecord(startedAt: start, lastHeartbeatAt: start)
        record.perPeer["a"] = DeviceUsage(up: 0, down: 10)
        record.perPeer["b"] = DeviceUsage()
        record.perPeer["c"] = DeviceUsage(up: 5, down: 0)
        XCTAssertEqual(record.devicesWithTraffic, 2, "a handshake alone doesn't count")
        XCTAssertEqual(record.totalUsage, DeviceUsage(up: 5, down: 10))
    }

    func testAnUnexpectedSessionClosesAtItsLastHeartbeat() {
        var open = SessionRecord(startedAt: start, lastHeartbeatAt: start.addingTimeInterval(600))
        open.perPeer["a"] = DeviceUsage(up: 0, down: 10)
        let closed = open.closedUnexpectedly()
        XCTAssertEqual(closed.endedAt, start.addingTimeInterval(600))
        XCTAssertEqual(closed.endReason, "unexpected")
        XCTAssertEqual(SessionSummary.title(closed), "Ferry stopped unexpectedly")
        XCTAssertTrue(SessionSummary.body(closed, now: start).contains("It stopped at"),
                      SessionSummary.body(closed, now: start))
    }

    func testStaleness() {
        let fresh = SessionRecord(startedAt: start, lastHeartbeatAt: start)
        XCTAssertFalse(fresh.isStale(now: start.addingTimeInterval(3600)))
        XCTAssertTrue(fresh.isStale(now: start.addingTimeInterval(25 * 3600)))
        var closed = fresh
        closed.endedAt = start
        XCTAssertFalse(closed.isStale(now: start.addingTimeInterval(48 * 3600)), "a closed record isn't stale, it's history")
    }

    func testDurationText() {
        XCTAssertEqual(SessionSummary.durationText(45 * 60), "45 min")
        XCTAssertEqual(SessionSummary.durationText(2 * 3600 + 5 * 60), "2 h 5 min")
        XCTAssertEqual(SessionSummary.durationText(2 * 3600), "2 h")
        XCTAssertEqual(SessionSummary.durationText(26 * 3600), "1 d 2 h")
        XCTAssertEqual(SessionSummary.durationText(24 * 3600), "1 d")
        XCTAssertEqual(SessionSummary.durationText(30), "1 min", "never zero minutes")
    }

    func testTheBody() {
        let body = SessionSummary.body(record(seconds: 3_900, used: 2_000_000), now: start)
        XCTAssertTrue(body.contains("1 h 5 min"), body)
        XCTAssertTrue(body.contains("1 device"), body)
        XCTAssertTrue(body.contains("used."), body)
    }

}

/// The 1.4.0 audit's backup findings: planted files must not replace keys,
/// duplicate identities, or save values that trap on the next launch.
final class BackupAuditTests: XCTestCase {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)
    private var settings: FerryBackup.SettingsEntry {
        FerryBackup.SettingsEntry(idleTimeoutMinutes: 10, batteryThresholdPercent: 0,
                                  notifyJoins: true, notifyLeaves: true, notifyStopped: true,
                                  approvalMode: false, billingDay: 15, monthlyCapBytes: nil)
    }
    private func entry(name: String = "iPad", address: String = "10.7.0.2",
                       seed: UInt8 = 9) -> FerryBackup.PeerEntry {
        let privateKey = Data(repeating: seed, count: 32)
        return FerryBackup.PeerEntry(id: UUID(), name: name,
                                     publicKey: WireGuardSetup.publicKey(of: privateKey),
                                     privateKey: privateKey, address: address,
                                     kind: "ipad", approval: "approved", capBytes: nil,
                                     downLimitBps: nil, upLimitBps: nil, expiresAt: nil,
                                     pausedUntil: nil, guestConsumed: false, host: nil)
    }
    private func doc(peers: [FerryBackup.PeerEntry], includesKeys: Bool = true,
                     serverKey: Data? = Data(repeating: 3, count: 32)) -> FerryBackup {
        FerryBackup(formatVersion: 1, appVersion: "1.2.0", createdAt: now, includesKeys: includesKeys,
                    serverPrivateKey: serverKey, peers: peers, deniedKeys: [], settings: settings)
    }

    func testAPlainFileCantReplaceKeys() {
        // The same document that validates from the encrypted envelope is
        // refused as a plain file, however it labels itself.
        XCTAssertNoThrow(try doc(peers: [entry()]).validated(encrypted: true))
        XCTAssertThrowsError(try doc(peers: [entry()]).validated(encrypted: false)) {
            XCTAssertEqual($0 as? BackupError, .plainBackupHasKeys)
        }
        // A settings-only label carrying secrets is refused too.
        XCTAssertThrowsError(try doc(peers: [entry()], includesKeys: false, serverKey: nil).validated()) {
            XCTAssertEqual($0 as? BackupError, .plainBackupHasKeys)
        }
        // And a full label with no server key.
        XCTAssertThrowsError(try doc(peers: [], serverKey: nil).validated()) {
            XCTAssertEqual($0 as? BackupError, .badServerKey)
        }
    }

    func testDuplicateIdentitiesAreRejected() {
        let a = entry()
        var sameID = entry(name: "Mac", address: "10.7.0.3", seed: 10)
        sameID.id = a.id
        XCTAssertThrowsError(try doc(peers: [a, sameID]).validated())
        let sameKey = entry(name: "Mac", address: "10.7.0.3") // same seed, same key
        XCTAssertThrowsError(try doc(peers: [a, sameKey]).validated())
    }

    func testMismatchedAndWeakKeysAreRejected() {
        var mismatched = entry()
        mismatched.privateKey = Data(repeating: 12, count: 32)
        XCTAssertThrowsError(try doc(peers: [mismatched]).validated())
        var zero = entry()
        zero.publicKey = Data(repeating: 0, count: 32)
        zero.privateKey = nil
        XCTAssertThrowsError(try doc(peers: [zero]).validated())
        // A peer holding the server's own public key.
        var serverTwin = entry()
        serverTwin.publicKey = WireGuardSetup.publicKey(of: Data(repeating: 3, count: 32))
        serverTwin.privateKey = nil
        XCTAssertThrowsError(try doc(peers: [serverTwin]).validated())
        XCTAssertThrowsError(try doc(peers: [], serverKey: Data(repeating: 0, count: 32)).validated())
    }

    func testSettingsAreClampedToWhatFerryCanHold() throws {
        var planted = doc(peers: [])
        planted.settings.idleTimeoutMinutes = Int.max
        planted.settings.batteryThresholdPercent = Int.max
        planted.settings.billingDay = 99
        let cleaned = try planted.validated()
        XCTAssertEqual(cleaned.settings.idleTimeoutMinutes, 1440)
        XCTAssertEqual(cleaned.settings.batteryThresholdPercent, 100)
        XCTAssertEqual(cleaned.settings.billingDay, 31)
        planted.settings.idleTimeoutMinutes = -5
        planted.settings.batteryThresholdPercent = -1
        let cleanedAgain = try planted.validated()
        XCTAssertEqual(cleanedAgain.settings.idleTimeoutMinutes, 0)
        XCTAssertEqual(cleanedAgain.settings.batteryThresholdPercent, 0)
    }

    func testExtremeDatesAreRejected() {
        var paused = entry()
        paused.pausedUntil = Date(timeIntervalSince1970: 1e15)
        XCTAssertThrowsError(try doc(peers: [paused]).validated())
        paused.pausedUntil = .distantFuture // the hand-pause sentinel stands
        XCTAssertNoThrow(try doc(peers: [paused]).validated())
        var expiry = entry()
        expiry.expiresAt = Date(timeIntervalSince1970: 1e15)
        XCTAssertThrowsError(try doc(peers: [expiry]).validated())
    }

    func testAUsedGuestPassCantBeExtendedByABackup() {
        var guest = entry(name: "Guest")
        guest.privateKey = nil
        guest.guestConsumed = true
        guest.expiresAt = now.addingTimeInterval(3600)
        XCTAssertNoThrow(try doc(peers: [guest]).validated())
        guest.expiresAt = now.addingTimeInterval(24 * 3600) // past the four hours
        XCTAssertThrowsError(try doc(peers: [guest]).validated())
        guest.expiresAt = nil
        XCTAssertThrowsError(try doc(peers: [guest]).validated(), "no end is not a used pass")
        guest.expiresAt = now.addingTimeInterval(3600)
        guest.privateKey = Data(repeating: 9, count: 32)
        XCTAssertThrowsError(try doc(peers: [guest]).validated(), "a used pass is keyless")
    }

    func testExportKeepsTheEarliestGuestEndAndDropsPairedKeys() {
        var setup = WireGuardSetup.new()
        var peer = setup.addPeer(name: "Guest")!
        setup.removePeer(peer.id)
        peer.guestPass = WireGuardSetup.GuestPass(qrExpiresAt: now, accessExpiresAt: now.addingTimeInterval(4 * 3600),
                                                  consumedAt: now)
        peer.expiresAt = now.addingTimeInterval(3600) // shortened by hand
        peer.host = Hotspot.host // it has connected
        setup.peers.append(peer)
        let exported = FerryBackup.make(from: setup, settings: settings, includesKeys: true,
                                        appVersion: "1.4.0", now: now)
        XCTAssertEqual(exported.peers[0].expiresAt, now.addingTimeInterval(3600),
                       "the shorter end is the end")
        XCTAssertNil(exported.peers[0].privateKey, "a connected device's key doesn't travel")
    }

    func testTooManyDevicesAreRejected() {
        let many = (0..<254).map { entry(name: "D\($0)", address: "10.7.0.2", seed: UInt8($0 % 250 + 1)) }
        XCTAssertThrowsError(try doc(peers: many).validated())
    }

    func testDeriveKeyRefusesAnEmptySalt() {
        XCTAssertThrowsError(try BackupCrypto.deriveKey(password: "x", salt: Data(), iterations: 1))
    }
}
