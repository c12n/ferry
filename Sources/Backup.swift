import CommonCrypto
import CryptoKit
import Foundation
import Security

/// A Ferry backup: one JSON document with the server key, the devices and the
/// settings. A backup is a credentials file (it holds the server's private key),
/// so the export the app offers is encrypted by default (see `BackupCrypto`);
/// the plain export carries settings and public information only, no keys.
///
/// A backup file is untrusted input. Nothing in it reaches the server until
/// `validated()` has checked every field, and even then the values travel to
/// WireGuard as binary keys and parsed addresses through the C API, never as
/// text interpolated into a config string, so a newline planted in a name or an
/// address can't inject a line into anything. Restoring replaces everything,
/// never merges, except the denylist, which is unioned (see `makeSetup`).
struct FerryBackup: Codable, Equatable {
    static let currentFormatVersion = 1

    var formatVersion: Int
    var appVersion: String
    var createdAt: Date
    /// False for the plain settings-only export: no private keys anywhere in it.
    var includesKeys: Bool
    var serverPrivateKey: Data?
    var peers: [PeerEntry]
    var deniedKeys: [Data]
    var settings: SettingsEntry

    struct PeerEntry: Codable, Equatable {
        var id: UUID
        var name: String
        var publicKey: Data
        /// Nil for a device whose key Ferry no longer holds (it connected already,
        /// or the export is the plain one). Restoring it keeps the device paired;
        /// its QR code just can't be shown again, like in Ferry itself.
        var privateKey: Data?
        var address: String
        var kind: String
        var approval: String
        var capBytes: UInt64?
        var downLimitBps: UInt64?
        var upLimitBps: UInt64?
        /// A classic guest's expiry, or a used guest pass's access end.
        var expiresAt: Date?
        var pausedUntil: Date?
        /// The device came from a one-time guest pass that was used. Unused guest
        /// passes are never exported: their keys exist only in memory.
        var guestConsumed: Bool
        /// Where the device's config points, see WireGuardSetup.Peer.host. Nil in a backup
        /// from before Ferry kept it.
        var host: String?
    }

    struct SettingsEntry: Codable, Equatable {
        var idleTimeoutMinutes: Int
        var batteryThresholdPercent: Int
        var notifyJoins: Bool
        var notifyLeaves: Bool
        var notifyStopped: Bool
        var approvalMode: Bool
        var billingDay: Int
        var monthlyCapBytes: UInt64?
        /// The Phase 3 network settings. Nil in a backup from before they existed, and
        /// restoring one leaves them as they are. The Control D profile is the person's own
        /// resolver ID: it travels only inside the encrypted backup, like the keys, and the
        /// plain export leaves it out (see Model.backupSettings).
        var dnsChoice: String?
        var dnsOther: String?
        var dnsControlD: String?
        var onlyThroughVPN: Bool?
        var localNetworksAllowed: Bool?
        /// The proxy setting. Not a secret, so the plain export carries it too.
        var proxyOn: Bool?
    }

    /// Builds the document from the live setup. The ready device (the unused QR
    /// code on the main screen) is not exported: a restored setup makes a fresh
    /// one, so an old code someone photographed can't come back.
    static func make(from setup: WireGuardSetup, settings: SettingsEntry,
                     includesKeys: Bool, appVersion: String, now: Date) -> FerryBackup {
        // The plain export is settings only, and now holds only settings: it
        // used to carry every device's name, public key, address and limits
        // under a "no keys" label, none of which a settings restore uses.
        guard includesKeys else {
            return FerryBackup(formatVersion: currentFormatVersion, appVersion: appVersion, createdAt: now,
                               includesKeys: false, serverPrivateKey: nil,
                               peers: [], deniedKeys: [], settings: settings)
        }
        let peers = setup.peers.compactMap { peer -> PeerEntry? in
            if let pass = peer.guestPass, pass.consumedAt == nil { return nil } // unused guest pass
            // A device that has connected needs no private key kept anywhere:
            // Ferry blanks it at claim time, and a legacy record that still
            // holds one (paired before blanking) doesn't travel into backups.
            // Only a device that never connected keeps its key, so its code
            // can be shown again after a restore.
            let keepKey = peer.host == nil && peer.guestPass == nil && !peer.privateKey.isEmpty
            // The earliest end is the end: a used pass shortened by a guest
            // date keeps the shorter one, never the later.
            let ends = [peer.guestPass?.accessExpiresAt, peer.expiresAt].compactMap { $0 }
            return PeerEntry(
                id: peer.id, name: peer.name, publicKey: peer.publicKey,
                privateKey: keepKey ? peer.privateKey : nil,
                address: peer.address, kind: peer.kind.rawValue, approval: peer.approval.rawValue,
                capBytes: peer.capBytes, downLimitBps: peer.downLimitBps, upLimitBps: peer.upLimitBps,
                expiresAt: ends.min(),
                pausedUntil: peer.pausedUntil, guestConsumed: peer.guestPass != nil, host: peer.host)
        }
        return FerryBackup(formatVersion: currentFormatVersion, appVersion: appVersion, createdAt: now,
                           includesKeys: true,
                           serverPrivateKey: setup.serverPrivateKey,
                           peers: peers, deniedKeys: setup.deniedKeys, settings: settings)
    }

    /// Checks every field and returns a cleaned copy (names stripped of control
    /// characters and capped, the billing day clamped), or throws the first
    /// problem found. Nothing is applied from an unvalidated document.
    /// `encrypted` is how the file arrived: only a document that came out of
    /// the encrypted envelope may replace keys. A plain file claiming to hold
    /// keys, or a settings-only document carrying secret fields, is refused
    /// outright rather than trusted on its own say-so.
    func validated(encrypted: Bool = true) throws -> FerryBackup {
        guard formatVersion == Self.currentFormatVersion else {
            throw BackupError.unsupportedVersion(formatVersion)
        }
        let hasSecrets = serverPrivateKey != nil
            || peers.contains { $0.privateKey != nil }
            || settings.dnsControlD != nil
        if !encrypted, includesKeys || hasSecrets { throw BackupError.plainBackupHasKeys }
        if includesKeys, serverPrivateKey == nil { throw BackupError.badServerKey }
        if !includesKeys, hasSecrets { throw BackupError.plainBackupHasKeys }
        // Bounds before anything is walked: a planted file must not make the
        // restore allocate or loop without limit.
        guard peers.count <= 253, deniedKeys.count <= 10_000 else {
            throw BackupError.badValue(field: "devices")
        }
        guard BackupValidation.isSaneDate(createdAt) else { throw BackupError.badValue(field: "date") }
        if let serverPrivateKey {
            guard serverPrivateKey.count == 32, !serverPrivateKey.allSatisfy({ $0 == 0 }) else {
                throw BackupError.badServerKey
            }
        }
        let serverPublicKey = serverPrivateKey.map { WireGuardSetup.publicKey(of: $0) }
        for key in deniedKeys where key.count != 32 || key.allSatisfy({ $0 == 0 }) {
            throw BackupError.badDeniedKey
        }
        var seenAddresses: Set<String> = []
        var seenIDs: Set<UUID> = []
        var seenPublicKeys: Set<Data> = []
        var cleanedPeers: [PeerEntry] = []
        for var peer in peers {
            // Identities first: two entries sharing an id, a key or an address
            // merge histories, select the wrong device for edits, or make the
            // server refuse the whole list after the restore has committed.
            guard seenIDs.insert(peer.id).inserted, seenPublicKeys.insert(peer.publicKey).inserted else {
                throw BackupError.duplicateDevice(peer.name)
            }
            guard BackupValidation.isTunnelAddress(peer.address) else {
                throw BackupError.badAddress(peer.address)
            }
            guard seenAddresses.insert(peer.address).inserted else {
                throw BackupError.duplicateAddress(peer.address)
            }
            guard peer.publicKey.count == 32, !peer.publicKey.allSatisfy({ $0 == 0 }),
                  peer.publicKey != serverPublicKey else {
                throw BackupError.badPeerKey(name: peer.name)
            }
            if let privateKey = peer.privateKey {
                // The pair must match: a private key for another public key
                // would hand out a config that can never connect, or worse,
                // one that connects as a different device.
                guard privateKey.count == 32, !privateKey.allSatisfy({ $0 == 0 }),
                      WireGuardSetup.publicKey(of: privateKey) == peer.publicKey else {
                    throw BackupError.badPeerKey(name: peer.name)
                }
            }
            guard WireGuardSetup.Kind(rawValue: peer.kind) != nil else {
                throw BackupError.badValue(field: "kind")
            }
            guard WireGuardSetup.Approval(rawValue: peer.approval) != nil else {
                throw BackupError.badValue(field: "approval")
            }
            if let host = peer.host, !BackupValidation.isHostAddress(host) {
                throw BackupError.badValue(field: "host")
            }
            // Dates a restore would act on must be representable and sane: an
            // extreme pause or expiry used to trap a later conversion on every
            // launch. The distant-future hand pause is the one exception.
            if let expiresAt = peer.expiresAt, !BackupValidation.isSaneDate(expiresAt) {
                throw BackupError.badValue(field: "expiry")
            }
            if let pausedUntil = peer.pausedUntil, pausedUntil != .distantFuture,
               !BackupValidation.isSaneDate(pausedUntil) {
                throw BackupError.badValue(field: "pause")
            }
            if peer.guestConsumed {
                // A used pass comes back used, keyless, and ending when it
                // would have ended: no end date, a private key, or an end
                // later than four hours after the backup was made (a pass
                // lives four hours from its first connection) is a planted
                // extension, not a backup Ferry made.
                guard peer.privateKey == nil, let expiresAt = peer.expiresAt,
                      expiresAt <= createdAt.addingTimeInterval(4 * 3600 + 60) else {
                    throw BackupError.badValue(field: "guest pass")
                }
            }
            // Speed limits far beyond any link are planted arithmetic, not a
            // setting; caps are only ever compared, so they stand as written.
            if (peer.downLimitBps ?? 0) > 1_000_000_000_000 || (peer.upLimitBps ?? 0) > 1_000_000_000_000 {
                throw BackupError.badValue(field: "speed limit")
            }
            peer.name = BackupValidation.sanitizedName(peer.name)
            cleanedPeers.append(peer)
        }
        var cleaned = self
        cleaned.peers = cleanedPeers
        cleaned.deniedKeys = Array(Set(deniedKeys)).sorted { $0.base64EncodedString() < $1.base64EncodedString() }
        cleaned.appVersion = BackupValidation.sanitizedSettingText(appVersion)
        // Settings are clamped to what Ferry itself can hold: an idle timeout
        // past Int.max / 60 or a battery level past 100 used to be saved as
        // written and trap on every launch after the restore.
        cleaned.settings.idleTimeoutMinutes = max(0, min(cleaned.settings.idleTimeoutMinutes, 1440))
        cleaned.settings.batteryThresholdPercent = max(0, min(cleaned.settings.batteryThresholdPercent, 100))
        cleaned.settings.billingDay = max(1, min(cleaned.settings.billingDay, 31))
        // A DNS choice this version doesn't know, or typed text that isn't usable, falls
        // back the way the setting itself does (see DNSChoice.upstream), never to nowhere.
        if let choice = cleaned.settings.dnsChoice, DNSChoice(rawValue: choice) == nil {
            cleaned.settings.dnsChoice = nil
        }
        cleaned.settings.dnsOther = cleaned.settings.dnsOther.map { BackupValidation.sanitizedSettingText($0) }
        cleaned.settings.dnsControlD = cleaned.settings.dnsControlD.map { BackupValidation.sanitizedSettingText($0) }
        return cleaned
    }

    /// The setup this backup restores to. Call only on a `validated()` document.
    /// Throws `.settingsOnly` when the document has no server key: then only the
    /// settings can be restored, and Model does that instead.
    ///
    /// The denylist is merged with the current one, never replaced, and a device
    /// whose key is denied by either list is dropped, so restoring an old backup
    /// can't bring a revoked device back. Expired guests are dropped too, and a
    /// used guest pass comes back used and keyless, as it was.
    func makeSetup(currentDeniedKeys: [Data], now: Date) throws -> WireGuardSetup {
        guard let serverPrivateKey else { throw BackupError.settingsOnly }
        let denied = Set(currentDeniedKeys).union(deniedKeys)
        var restored: [WireGuardSetup.Peer] = []
        for entry in peers {
            if denied.contains(entry.publicKey) { continue }
            if let expiresAt = entry.expiresAt, expiresAt <= now { continue } // an expired guest
            let guestPass = entry.guestConsumed
                ? WireGuardSetup.GuestPass(qrExpiresAt: .distantPast,
                                           accessExpiresAt: entry.expiresAt ?? .distantFuture,
                                           consumedAt: createdAt)
                : nil
            restored.append(WireGuardSetup.Peer(
                id: entry.id, name: entry.name, privateKey: entry.privateKey ?? Data(),
                publicKey: entry.publicKey, address: entry.address,
                expiresAt: entry.guestConsumed ? nil : entry.expiresAt,
                pausedUntil: entry.pausedUntil,
                approval: WireGuardSetup.Approval(rawValue: entry.approval) ?? .approved,
                capBytes: entry.capBytes, downLimitBps: entry.downLimitBps, upLimitBps: entry.upLimitBps,
                kind: WireGuardSetup.Kind(rawValue: entry.kind) ?? .other, guestPass: guestPass,
                host: entry.host))
        }
        var setup = WireGuardSetup(serverPrivateKey: serverPrivateKey, peers: restored)
        setup.deniedKeys = denied.sorted { $0.base64EncodedString() < $1.base64EncodedString() }
        setup.prepareReady()
        return setup
    }
}

enum BackupError: Error, Equatable, CustomStringConvertible {
    case notABackup
    case unsupportedVersion(Int)
    case settingsOnly
    case badServerKey
    case badPeerKey(name: String)
    case badAddress(String)
    case duplicateAddress(String)
    case badDeniedKey
    case badValue(field: String)
    case wrongPasswordOrCorrupt
    case couldNotRead
    case plainBackupHasKeys
    case duplicateDevice(String)
    case tooLarge

    var description: String {
        switch self {
        case .notABackup: return "That file isn't a Ferry backup."
        case .unsupportedVersion(let version): return "This backup is from a newer Ferry (format \(version)) and can't be restored here."
        case .settingsOnly: return "This backup has no keys, so only its settings can be restored."
        case .badServerKey: return "The backup's server key is damaged."
        case .badPeerKey(let name): return "The backup's key for \(name) is damaged."
        case .badAddress(let address): return "The backup has an address Ferry can't use: \(address)."
        case .duplicateAddress(let address): return "The backup gives two devices the same address: \(address)."
        case .badDeniedKey: return "The backup's denied keys are damaged."
        case .badValue(let field): return "The backup has a \(field) Ferry doesn't know."
        case .wrongPasswordOrCorrupt: return "The password is wrong, or the backup is damaged."
        case .couldNotRead: return "That file couldn't be read."
        case .plainBackupHasKeys: return "That file isn't encrypted, but it claims to hold keys. Ferry only restores keys from an encrypted backup."
        case .duplicateDevice(let name): return "The backup lists \(name) twice with the same identity."
        case .tooLarge: return "That file is too big to be a Ferry backup."
        }
    }
}

/// The field-level rules, kept apart so the tests can drive them directly.
enum BackupValidation {
    /// A name as it may be saved: control characters stripped (a newline in a name
    /// is how a planted file would try to inject a config line), trimmed, capped
    /// at the same 40 characters the app itself caps at, never empty.
    static func sanitizedName(_ raw: String) -> String {
        let stripped = raw.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) }
        let trimmed = String(String.UnicodeScalarView(stripped)).trimmingCharacters(in: .whitespacesAndNewlines)
        let capped = String(trimmed.prefix(40))
        return capped.isEmpty ? "Device" : capped
    }

    /// A hotspot address a config may point at: an IPv4 or IPv6 address and nothing else, so
    /// a planted host can't carry a config line of its own. Names are refused: Ferry's configs
    /// name addresses only.
    static func isHostAddress(_ raw: String) -> Bool {
        guard !raw.isEmpty, raw.count <= 45 else { return false }
        if raw.contains(":") {
            return raw.allSatisfy { $0.isHexDigit || $0 == ":" || $0 == "." }
        }
        let parts = raw.split(separator: ".", omittingEmptySubsequences: false)
        return parts.count == 4 && parts.allSatisfy { part in
            !part.isEmpty && part.allSatisfy(\.isNumber) && (Int(part) ?? 256) <= 255
        }
    }

    /// Typed setting text (a DNS server, a Control D profile) as it may be saved: control
    /// characters stripped and capped. Whether it's usable is DNSChoice's call at use time.
    static func sanitizedSettingText(_ raw: String) -> String {
        let stripped = raw.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) }
        return String(String(String.UnicodeScalarView(stripped)).prefix(200))
    }

    /// A date Ferry can act on: between 2020 and 2100. Outside that, a value
    /// is planted or damaged, and conversions on it can trap.
    static func isSaneDate(_ date: Date) -> Bool {
        date.timeIntervalSince1970 >= 1_577_836_800 && date.timeIntervalSince1970 <= 4_102_444_800
    }

    /// Exactly one tunnel address: a canonical dotted quad in Ferry's subnet,
    /// host part 2 to 254. A `/32` suffix, a `/0`, another subnet or any other
    /// spelling is refused, so a restored device can only ever hold the one
    /// address Ferry would have given it.
    static func isTunnelAddress(_ raw: String) -> Bool {
        let parts = raw.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return false }
        var octets: [Int] = []
        for part in parts {
            guard !part.isEmpty, part.allSatisfy({ $0.isNumber }),
                  (part.count == 1 || !part.hasPrefix("0")),
                  let value = Int(part), value <= 255 else { return false }
            octets.append(value)
        }
        guard octets[0] == 10, octets[1] == 7, octets[2] == 0 else { return false }
        return (2...254).contains(octets[3])
    }
}

/// The backup file's encryption: a password-derived key (PBKDF2-HMAC-SHA256,
/// 600,000 rounds; CryptoKit has no password-based derivation, so CommonCrypto
/// does that step) and AES-GCM, with the header (magic, version, rounds, salt)
/// covered by the GCM tag as authenticated data. File layout:
/// magic "FERRYBK1" | version byte | rounds (UInt32, big-endian) | salt (16) |
/// AES.GCM combined (nonce, ciphertext, tag).
enum BackupCrypto {
    static let magic = Data("FERRYBK1".utf8)
    private static let version: UInt8 = 1
    static let defaultIterations: UInt32 = 600_000
    private static let saltLength = 16
    private static let keyLength = 32

    static func isEncrypted(_ data: Data) -> Bool {
        data.starts(with: magic)
    }

    static func seal(_ plaintext: Data, password: String, iterations: UInt32 = defaultIterations) throws -> Data {
        let salt = randomData(saltLength)
        let key = try deriveKey(password: password, salt: salt, iterations: iterations)
        let header = headerData(iterations: iterations, salt: salt)
        let sealed = try AES.GCM.seal(plaintext, using: key, nonce: AES.GCM.Nonce(), authenticating: header)
        guard let combined = sealed.combined else { throw BackupError.wrongPasswordOrCorrupt }
        return header + combined
    }

    static func open(_ data: Data, password: String) throws -> Data {
        guard isEncrypted(data) else { throw BackupError.notABackup }
        let headerLength = magic.count + 1 + 4 + saltLength
        guard data.count > headerLength, data[magic.count] == version else {
            throw BackupError.wrongPasswordOrCorrupt
        }
        let rounds = data.subdata(in: (magic.count + 1)..<(magic.count + 5))
        let iterations = rounds.reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        guard iterations >= 1, iterations <= 2_000_000 else { throw BackupError.wrongPasswordOrCorrupt }
        let salt = data.subdata(in: (magic.count + 5)..<headerLength)
        let header = data.subdata(in: 0..<headerLength)
        let key = try deriveKey(password: password, salt: salt, iterations: iterations)
        do {
            let box = try AES.GCM.SealedBox(combined: data.subdata(in: headerLength..<data.count))
            return try AES.GCM.open(box, using: key, authenticating: header)
        } catch {
            throw BackupError.wrongPasswordOrCorrupt
        }
    }

    private static func headerData(iterations: UInt32, salt: Data) -> Data {
        var header = Data()
        header.append(magic)
        header.append(version)
        var rounds = iterations.bigEndian
        withUnsafeBytes(of: &rounds) { header.append(contentsOf: $0) }
        header.append(salt)
        return header
    }

    static func deriveKey(password: String, salt: Data, iterations: UInt32) throws -> SymmetricKey {
        guard !salt.isEmpty, iterations >= 1 else { throw BackupError.wrongPasswordOrCorrupt }
        var derived = Data(count: keyLength)
        let status: Int32 = derived.withUnsafeMutableBytes { derivedPtr in
            salt.withUnsafeBytes { saltPtr in
                password.withCString { passwordPtr in
                    CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), passwordPtr, password.utf8.count,
                                         saltPtr.baseAddress!.assumingMemoryBound(to: UInt8.self), salt.count,
                                         CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), iterations,
                                         derivedPtr.baseAddress!.assumingMemoryBound(to: UInt8.self), keyLength)
                }
            }
        }
        guard status == 0 else { throw BackupError.wrongPasswordOrCorrupt }
        return SymmetricKey(data: derived)
    }

    private static func randomData(_ count: Int) -> Data {
        var bytes = [UInt8](repeating: 0, count: count)
        if SecRandomCopyBytes(kSecRandomDefault, count, &bytes) == errSecSuccess {
            return Data(bytes)
        }
        var generator = SystemRandomNumberGenerator()
        for i in bytes.indices { bytes[i] = UInt8.random(in: .min ... .max, using: &generator) }
        return Data(bytes)
    }
}

extension FerryBackup {
    /// A device here that a restore cuts off, and why. Its config can't be changed
    /// from here, so it needs its key in the backup, the same server key and the
    /// same address to keep connecting.
    struct CutOff: Hashable {
        enum Reason: Hashable {
            /// Its key isn't in the backup.
            case notInBackup
            /// Its config has this iPhone's server key, which isn't the backup's.
            case otherServerKey
            /// The backup has its key at another address, which isn't the one its config uses.
            case otherAddress

            /// Under its name in the warning.
            var text: String {
                switch self {
                case .notInBackup: return "Not in the backup. Stops connecting after the restore."
                case .otherServerKey: return "Set up with this iPhone's current keys, which the backup replaces. Give it a new config after the restore."
                case .otherAddress: return "The backup gives it another address. Give it a new config after the restore."
                }
            }
        }

        var name: String
        var publicKey: Data
        var reason: Reason
    }

    /// What restoring this backup over `here` cuts off, in the device list's order.
    /// A settings-only backup (no server key) replaces no setup, so it cuts off
    /// nothing. Call on a `validated()` document.
    func cutOff(from here: WireGuardSetup) -> [CutOff] {
        guard let serverPrivateKey else { return [] }
        let addresses = Dictionary(peers.map { ($0.publicKey, $0.address) },
                                   uniquingKeysWith: { first, _ in first })
        let sameServer = serverPrivateKey == here.serverPrivateKey
        return here.peers.compactMap { peer -> CutOff? in
            let reason: CutOff.Reason
            if let address = addresses[peer.publicKey] {
                if !sameServer { reason = .otherServerKey }
                else if address != peer.address { reason = .otherAddress }
                else { return nil }
            } else {
                reason = .notInBackup
            }
            return CutOff(name: peer.name, publicKey: peer.publicKey, reason: reason)
        }
    }

    /// The names in this backup that a restore would drop rather than bring back:
    /// denied keys (either list's) and expired guests, see `makeSetup`. Empty for
    /// a settings-only backup, whose devices aren't restored at all.
    func droppedDevices(currentDeniedKeys: [Data], now: Date) -> [String] {
        guard serverPrivateKey != nil else { return [] }
        let denied = Set(currentDeniedKeys).union(deniedKeys)
        return peers.compactMap { entry in
            if denied.contains(entry.publicKey) { return entry.name }
            if let expiresAt = entry.expiresAt, expiresAt <= now { return entry.name }
            return nil
        }
    }

    /// One setting a restore changes, as the preview lists it.
    struct SettingsChange: Equatable {
        var title: String
        var old: String
        var new: String
        /// A notification switch, listed under Notify me when.
        var notice = false

        /// Under its title on the row.
        var shown: String { "\(old) → \(new)" }
        /// What VoiceOver reads for the row, which would say "right arrow" for the arrow.
        var spoken: String { "\(title), \(old), changes to \(new)" }
    }

    /// The settings here that restoring this backup changes, in Settings' order,
    /// then the notification switches. Compared against `current` as the restore
    /// would save them: the billing day clamped, an unknown DNS choice left as it
    /// is, and a setting the backup leaves out (nil) isn't a change. The Control D
    /// profile itself is never shown, only that it changes. Call on a
    /// `validated()` document.
    func settingsChanges(from current: SettingsEntry) -> [SettingsChange] {
        var changes: [SettingsChange] = []
        func add<Value: Equatable>(_ title: String, _ old: Value, _ new: Value?,
                                   notice: Bool = false, _ text: (Value) -> String) {
            guard let new, new != old else { return }
            changes.append(SettingsChange(title: title, old: text(old), new: text(new), notice: notice))
        }
        let onOff = { (on: Bool) in on ? "On" : "Off" }
        add("Idle timeout", current.idleTimeoutMinutes, settings.idleTimeoutMinutes) {
            $0 == 0 ? "Never" : "\($0) minutes"
        }
        add("Battery guard", current.batteryThresholdPercent, settings.batteryThresholdPercent) {
            $0 == 0 ? "Off" : BatteryGuard.label(for: $0)
        }
        add("Approve new devices", current.approvalMode, settings.approvalMode, onOff)
        add("Billing cycle starts", current.billingDay, settings.billingDay) { "Day \($0)" }
        add("Monthly data cap", current.monthlyCapBytes, .some(settings.monthlyCapBytes)) {
            $0.map { Format.bytes($0) } ?? "Off"
        }
        // DNS is one row: what's typed counts only while that's the choice, and the
        // Control D profile is a personal ID, so it is named, never shown.
        let dnsText = { (choice: String?, other: String?, profile: String?) -> String in
            guard let choice, let parsed = DNSChoice(rawValue: choice) else { return "As it is" }
            switch parsed {
            case .other: return "Other server\(other.map { " (\($0))" } ?? "")"
            case .controlD: return profile == nil ? parsed.label : "Control D (your profile, over HTTPS)"
            default: return parsed.label
            }
        }
        let dnsHere = dnsText(current.dnsChoice, current.dnsOther, current.dnsControlD)
        let dnsNext = settings.dnsChoice == nil && settings.dnsOther == nil && settings.dnsControlD == nil
            ? nil
            : dnsText(settings.dnsChoice ?? current.dnsChoice,
                      settings.dnsOther ?? current.dnsOther,
                      settings.dnsControlD ?? current.dnsControlD)
        add("DNS server", dnsHere, dnsNext) { $0 }
        if settings.dnsControlD != nil, settings.dnsControlD != current.dnsControlD,
           (settings.dnsChoice ?? current.dnsChoice) == DNSChoice.controlD.rawValue,
           !changes.contains(where: { $0.title == "DNS server" }) {
            changes.append(SettingsChange(title: "DNS server", old: "Control D profile as it is",
                                          new: "Control D profile from the backup"))
        }
        add("Only share through a VPN", current.onlyThroughVPN ?? false, settings.onlyThroughVPN, onOff)
        add("Reach the iPhone's local networks", current.localNetworksAllowed ?? true,
            settings.localNetworksAllowed, onOff)
        add("Proxy for paired devices", current.proxyOn ?? false, settings.proxyOn, onOff)
        add("A device connects", current.notifyJoins, settings.notifyJoins, notice: true, onOff)
        add("A device disconnects", current.notifyLeaves, settings.notifyLeaves, notice: true, onOff)
        add("Sharing stops", current.notifyStopped, settings.notifyStopped, notice: true, onOff)
        return changes
    }

    /// What the restore confirmation says, naming what stops connecting.
    /// `settingsOnly` is a backup with no keys: the setup is left alone.
    static func confirmation(cutOff: [CutOff], settingsOnly: Bool) -> String {
        if settingsOnly {
            return "This backup has no keys, so only its settings are restored. Your devices and keys stay as they are."
        }
        var lines = ["Ferry uses the backup's keys and settings."]
        let names = cutOff.map(\.name)
        if let last = names.last {
            let list = names.count == 1 ? last : names.dropLast().joined(separator: ", ") + " and " + last
            lines.append("\(list) \(names.count == 1 ? "stops" : "stop") connecting.")
        }
        lines.append("\(names.isEmpty ? "Connected devices" : "The rest") drop and connect again by themselves.")
        lines.append("Denied keys stay denied: the lists are combined.")
        return lines.joined(separator: " ")
    }
}

/// A backup file picked in Files, or opened in another app, read in full or
/// refused, before the Restore sheet opens. No name when the picker itself failed.
struct RestoreFile: Identifiable {
    let id = UUID()
    let name: String
    let contents: Result<Data, BackupError>

    /// A file from the picker is lent to Ferry only while it reads it. The read is
    /// coordinated, so a file provider (iCloud Drive) writes or downloads the file
    /// first: it can wait for the network, so call it off the main actor. A file
    /// that needs no security scope reads anyway; refusing it silently would
    /// leave the person with nothing happening.
    /// The most a backup file may weigh. A full backup is a few hundred
    /// kilobytes; the cap is generous and still stops a wrong file (a video,
    /// say) being read whole into memory several times over.
    static let maxBytes = 16 * 1024 * 1024

    nonisolated static func read(_ url: URL) -> RestoreFile {
        let lent = url.startAccessingSecurityScopedResource()
        defer { if lent { url.stopAccessingSecurityScopedResource() } }
        var coordination: NSError?
        var contents: Result<Data, BackupError> = .failure(.couldNotRead)
        NSFileCoordinator().coordinate(readingItemAt: url, options: [], error: &coordination) { readable in
            contents = Result {
                let handle = try FileHandle(forReadingFrom: readable)
                defer { try? handle.close() }
                // One byte past the cap is enough to refuse it.
                let data = try handle.read(upToCount: maxBytes + 1) ?? Data()
                guard data.count <= maxBytes else { throw BackupError.tooLarge }
                return data
            }.mapError { ($0 as? BackupError) ?? .couldNotRead }
        }
        return RestoreFile(name: url.lastPathComponent, contents: contents)
    }

    /// A file another app opened Ferry with, read as a picked one is. Nil for a
    /// link, which isn't a backup to restore. Files lends the file where it is
    /// (Info.plist opens in place, which Files needs to open Ferry on a tap);
    /// Mail and AirDrop hand Ferry a copy in `inbox` (Documents/Inbox), which
    /// would keep the locked key there and in the iPhone's backups: it's deleted
    /// once read. A file anywhere else isn't Ferry's to delete.
    nonisolated static func opened(_ url: URL, inbox: URL) -> RestoreFile? {
        guard url.isFileURL else { return nil }
        // Resolved both, since /var and /tmp are links into /private and iOS may name either.
        let inInbox = url.resolvingSymlinksInPath().deletingLastPathComponent().pathComponents
            .starts(with: inbox.resolvingSymlinksInPath().pathComponents)
        let file = read(url)
        if inInbox { try? FileManager.default.removeItem(at: url) }
        return file
    }

    /// Where Mail and AirDrop hand Ferry a copy of a backup opened from them.
    static var inbox: URL {
        FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("Inbox", isDirectory: true)
    }
}
