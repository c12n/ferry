import Foundation
import TetherWG

/// Runs the WireGuard server from WireGuard/ (Go, linked as TetherWG.xcframework). Only the main actor calls it. The Go side is thread-safe and quick, so nothing here waits.
@MainActor
final class WireGuardServer {
    private(set) var running = false
    private var carried = CarriedTotals()
    /// Each device's counters from runs that have stopped, by public key. The same
    /// carry as `carried`, per device, so usage survives the hotspot going away and
    /// back. By key, never by tunnel address: an address is reused by the next
    /// device, and keying by it handed the previous device's counters to whoever
    /// took the address after a removal or a restore.
    private var carriedPeers: [String: TrafficTotals] = [:]
    /// Which key holds each tunnel address in the list last sent to the server,
    /// so a run's counters can be carried under the right device.
    private var peerKeys: [String: String] = [:]
    /// The last run reading that decoded. A failed stats read used to answer
    /// zero, which readers took for a counter reset and counted the carried
    /// totals again; now the last good reading stands until one decodes.
    private var lastRun: (totals: TrafficTotals, peers: [String: PeerReading])?

    /// Listens on port at each of hosts: 172.20.10.1, and the iPhone's IPv6 hotspot address too
    /// on a carrier that gives it IPv6 only. A taken port is an error, never a random one.
    /// `port` is for the tests, which can't count on 51820 being free.
    func start(hosts: [String], setup: WireGuardSetup, policies: [PeerPolicy] = [],
               port: UInt16 = WireGuardSetup.port) throws {
        stop()
        lastRun = nil // a failed start must not leave a reading to stand in later
        // Go reads exactly 32 bytes behind each key pointer.
        guard setup.serverPrivateKey.count == 32 else { throw Failure(message: "the server key isn't 32 bytes") }
        let error = setup.serverPrivateKey.withUnsafeBytes { key in
            hosts.joined(separator: ",").withCString { h in
                TetherWGStart(UnsafeMutablePointer(mutating: h), Int32(port),
                              UnsafeMutablePointer(mutating: key.bindMemory(to: UInt8.self).baseAddress))
            }
        }
        if let message = take(error) { throw Failure(message: message) }
        running = true
        do {
            // Policies first: a fresh run has none, and peers installed before them
            // pass traffic unrestricted until the next evaluation, however brief.
            if let message = setPolicies(policies) { throw Failure(message: message) }
            try setPeers(setup)
        } catch {
            // Not left half started: the watcher in Model retries a server that isn't running.
            TetherWGStop()
            running = false
            throw error
        }
    }

    /// Listens on hosts instead, on the same port, keeping every device's session: the hotspot
    /// gained the iPhone's IPv6 address, or its IPv6 address changed. On an error the server
    /// still listens where it did.
    func listen(on hosts: [String]) throws {
        guard running else { return }
        let error = hosts.joined(separator: ",").withCString { TetherWGListenOn(UnsafeMutablePointer(mutating: $0)) }
        if let message = take(error) { throw Failure(message: message) }
    }

    func stop() {
        guard running else { return }
        let run = currentRun()
        carried.absorb(run.totals)
        for (address, reading) in run.peers {
            guard let key = peerKeys[address] else { continue }
            carriedPeers[key] = (carriedPeers[key] ?? TrafficTotals()) + reading.totals
        }
        lastRun = nil
        TetherWGStop()
        running = false
        connectedAddresses = []
        staleConfig = nil
        recentStale = []
        links = [:]
        carrier = CarrierQuality()
        diagnostics = ServerDiagnostics()
        proxy = ProxyStats()
        lastPolicies = [] // the new run has none; Model resends them
        lastProxy = nil // likewise; Model resends the proxy setting and bindings
    }

    /// Lets in exactly the devices in `setup`. A removed device's open connections finish on their own.
    func setPeers(_ setup: WireGuardSetup) throws {
        guard running else { return }
        let peers = setup.serverPeers
        guard peers.allSatisfy({ $0.publicKey.count == 32 }) else { throw Failure(message: "a device key isn't 32 bytes") }
        var keys = Data()
        for p in peers { keys.append(p.publicKey) }
        // No router mark: the server finds a router by its clients' traffic, see noticeRouter in server.go.
        let addresses = peers.map(\.address).joined(separator: "\n")
        let error = keys.withUnsafeBytes { k in
            addresses.withCString { a in
                TetherWGSetPeers(UnsafeMutablePointer(mutating: k.bindMemory(to: UInt8.self).baseAddress),
                                 UnsafeMutablePointer(mutating: a), Int32(peers.count))
            }
        }
        if let message = take(error) { throw Failure(message: message) }
        peerKeys = Dictionary(peers.map { ($0.address, $0.publicKey.base64EncodedString()) },
                              uniquingKeysWith: { first, _ in first })
    }

    /// One device's forwarding policy, as the Go side takes it (see PeerPolicy in
    /// server.go). Model works these out from AccessControl; the server enforces them
    /// where the traffic is forwarded.
    struct PeerPolicy: Encodable, Equatable {
        var address: String
        /// Waiting for approval: handshakes only, no traffic.
        var noForward = false
        /// Blocked by a cap or a guest pass that ended: no new connections, no UDP.
        var blockedNow = false
        /// A timed pause's end, as Unix seconds. 0 is no timed pause; a hand pause
        /// with no end date is sent as the distant future's Unix time.
        var pausedUntil: Int64 = 0
        /// Speed limits in bytes per second, 0 for no limit.
        var downBps: UInt64 = 0
        var upBps: UInt64 = 0

        private enum CodingKeys: String, CodingKey {
            case address, noForward, blocked, pausedUntil, downBps, upBps
        }

        func encode(to encoder: Encoder) throws {
            var box = encoder.container(keyedBy: CodingKeys.self)
            try box.encode(address, forKey: .address)
            try box.encode(noForward, forKey: .noForward)
            try box.encode(blockedNow, forKey: .blocked)
            try box.encode(pausedUntil, forKey: .pausedUntil)
            try box.encode(downBps, forKey: .downBps)
            try box.encode(upBps, forKey: .upBps)
        }
    }

    /// Replaces the devices' forwarding policies. Called whenever they may have
    /// changed; the Go side replaces them wholesale, and a device that became
    /// blocked loses its open connections there. Returns an error message, if any.
    @discardableResult
    func setPolicies(_ policies: [PeerPolicy]) -> String? {
        guard running else { return nil }
        guard let data = try? JSONEncoder().encode(policies),
              let json = String(data: data, encoding: .utf8) else { return "the policies couldn't be encoded" }
        let error = json.withCString { TetherWGSetPolicies(UnsafeMutablePointer(mutating: $0)) }
        if let message = take(error) { return message }
        lastPolicies = policies
        return nil
    }

    /// Records policies computed while the server isn't running, so the next
    /// start installs exactly these before its peers.
    func notePolicies(_ policies: [PeerPolicy]) {
        lastPolicies = policies
    }

    /// The policies last sent, so a caller can skip resending the same ones.
    private(set) var lastPolicies: [PeerPolicy] = []

    /// Where lookups to Ferry's own address go, see DNSChoice and WireGuard/dns.go. Sent on
    /// every start and whenever the setting changes; a change reaches a device's next lookup.
    func setDNS(_ upstream: DNSChoice.Upstream) {
        guard running else { return }
        let message: [String: Any] = switch upstream {
        case .doh(let url): ["doh": url.absoluteString]
        case .servers(let servers): ["udp": servers]
        }
        guard let data = try? JSONSerialization.data(withJSONObject: message),
              let json = String(data: data, encoding: .utf8) else { return }
        _ = take(json.withCString { TetherWGSetDNS(UnsafeMutablePointer(mutating: $0)) })
    }

    /// One hotspot address bound to a paired device, as the Go side takes it, see
    /// ProxyBinding and ProxyClient in WireGuard/proxy.go.
    struct ProxyClient: Encodable, Equatable {
        var from: String
        var address: String
        /// The device's public key, base64.
        var key: String
        /// When the binding lapses without fresh proof, Unix seconds.
        var until: Int64
    }

    private struct ProxySetting: Encodable, Equatable {
        var on: Bool
        var clients: [ProxyClient]
    }

    /// The proxy setting last sent, so Model can skip resending the same one.
    private var lastProxy: ProxySetting?

    /// Turns the HTTP/SOCKS5 proxy on or off and replaces its device bindings, see
    /// Proxy.swift. Sent even while the server isn't running: the Go side keeps it
    /// across a stop and applies it at the next start, checking each binding against
    /// the peers and policies then. Returns an error message, if any.
    @discardableResult
    func setProxy(on: Bool, clients: [ProxyClient]) -> String? {
        let setting = ProxySetting(on: on, clients: clients)
        guard setting != lastProxy else { return nil }
        guard let data = try? JSONEncoder().encode(setting),
              let json = String(data: data, encoding: .utf8) else { return "the proxy setting couldn't be encoded" }
        let error = json.withCString { TetherWGSetProxy(UnsafeMutablePointer(mutating: $0)) }
        if let message = take(error) { return message }
        lastProxy = setting
        return nil
    }

    /// Whether the devices are kept out of the iPhone's local networks, see LocalNetworks
    /// and WireGuard/local.go. Turning it on closes what they have open there.
    func setBlockLocal(_ block: Bool) {
        guard running else { return }
        _ = take(TetherWGSetBlockLocal(block ? 1 : 0))
    }

    /// The NAT64 prefix the server reaches IPv4 addresses through, "" while the first lookup
    /// of it runs, nil with no server. Model's VPN check probes inside it.
    func nat64Prefix() -> String? {
        guard running else { return nil }
        return take(TetherWGNAT64())
    }

    /// Pings the device at `address` through its tunnel to measure its link to this iPhone,
    /// see LinkQuality. The result comes in the stats.
    func probe(_ address: String) {
        guard running else { return }
        _ = take(address.withCString {
            TetherWGProbe(UnsafeMutablePointer(mutating: $0), Int32(LinkQuality.count), Int32(LinkQuality.everyMs))
        })
    }

    /// Pings `target` from this iPhone to measure its link to the internet, see
    /// CarrierQuality, and returns the series' number (the running one's while one runs,
    /// 0 when none started).
    func probeCarrier(_ target: String) -> Int {
        guard running else { return 0 }
        var series: Int32 = 0
        _ = take(target.withCString {
            TetherWGProbeCarrier(UnsafeMutablePointer(mutating: $0), Int32(CarrierQuality.count),
                                 Int32(CarrierQuality.everyMs), &series)
        })
        return Int(series)
    }

    /// Ends the running link series, the carrier's too, when Ferry leaves the screen.
    func stopProbes() {
        if running { TetherWGStopProbes() }
    }

    /// Ends the carrier's series alone, when the main screen goes behind another screen.
    func stopCarrier() {
        if running { TetherWGStopCarrier() }
    }

    /// Closes a device's open connections at once.
    func closePeer(address: String) {
        guard running else { return }
        address.withCString { TetherWGClosePeer(UnsafeMutablePointer(mutating: $0)) }
    }

    /// Gives memory Go's GC has freed back to iOS, on a memory warning.
    func freeMemory() {
        if running { TetherWGFreeMemory() }
    }

    /// Counters that only grow, across restarts.
    func snapshot() -> TrafficTotals {
        carried.apply(to: running ? currentRun().totals : TrafficTotals())
    }

    /// What the server last saw of one device in a run: its counters, and when it last
    /// handshaked (nil when it never has, or in a run that already stopped).
    struct PeerReading {
        var totals = TrafficTotals()
        var lastHandshake: Date?
        /// Where the device's handshake came from, "ip:port" or "[ip]:port", when Go knows it.
        /// Model reads which hotspot address the device reached from its family.
        var endpoint: String?
    }

    /// Each device's reading by tunnel address, counters carried across restarts like
    /// `snapshot`. Only devices the server currently lets in appear; a device with no
    /// traffic yet reads as zero, since the Go side reports every peer.
    func peerSnapshot() -> [String: PeerReading] {
        var out: [String: PeerReading] = [:]
        for (address, key) in peerKeys {
            if let totals = carriedPeers[key] { out[address] = PeerReading(totals: totals) }
        }
        guard running else { return out }
        for (address, reading) in currentRun().peers {
            let soFar = out[address]?.totals ?? TrafficTotals()
            out[address] = PeerReading(totals: soFar + reading.totals,
                                       lastHandshake: reading.lastHandshake, endpoint: reading.endpoint)
        }
        return out
    }

    /// The tunnel addresses of the devices with a recent handshake: set up and working, also
    /// before they sent anything. From the last `snapshot()`, so both describe the same moment.
    private(set) var connectedAddresses: Set<String> = []

    /// The last config that knocked but no longer works, see StaleConfig. From the last
    /// `snapshot()` or `peerSnapshot()`, like `connectedAddresses`; nil while none has knocked
    /// in the last minute, and once the server stops.
    private(set) var staleConfig: StaleConfig?
    /// Each address's stale config from the last minute, oldest first, so the config page can
    /// tell each device its own. Kept and cleared with `staleConfig`.
    private(set) var recentStale: [StaleConfig] = []
    /// Each device's link to this iPhone as last measured, by tunnel address, from the last
    /// read like `staleConfig`. See LinkQuality.
    private(set) var links: [String: LinkQuality] = [:]
    /// This iPhone's link to the internet as the server measured it, from the last read.
    /// What the session knew as the series started is Model's to add. See CarrierQuality.
    private(set) var carrier = CarrierQuality()
    /// The Diagnostics screen's counters, from the last read like `carrier`. Zeroes
    /// while no server runs: they count from a run's start. See Diagnostics.
    private(set) var diagnostics = ServerDiagnostics()
    /// The proxy's state, from the last read like `diagnostics`. See ProxyStats.
    private(set) var proxy = ProxyStats()

    private func currentRun() -> (totals: TrafficTotals, peers: [String: PeerReading]) {
        guard let json = take(TetherWGStats()), let data = json.data(using: .utf8),
              let stats = try? JSONDecoder().decode(GoStats.self, from: data) else {
            // No reading, not a zero reading: the last good one stands, so
            // counters never appear to reset and nothing is counted twice.
            return lastRun ?? (TrafficTotals(), [:])
        }
        connectedAddresses = Set(stats.connected)
        staleConfig = stats.stale.flatMap(\.config)
        recentStale = (stats.recent ?? []).compactMap(\.config)
        links = Dictionary(uniqueKeysWithValues: (stats.links ?? []).map { ($0.address, $0.quality) })
        carrier = stats.carrier?.quality ?? CarrierQuality()
        diagnostics = stats.diag ?? ServerDiagnostics()
        proxy = stats.proxy ?? ProxyStats()
        var peers: [String: PeerReading] = [:]
        for peer in stats.peers ?? [] {
            peers[peer.address] = PeerReading(
                totals: TrafficTotals(bytesUp: peer.up, bytesDown: peer.down),
                lastHandshake: peer.handshake.flatMap { $0 > 0 ? Date(timeIntervalSince1970: TimeInterval($0)) : nil },
                endpoint: peer.endpoint.flatMap { $0.isEmpty ? nil : $0 })
        }
        let run = (totals: TrafficTotals(bytesUp: stats.up, bytesDown: stats.down), peers: peers)
        lastRun = run
        return run
    }

    struct Failure: Error, CustomStringConvertible {
        let message: String
        var description: String { message }
    }

    /// The parts of TetherWGStats' JSON the app uses, see Stats in server.go.
    private struct GoStats: Decodable {
        let up: UInt64
        let down: UInt64
        let connected: [String]
        /// Per-device totals. Optional so a stats reply from before they existed (an older
        /// WireGuard build in a test, say) still decodes.
        let peers: [PeerStat]?
        /// The last stale config, and each address's from the last minute. Optional like
        /// `peers`: absent from an older reply, and from a current one while nothing knocked.
        let stale: StaleStat?
        let recent: [StaleStat]?
        /// Missing from a server before the link measurements.
        let links: [LinkStat]?
        let carrier: CarrierStat?
        /// Missing from a server before the Diagnostics counters.
        let diag: ServerDiagnostics?
        /// Missing from a server before the proxy.
        let proxy: ProxyStats?
    }

    /// probeResult in WireGuard/probe.go.
    private struct LinkStat: Decodable {
        let address: String
        let measuring: Bool
        let sent: Int
        let got: Int
        let pingMs: Double
        let jitterMs: Double
        let tcpMs: Double
        let tcpVarMs: Double
        let at: Int64 // Unix seconds, 0 before a series ended

        var quality: LinkQuality {
            LinkQuality(measuring: measuring, sent: sent, got: got, ping: pingMs, jitter: jitterMs,
                        tcpPing: tcpMs, tcpJitter: tcpVarMs,
                        at: at > 0 ? Date(timeIntervalSince1970: TimeInterval(at)) : nil)
        }
    }

    /// carrierResult in WireGuard/carrier.go.
    private struct CarrierStat: Decodable {
        let series: Int
        let running: Int
        let target: String // "" before a series
        let measuring: Bool
        let sent: Int
        let got: Int
        let pingMs: Double
        let jitterMs: Double
        let noRoute: Bool
        let at: Int64 // Unix seconds, 0 before a series ended

        var quality: CarrierQuality {
            CarrierQuality(measuring: measuring, target: target.isEmpty ? nil : target,
                           sent: sent, got: got, ping: pingMs, jitter: jitterMs, noRoute: noRoute,
                           at: at > 0 ? Date(timeIntervalSince1970: TimeInterval(at)) : nil,
                           series: series, running: running)
        }
    }

    private struct StaleStat: Decodable {
        let kind: String // "device" or "server", see stale.go
        let at: Int64 // Unix seconds
        let from: String? // "ip:port", "" for nowhere

        /// A kind this app doesn't know says nothing, like one that isn't there.
        var config: StaleConfig? {
            StaleConfig.Kind(rawValue: kind).map {
                StaleConfig(kind: $0, at: Date(timeIntervalSince1970: TimeInterval(at)),
                            from: from.flatMap { $0.isEmpty ? nil : $0 })
            }
        }
    }

    private struct PeerStat: Decodable {
        let address: String
        let up: UInt64
        let down: UInt64
        /// Latest handshake, Unix seconds. Optional like `peers` itself, for older replies.
        let handshake: Int64?
        /// Where the handshake came from. Optional like `peers` itself, for older replies.
        let endpoint: String?
    }
}

/// Reads and frees a string Go returned.
private func take(_ p: UnsafeMutablePointer<CChar>?) -> String? {
    guard let p else { return nil }
    defer { TetherWGFree(p) }
    return String(cString: p)
}
