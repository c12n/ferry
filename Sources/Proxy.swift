import Foundation

/// The HTTP and SOCKS5 proxy for paired devices, see WireGuard/proxy.go. A device that
/// can set a proxy but can't run WireGuard points it at the hotspot address on
/// `ProxyAddress.port`, or at the PAC file the config page serves. The proxy has no
/// login (many devices' proxy fields have nowhere to put one), so Ferry knows the
/// device by its hotspot address: Model binds that address to a paired device when the
/// device proves itself, and the Go side checks the binding, the device's key and its
/// policy on every connection. Foundation only, so `swift test` covers it.
enum ProxyAddress {
    static let port: UInt16 = 8118

    /// The proxy server as a device's settings take it: the address alone, with the
    /// port beside it. An IPv6 address keeps no brackets here; the PAC file adds them.
    static func server(host: String) -> String { host }

    /// The PAC file's address on the config page, for the host the device reached.
    static func pacURL(host: String) -> String {
        "\(ConfigPage.url(host: host))\(ConfigPage.pacPath)"
    }

    /// The PAC script: local destinations go direct (the proxy refuses them anyway),
    /// everything else goes through Ferry's proxy, with a direct fallback so a cached
    /// PAC still works while the proxy is off. `host` is a Ferry hotspot address,
    /// validated by the caller; anything that isn't an IP address makes no script.
    /// `localNetworksAllowed` mirrors the setting: while local networks are blocked,
    /// private addresses go direct rather than to a proxy that would refuse them.
    static func pac(host: String, localNetworksAllowed: Bool) -> String? {
        guard ConfigPageHandler.address(host) != nil,
              !host.contains(where: { !$0.isHexDigit && $0 != "." && $0 != ":" }) else { return nil }
        let server = host.contains(":") ? "[\(host)]" : host
        // isInNet only ever sees an IPv4 literal below: handed a name it
        // resolves it on the device, outside Ferry, for every address the
        // browser visits.
        let local = localNetworksAllowed ? "" : """
            if (isInNet(host, "10.0.0.0", "255.0.0.0")) return "DIRECT";
            if (isInNet(host, "172.16.0.0", "255.240.0.0")) return "DIRECT";
            if (isInNet(host, "192.168.0.0", "255.255.0.0")) return "DIRECT";
            if (isInNet(host, "100.64.0.0", "255.192.0.0")) return "DIRECT";
        """
        return """
        function FindProxyForURL(url, host) {
            host = host.toLowerCase();
            if (isPlainHostName(host)) return "DIRECT";
            if (host === "localhost" || dnsDomainIs(host, ".local")) return "DIRECT";
            if (/^\\d+\\.\\d+\\.\\d+\\.\\d+$/.test(host)) {
            if (isInNet(host, "127.0.0.0", "255.0.0.0")) return "DIRECT";
            if (isInNet(host, "169.254.0.0", "255.255.0.0")) return "DIRECT";
            if (isInNet(host, "172.20.10.0", "255.255.255.240")) return "DIRECT";
            if (isInNet(host, "10.7.0.0", "255.255.255.0")) return "DIRECT";
        \(local)
            }
            if (host.indexOf(":") !== -1 && (host === "::1" || host.indexOf("fe80:") === 0 || host.indexOf("fc") === 0 || host.indexOf("fd") === 0)) return "DIRECT";
            return "PROXY \(server):\(port); DIRECT";
        }

        """
    }
}

/// One hotspot address bound to a paired device, as Model keeps it and the Go side
/// checks it. The binding is made from proof (a WireGuard handshake, a config page
/// download, a consumed guest pass) and lapses at `until` without fresh proof, so an
/// address the hotspot hands to a different device later carries nothing with it.
struct ProxyBinding: Equatable {
    /// How the device proved the address is its. A handshake proves the key
    /// but its source address can be spoofed, so it is the weakest proof: it
    /// never displaces another device's binding. A download, a QR claim and
    /// a consumed guest pass each happened on the device itself.
    enum Proof: Equatable {
        case handshake, download, claim, guest
    }
    /// The device's address on the hotspot, in canonical form.
    var from: String
    var peerID: WireGuardSetup.Peer.ID
    /// The device's tunnel address and public key, checked in Go against its peers.
    var address: String
    var publicKey: Data
    var until: Date
    var proof: Proof

    /// As the Go side takes it, see proxyJSON in WireGuard/exports.go.
    var client: WireGuardServer.ProxyClient {
        WireGuardServer.ProxyClient(from: from, address: address,
                                    key: publicKey.base64EncodedString(),
                                    until: Int64(until.timeIntervalSince1970))
    }
}

/// The bindings, by hotspot address. One address binds to one device at a time: a
/// fresh proof for another device replaces it, and an address two devices claim at
/// once binds to neither (see `renewFromHandshakes`).
struct ProxyBindings: Equatable {
    private(set) var byFrom: [String: ProxyBinding] = [:]

    /// How long a binding lasts without fresh proof. A handshake renews it; a config
    /// page download or a QR claim starts it. Four hours matches a guest pass's
    /// access, and bounds how long a reused hotspot address could inherit service.
    static let lasts: TimeInterval = 4 * 3600
    /// A handshake this recent renews a binding, the same window the neighbor knock
    /// and the config page use for a live tunnel.
    static let freshWithin: TimeInterval = HotspotNeighbors.usingWithin

    var isEmpty: Bool { byFrom.isEmpty }

    /// One address, one spelling: the canonical form of `from`, with a
    /// 4-in-6 address unmapped to its IPv4 form. Two spellings of one
    /// address as separate bindings would make every later binding list a
    /// duplicate the Go side refuses, freezing the proxy's bindings.
    static func canonical(_ from: String) -> String? {
        guard let host = ConfigPageHandler.address(from) else { return nil }
        var v4 = in_addr()
        if inet_pton(AF_INET, host, &v4) == 1 {
            var text = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            guard inet_ntop(AF_INET, &v4, &text, socklen_t(text.count)) != nil else { return nil }
            return String(cString: text)
        }
        var v6 = in6_addr()
        guard inet_pton(AF_INET6, host, &v6) == 1 else { return nil }
        let bytes = withUnsafeBytes(of: &v6) { Array($0) }
        if bytes[0..<10].allSatisfy({ $0 == 0 }), bytes[10] == 0xff, bytes[11] == 0xff {
            return bytes[12..<16].map(String.init).joined(separator: ".")
        }
        var text = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard inet_ntop(AF_INET6, &v6, &text, socklen_t(text.count)) != nil else { return nil }
        return String(cString: text)
    }

    /// Binds `from` to `peer` until `until`. A handshake never displaces a
    /// different device's live binding: its source address can be spoofed,
    /// so a paired device could otherwise take over, or clear, the binding
    /// of the device actually at that address. Stronger proof replaces.
    /// Renewing the same device's binding only extends it once it has run
    /// down by `renewEvery`, so handshakes sampled every second don't resend
    /// the whole binding list to the server each time.
    static let renewEvery: TimeInterval = 5 * 60
    mutating func bind(from: String, peer: WireGuardSetup.Peer, until: Date,
                       proof: ProxyBinding.Proof, now: Date) {
        guard let from = Self.canonical(from) else { return }
        if let existing = byFrom[from], existing.until > now {
            if existing.peerID != peer.id, proof == .handshake { return }
            if existing.peerID == peer.id, proof == .handshake,
               existing.until > until.addingTimeInterval(-Self.renewEvery) {
                return // still fresh: nothing to resend
            }
        }
        // A fresh proof at a new address retires the device's handshake-made
        // bindings at other addresses of the same family: it moved, and the
        // old address may be another device's now. Stronger proof at an
        // address stays until it lapses or is replaced.
        if proof == .handshake {
            byFrom = byFrom.filter { other, binding in
                !(binding.peerID == peer.id && binding.proof == .handshake
                  && other != from && other.contains(":") == from.contains(":"))
            }
        }
        byFrom[from] = ProxyBinding(from: from, peerID: peer.id, address: peer.address,
                                    publicKey: peer.publicKey, until: until, proof: proof)
    }

    /// Renews bindings from live handshakes: each peer whose endpoint address is its
    /// alone, with a handshake inside `freshWithin`, is bound from that address for
    /// `lasts` more. The ready device and an unused guest pass never bind here: they
    /// haven't been claimed or consumed, so they aren't paired yet. An address two
    /// peers claim binds neither of them afresh, and an existing binding there is
    /// left alone: a spoofed handshake source must not clear the real device's.
    mutating func renewFromHandshakes(peers: [WireGuardSetup.Peer],
                                      readings: [String: WireGuardServer.PeerReading],
                                      readyAddress: String?, now: Date) {
        var claimants: [String: [WireGuardSetup.Peer]] = [:]
        for peer in peers where peer.address != readyAddress {
            if let pass = peer.guestPass, pass.consumedAt == nil { continue }
            guard let reading = readings[peer.address],
                  let handshake = reading.lastHandshake,
                  now.timeIntervalSince(handshake) < Self.freshWithin,
                  let from = ConfigPageHandler.address(reading.endpoint),
                  let canonical = Self.canonical(from) else { continue }
            claimants[canonical, default: []].append(peer)
        }
        for (from, peers) in claimants where peers.count == 1 {
            if let peer = peers.first {
                bind(from: from, peer: peer, until: now.addingTimeInterval(Self.lasts),
                     proof: .handshake, now: now)
            }
        }
    }

    /// Drops bindings that lapsed, or whose device is gone or changed its key or
    /// tunnel address. Returns whether anything went.
    @discardableResult
    mutating func prune(peers: [WireGuardSetup.Peer], now: Date) -> Bool {
        let before = byFrom.count
        byFrom = byFrom.filter { _, binding in
            binding.until > now && peers.contains {
                $0.id == binding.peerID && $0.address == binding.address && $0.publicKey == binding.publicKey
            }
        }
        return byFrom.count != before
    }

    mutating func remove(peerID: WireGuardSetup.Peer.ID) {
        byFrom = byFrom.filter { $0.value.peerID != peerID }
    }

    mutating func clear() { byFrom = [:] }

    /// The live bindings for the Go side, in address order so the same set encodes
    /// the same way and Model can skip resending it.
    func clients(now: Date) -> [WireGuardServer.ProxyClient] {
        byFrom.values.filter { $0.until > now }
            .sorted { $0.from < $1.from }
            .map(\.client)
    }
}

/// The proxy's state from the server's stats, see ProxyStats in WireGuard/proxy.go.
struct ProxyStats: Equatable, Decodable {
    var on = false
    /// Where it listens, "ip:port" or "[ip]:port", IPv4 first. A wanted address it
    /// couldn't listen on is named too, with `cantListen` set.
    var addresses: [String] = []
    var open = 0
    var associations = 0
    var cantListen = false
    var refused: UInt64 = 0
    var clients: [Client]?

    struct Client: Equatable, Decodable {
        var from: String
        var address: String
        var open: Int
    }
}
