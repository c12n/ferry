import Foundation

/// One address's answer to one TCP knock, see `HotspotKnocker` (#109).
struct HotspotKnock: Equatable, Sendable {
    enum Answer: Equatable, Sendable {
        /// The port took the connection.
        case open
        /// A reset: the port is closed, but a device is there to send it.
        case refused
        /// A timeout, EHOSTDOWN or any other error: nobody there, or a device that drops the knock.
        case nobody
    }

    let address: String
    let answer: Answer
}

/// The devices on the hotspot that don't use Ferry (#109). iOS hides the ARP table from apps, so
/// what's there comes from a TCP knock on each client address every `every` seconds. Each address that
/// answers is listed, unless a device with a recent WireGuard handshake comes from it. No sockets
/// here, and Foundation only, so `swift test` covers it.
struct HotspotNeighbors {
    /// The hotspot's clients: 172.20.10.2 to .14 of its /28, without the iPhone's own 172.20.10.1.
    static let addresses = (2...14).map { "172.20.10.\($0)" }
    /// 62078 is open on every iPhone and iPad (lockdownd). 9 (discard) is closed almost everywhere,
    /// so most other devices answer it with a reset.
    static let ports: [UInt16] = [62078, 9]
    /// The knock in #109 used these: the travel router refused after 1 to 1.5 s.
    static let timeout: TimeInterval = 1.5
    static let every: TimeInterval = 10
    /// How long an address stays listed after its last answer. In #109 an iPad answered every round,
    /// but a travel router answered only 7 rounds in 10 and once went 11 rounds (110 s) without
    /// answering while it was still there. 150 s covers those 11 missed rounds with a round's slack
    /// for late or slow rounds, so a device like it doesn't flicker off the list, and one that left
    /// is gone within 2.5 minutes.
    static let holdFor: TimeInterval = 150
    /// How recent a WireGuard handshake must be for its device to count as using Ferry: the same
    /// 3 minutes Go counts a device online for (onlineWithin in server.go).
    static let usingWithin: TimeInterval = 180

    /// When each address last answered.
    private(set) var lastAnswer: [String: Date] = [:]

    /// Adds a round of knocks, one or more per address. An address answers when any of its ports
    /// does. A round that doesn't answer changes nothing, so the address stays for `holdFor`.
    mutating func record(_ knocks: [HotspotKnock], at now: Date) {
        for knock in knocks where knock.answer != .nobody && knock.address != Hotspot.host {
            lastAnswer[knock.address] = now
        }
        lastAnswer = lastAnswer.filter { now.timeIntervalSince($0.value) < Self.holdFor }
    }

    /// The addresses on the hotspot that aren't using Ferry, in address order. `wireGuard` is the
    /// server's peers by tunnel address, with where each last connected from and when it last shook
    /// hands. Empty while a device uses Ferry over IPv6 (#324): the knock finds 172.20.10.x
    /// addresses, and nothing says which of them that device is.
    func notUsingFerry(wireGuard: [String: (endpoint: String?, lastHandshake: Date?)], now: Date) -> [String] {
        var using: Set<String> = []
        for stats in wireGuard.values
        where stats.lastHandshake.map({ now.timeIntervalSince($0) < Self.usingWithin }) ?? false {
            if let address = Self.endpointAddress(stats.endpoint) { using.insert(Self.unmapped(address)) }
        }
        if using.contains(where: Self.isIPv6) { return [] }
        return lastAnswer
            .filter { now.timeIntervalSince($0.value) < Self.holdFor && !using.contains($0.key) }
            .keys
            .sorted { Self.order($0).lexicographicallyPrecedes(Self.order($1)) }
    }

    /// The address alone, from an endpoint: "172.20.10.2:51820" or "[2600:380:abcd::1]:51820".
    /// Without an IPv6 zone, which names an interface of this iPhone, not the device. Nil for
    /// anything that isn't an IP address.
    static func endpointAddress(_ endpoint: String?) -> String? {
        guard var host = endpoint?[...] else { return nil }
        if host.first == "[" {
            guard let close = host.firstIndex(of: "]") else { return nil }
            let port = host[host.index(after: close)...]
            guard port.isEmpty || port.first == ":" else { return nil }
            host = host[host.index(after: host.startIndex)..<close]
        } else if host.filter({ $0 == ":" }).count == 1 {
            host = host.prefix { $0 != ":" } // IPv4 with its port. More colons are IPv6 without one.
        }
        let ip = String(host.prefix { $0 != "%" })
        return ipv4Bytes(ip) != nil || ipv6Bytes(ip) != nil ? ip : nil
    }

    /// An IPv4-mapped IPv6 address (::ffff:172.20.10.2) as the IPv4 one, so it matches the knock.
    private static func unmapped(_ address: String) -> String {
        guard let bytes = ipv6Bytes(address),
              bytes[..<10].allSatisfy({ $0 == 0 }), bytes[10] == 0xff, bytes[11] == 0xff
        else { return address }
        return bytes[12...].map(String.init).joined(separator: ".")
    }

    private static func isIPv6(_ address: String) -> Bool {
        ipv6Bytes(address) != nil
    }

    /// An address as inet_pton reads it, zone aside, or nil when it isn't one of that family.
    private static func ipv4Bytes(_ address: String) -> [UInt8]? { bytes(of: address, family: AF_INET, count: 4) }
    private static func ipv6Bytes(_ address: String) -> [UInt8]? { bytes(of: address, family: AF_INET6, count: 16) }

    private static func bytes(of address: String, family: Int32, count: Int) -> [UInt8]? {
        let bare = String(address.prefix { $0 != "%" })
        var bytes = [UInt8](repeating: 0, count: count)
        let read = bytes.withUnsafeMutableBytes { inet_pton(family, bare, $0.baseAddress) }
        return read == 1 ? bytes : nil
    }

    /// An IPv4 address's four numbers, to sort .10 after .9.
    private static func order(_ address: String) -> [Int] {
        address.split(separator: ".").map { Int($0) ?? 0 }
    }
}

/// Knocks each address on each port at once and says who answered, see `HotspotKnock`. A protocol so
/// `HotspotNeighbors` is tested without sockets. `NetworkKnocker` is the real one.
protocol HotspotKnocker: Sendable {
    /// Every knock, one per address and port, once each has answered or `timeout` passed.
    func knock(_ addresses: [String], ports: [UInt16], timeout: TimeInterval) async -> [HotspotKnock]
}
