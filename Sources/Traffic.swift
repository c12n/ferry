import Foundation

/// The WireGuard server's byte counters. They only grow, so a reader can take the difference of two.
struct TrafficTotals: Equatable {
    var bytesUp: UInt64 = 0
    var bytesDown: UInt64 = 0

    /// Saturating sum: counters only grow, and a damaged reading must not trap.
    static func + (a: TrafficTotals, b: TrafficTotals) -> TrafficTotals {
        TrafficTotals(bytesUp: a.bytesUp &+ b.bytesUp < a.bytesUp ? .max : a.bytesUp + b.bytesUp,
                      bytesDown: a.bytesDown &+ b.bytesDown < a.bytesDown ? .max : a.bytesDown + b.bytesDown)
    }
}

/// The WireGuard server starts from zero each time the hotspot comes back, while readers expect
/// counters that only grow. This carries what earlier runs counted.
struct CarriedTotals {
    private var carried = TrafficTotals()

    /// Call with a run's last counters when it stops.
    mutating func absorb(_ last: TrafficTotals) {
        carried = carried + last
    }

    func apply(to current: TrafficTotals) -> TrafficTotals {
        carried + current
    }
}

/// The server's Diagnostics counters, see WireGuard/diagnostics.go and Diagnostics.
/// They count from the server's start, so a new run starts again at 0.
struct ServerDiagnostics: Equatable, Decodable {
    /// Where the WireGuard port listens, "ip:port" or "[ip]:port", IPv4 first.
    var listening: [String] = []
    /// UDP that reached the WireGuard port, and where the last of it came from.
    var udpIn: UInt64 = 0
    var udpFrom = ""
    /// WireGuard messages turned away: a config that no longer works, for one.
    var rejected: UInt64 = 0
    /// Replies to the devices that couldn't be sent, and why the last one couldn't.
    var replyFailed: UInt64 = 0
    var replyError = ""
    /// Packets the devices sent into the tunnel, and the ones dropped for a source address their
    /// config doesn't give them.
    var packetsIn: UInt64 = 0
    var disallowed: UInt64 = 0
    /// The iPhone's side: TCP connections it tried for the devices and the ones that failed, UDP it
    /// couldn't send on, the NAT64 prefix once one was needed, and the last of those errors.
    var tcpTried: UInt64 = 0
    var tcpFailed: UInt64 = 0
    var udpFailed: UInt64 = 0
    var nat64 = ""
    var lastError = ""
    /// The proxy's counters, see WireGuard/proxy.go. Optional so a stats reply from
    /// before the proxy still decodes; the Go side always sends them now.
    var proxyListening: [String]?
    var proxyOpen: Int?
    var proxyRefused: UInt64?
    var proxyCantListen: Bool?
}
