import Foundation

/// A device config that no longer works, knocking with handshakes the server can't answer: the
/// device's key isn't one Ferry lets in any more (a code that expired, or a removed device), or
/// the config was made for other server keys, so Ferry started over with new ones since. The Go
/// side counts the knocks, see stale.go in WireGuard/.
struct StaleConfig: Equatable {
    enum Kind: String { case device, server }
    let kind: Kind
    /// Its last handshake the server dropped.
    let at: Date
    /// Where that came from, "ip:port", so the config page can tell that device. Nil for other
    /// server keys: wireguard-go doesn't say, and nil once a connected device has that address,
    /// since then the page can't tell which device knocked.
    var from: String?

    /// How long it shows after its last handshake. A device that still tries sends one every 5 s.
    static let shownFor: TimeInterval = 60

    func shown(at now: Date) -> Bool { now.timeIntervalSince(at) < Self.shownFor }
}
