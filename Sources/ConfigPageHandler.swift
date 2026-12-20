import Foundation

/// What the config page answers. It hands out the config only while the add window is open and
/// Ferry is on screen, the same as the QR code. A download comes back as `.download` for Model to
/// save, see `Model.pageResponse`. A HEAD adds nothing. It keeps the last download, so the same link
/// fetched again soon gets the same config: a browser or download manager that fetches twice mustn't
/// list a second device.
struct ConfigPageHandler {
    /// What Model knows for this request.
    struct Inputs {
        /// The add window is open, so the server lets the ready device in.
        let letIn: Bool
        let onScreen: Bool
        let ready: WireGuardSetup.Peer?
        /// Where the config points, see `Model.deviceHost`.
        let host: String?
        /// The ready device's config pointing at `host`.
        let config: String?
        /// Each address's config that knocked but no longer works, read for this request.
        let stale: [StaleConfig]
        /// Where Ferry listens. A request from there came through a tunnel that works, or from the
        /// iPhone itself, so a stale config isn't its.
        let hosts: [String]
        let now: Date
        /// The code for the download link of the page this request gets, new with each page, see
        /// `ConfigPage.downloadPath`.
        let nonce: String
        /// Where each device whose tunnel is live connects from, the address alone. WireGuard on
        /// Apple devices and wg-quick send the page's address around the tunnel, so a device asks
        /// from there. Devices behind one router share it, and go out through the router's tunnel.
        var live: [String] = []
        /// The proxy is on, and the address this request reached Ferry at, for the
        /// page's proxy note and the PAC file. The PAC is served whether the proxy
        /// is on or not, see ConfigPage.pacPath; the note only while it is on.
        var proxyOn = false
        var localNetworksAllowed = true
    }

    enum Decision: Equatable {
        case answer(ConfigPage.Response)
        /// Save `ready` as a device pointing at `host`, then answer with its config.
        case download(WireGuardSetup.Peer, host: String, config: String)
    }

    /// How long the same link gets the same download. A browser that fetches twice does it within a
    /// second or two (#160). Short, as the link stays in the browser's history and download list.
    static let repeatWithin: TimeInterval = 5

    /// The last download, its link's code, and where its config points: a repeat goes out only while a
    /// new download would point there too, not once the iPhone's name stops being answered, say.
    private var lastDownload: (client: String, nonce: String, host: String, at: Date, response: ConfigPage.Response)?
    /// Why the page last failed, so a page that fails every round is logged once.
    private var problem: String?

    /// The address alone, from an endpoint ("ip:port", or "[ip]:port" for IPv6) or a config page
    /// client's "ip", which has no port: "172.20.10.2" or "2600:380:abcd::1". Without an IPv6
    /// zone, which names an interface of this iPhone, not the device. Nil for anything that isn't
    /// an IP address.
    static func address(_ endpoint: String?) -> String? {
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
        var v4 = in_addr()
        if inet_pton(AF_INET, ip, &v4) == 1 { return ip }
        var v6 = in6_addr()
        return ip.contains(":") && inet_pton(AF_INET6, ip, &v6) == 1 ? ip : nil
    }

    func answer(_ request: ConfigPage.Request, from client: String, _ inputs: Inputs) -> Decision {
        let state: ConfigPage.State = !inputs.letIn ? .openAddDevice : !inputs.onScreen ? .openFerry
            : inputs.ready == nil ? .noConfig : .ready
        let address = Self.address(client)
        // Its own knock first (#63): other devices may knock too, and old keys may be anyone's.
        let knocks = address.map { address in inputs.hosts.contains { ConfigPage.sameAddress($0, address) } } == true ? []
            : inputs.stale.filter { $0.shown(at: inputs.now) }
        let stale: ConfigPage.Stale? = knocks.contains { knock in
            knock.kind == .device && address.map { ConfigPage.sameAddress(Self.address(knock.from) ?? "", $0) } == true
        } ? .thisDevice
            : knocks.contains { $0.kind == .server } ? .oldKeys : nil
        let tunnel: ConfigPage.Tunnel? = address.map { address in
            (inputs.hosts + inputs.live).contains { ConfigPage.sameAddress($0, address) } ? .connected : .notConnected
        }
        // Only while a download could happen anyway: a closed window or Ferry off screen hands out
        // no key, a repeated one neither (#160). And only for the same link: devices behind one router,
        // and every request through a tunnel, ask from one address.
        let repeated = state != .ready ? nil : lastDownload.flatMap {
            $0.client == client && $0.nonce == request.nonce && $0.host == inputs.host && inputs.now.timeIntervalSince($0.at) < Self.repeatWithin ? $0.response : nil
        }
        let proxyNote = inputs.proxyOn ? inputs.host.map { ConfigPage.ProxyNote(host: $0) } : nil
        switch request {
        case .pac, .pacHead:
            // The PAC names the proxy at the address this request reached, so a
            // device on either hotspot family gets the one that works from there.
            guard let host = inputs.host,
                  let pac = ConfigPage.pac(host: host, localNetworksAllowed: inputs.localNetworksAllowed)
            else { return .answer(ConfigPage.notFound) }
            return .answer(request == .pacHead ? pac.forHead : pac)
        case .page:
            return .answer(ConfigPage.page(state, stale: stale, tunnel: tunnel, nonce: inputs.nonce, proxy: proxyNote))
        case .pageHead:
            return .answer(ConfigPage.page(state, stale: stale, tunnel: tunnel, nonce: inputs.nonce, proxy: proxyNote).forHead)
        case .configHead:
            if let repeated { return .answer(repeated.forHead) }
            guard state == .ready, inputs.host != nil, let config = inputs.config else { return .answer(ConfigPage.page(state, stale: stale, tunnel: tunnel, nonce: inputs.nonce, status: .notFound).forHead) }
            return .answer(ConfigPage.config(config, fileName: WireGuardSetup.fileName(for: "")).forHead)
        case .config:
            if let repeated { return .answer(repeated) }
            guard state == .ready, let ready = inputs.ready, let host = inputs.host, let config = inputs.config else {
                return .answer(ConfigPage.page(state, stale: stale, tunnel: tunnel, nonce: inputs.nonce, status: .notFound))
            }
            return .download(ready, host: host, config: config)
        case .configWithoutToken: return .answer(ConfigPage.page(state, stale: stale, tunnel: tunnel, nonce: inputs.nonce, status: .notFound))
        case .notFound: return .answer(ConfigPage.notFound)
        case .notGet: return .answer(ConfigPage.notGet)
        case .malformed: return .answer(ConfigPage.malformed)
        }
    }

    /// Model saved the device and answers with `response`.
    /// `nonce`: the code in the link it was fetched with. A download without one is never repeated.
    /// `host`: where its config points.
    mutating func downloaded(_ response: ConfigPage.Response, by client: String, nonce: String?, host: String, at now: Date) {
        lastDownload = nonce.map { (client, $0, host, now, response) }
    }

    /// That config mustn't be handed out again: the hotspot went, the keys started over, a device was removed, or Add a device opened.
    mutating func forget() {
        lastDownload = nil
    }

    /// The line to log for this failure, nil when the last one said the same.
    mutating func failed(_ error: String) -> String? {
        guard error != problem else { return nil }
        problem = error
        return "config page: \(error)"
    }

    /// A page that listens again logs its next failure.
    mutating func listening() {
        problem = nil
    }
}
