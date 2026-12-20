import XCTest
@testable import TetherCore

/// What the config page reads from a request, and the answers it sends.
final class ConfigPageTests: XCTestCase {
    private func request(_ text: String, hosts: [String] = ["172.20.10.1"]) -> ConfigPage.Request {
        ConfigPage.Request(Data(text.utf8), hosts: hosts)
    }

    private let download = "GET \(ConfigPage.downloadPath(nonce: "0123456789abcdef")) HTTP/1.1\r\n"

    func testTheRequestLineSaysWhatIsAsked() {
        let cases: [(head: String, request: ConfigPage.Request, line: UInt)] = [
            ("GET / HTTP/1.1\r\nHost: 172.20.10.1\r\n\r\n", .page, #line),
            ("GET / HTTP/1.0\r\n\r\n", .page, #line),
            ("GET /?from=qr HTTP/1.1\r\n\r\n", .page, #line), // the query is ignored
            ("GET /Ferry.conf?t=\(ConfigPage.token) HTTP/1.1\r\n\r\n", .config(), #line),
            ("GET /Ferry.conf?x=1&t=\(ConfigPage.token) HTTP/1.1\r\n\r\n", .config(), #line),
            ("GET /favicon.ico HTTP/1.1\r\n\r\n", .notFound, #line),
            ("GET /ferry.conf HTTP/1.1\r\n\r\n", .notFound, #line), // paths are case-sensitive
            ("GET /Ferry.conf/ HTTP/1.1\r\n\r\n", .notFound, #line),
            ("GET /proxy.pac HTTP/1.1\r\nHost: 172.20.10.1\r\n\r\n", .pac, #line),
            ("HEAD /proxy.pac HTTP/1.1\r\nHost: 172.20.10.1\r\n\r\n", .pacHead, #line),
            ("GET /proxy.pac HTTP/1.1\r\nHost: evil.example\r\n\r\n", .malformed, #line), // rebinding, like the page
            ("HEAD / HTTP/1.1\r\n\r\n", .pageHead, #line),
            ("HEAD /Ferry.conf?t=\(ConfigPage.token) HTTP/1.1\r\n\r\n", .configHead(), #line),
            ("HEAD /favicon.ico HTTP/1.1\r\n\r\n", .notFound, #line),
            ("OPTIONS / HTTP/1.1\r\n\r\n", .notGet, #line),
            ("POST /Ferry.conf HTTP/1.1\r\n\r\n", .notGet, #line),
            ("get / HTTP/1.1\r\n\r\n", .notGet, #line), // methods are case-sensitive
            ("", .malformed, #line),
            ("GET / HTTP/1.1", .malformed, #line), // no line end
            ("GET /\r\n\r\n", .malformed, #line), // HTTP/0.9
            ("GET / SPDY/3\r\n\r\n", .malformed, #line),
            ("GET  / HTTP/1.1\r\n\r\n", .malformed, #line), // two spaces
            ("GET http://172.20.10.1/ HTTP/1.1\r\n\r\n", .malformed, #line), // only the path form
            ("GET / HTTP/1.1 extra\r\n\r\n", .malformed, #line),
        ]
        for c in cases {
            XCTAssertEqual(request(c.head), c.request, line: c.line)
        }
        XCTAssertEqual(ConfigPage.Request(Data([0x47, 0x45, 0x54, 0x20, 0xFF, 0xFE, 0x0D, 0x0A]), hosts: []), .malformed, "not UTF-8")
    }

    /// A page from another site that points its name at the iPhone (DNS rebinding) sends its own name
    /// as Host, and gets a 400 instead of a config it could read (#158).
    func testOnlyFerrysOwnAddressesAreAcceptedAsHost() {
        let hosts = ["172.20.10.1", "2607:fb91:88a2:e822::1"]
        let cases: [(host: String?, request: ConfigPage.Request, line: UInt)] = [
            ("172.20.10.1", .config(nonce: "0123456789abcdef"), #line),
            ("172.20.10.1:80", .config(nonce: "0123456789abcdef"), #line),
            ("[2607:fb91:88a2:e822::1]", .config(nonce: "0123456789abcdef"), #line),
            ("[2607:FB91:88A2:E822:0:0:0:1]:80", .config(nonce: "0123456789abcdef"), #line), // the same address, written another way
            ("2607:fb91:88a2:e822::1", .config(nonce: "0123456789abcdef"), #line), // no brackets, still the same address
            (nil, .config(nonce: "0123456789abcdef"), #line), // HTTP/1.0 may send none, and a rebinding browser always does
            ("evil.example", .malformed, #line),
            ("172.20.10.1.", .malformed, #line), // a trailing dot is a name, not the address
            ("evil.example:80", .malformed, #line),
            ("172.20.10.2", .malformed, #line),
            ("[2607:fb91:88a2:e822::2]", .malformed, #line),
            ("", .malformed, #line),
        ]
        for c in cases {
            let head = download + (c.host.map { "Host: \($0)\r\n" } ?? "") + "\r\n"
            XCTAssertEqual(request(head, hosts: hosts), c.request, c.host ?? "none", line: c.line)
        }
        XCTAssertEqual(request("GET / HTTP/1.1\r\nhOsT:  evil.example \r\n\r\n"), .malformed, "the name is case-insensitive")
        XCTAssertEqual(request("GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n"), .malformed, "the page too, not only the download")
    }

    /// The page's link carries a code of its own with each page (`n=`), so a repeat download goes only
    /// to the device that has that page. A link without one, or with an empty one, still downloads.
    func testTheDownloadLinkCarriesThePagesCode() {
        let t = ConfigPage.token
        let cases: [(head: String, request: ConfigPage.Request, line: UInt)] = [
            ("GET /Ferry.conf?t=\(t)&n=a1b2 HTTP/1.1\r\n\r\n", .config(nonce: "a1b2"), #line),
            ("GET /Ferry.conf?n=a1b2&t=\(t) HTTP/1.1\r\n\r\n", .config(nonce: "a1b2"), #line),
            ("HEAD /Ferry.conf?t=\(t)&n=a1b2 HTTP/1.1\r\n\r\n", .configHead(nonce: "a1b2"), #line),
            ("GET /Ferry.conf?t=\(t)&n=a1b2#x HTTP/1.1\r\n\r\n", .config(nonce: "a1b2"), #line),
            ("GET /Ferry.conf?t=\(t)&n=a1b2&n=c3 HTTP/1.1\r\n\r\n", .config(nonce: "a1b2"), #line), // the first
            ("GET /Ferry.conf?t=\(t)&n= HTTP/1.1\r\n\r\n", .config(), #line),
            ("GET /Ferry.conf?t=\(t)&n HTTP/1.1\r\n\r\n", .config(), #line),
            ("GET /Ferry.conf?t=\(t)&N=a1b2 HTTP/1.1\r\n\r\n", .config(), #line),
            ("GET /Ferry.conf?t=\(t)&nn=a1b2 HTTP/1.1\r\n\r\n", .config(), #line),
            ("GET /Ferry.conf?n=a1b2 HTTP/1.1\r\n\r\n", .configWithoutToken, #line),
            ("HEAD /Ferry.conf?n=a1b2 HTTP/1.1\r\n\r\n", .pageHead, #line),
            ("GET /?n=a1b2 HTTP/1.1\r\n\r\n", .page, #line),
        ]
        for c in cases {
            XCTAssertEqual(request(c.head), c.request, line: c.line)
        }
        XCTAssertEqual(request("GET \(ConfigPage.downloadPath(nonce: "a1b2")) HTTP/1.1\r\n\r\n"), .config(nonce: "a1b2"))
        XCTAssertEqual(ConfigPage.Request.config(nonce: "a1b2").nonce, "a1b2")
        XCTAssertEqual(ConfigPage.Request.configHead(nonce: "a1b2").nonce, "a1b2")
        XCTAssertNil(ConfigPage.Request.page.nonce)
        let html = String(decoding: ConfigPage.page(.ready, nonce: "a1b2").body, as: UTF8.self)
        XCTAssertTrue(html.contains("href=\"/Ferry.conf?t=\(t)&amp;n=a1b2\""), html)
        let nonce = ConfigPage.newNonce()
        XCTAssertGreaterThanOrEqual(nonce.count, 16)
        XCTAssertTrue(nonce.allSatisfy(\.isHexDigit))
        XCTAssertNotEqual(ConfigPage.newNonce(), nonce)
    }

    /// Another site can make a browser on the hotspot fetch the download (an <img>, say), and each
    /// download claims the ready device. Without the token from the page it gets the page (#158).
    func testADownloadWithoutThePagesTokenGetsThePage() {
        XCTAssertEqual(request("GET /Ferry.conf HTTP/1.1\r\n\r\n"), .configWithoutToken)
        XCTAssertEqual(request("GET /Ferry.conf?t=wrong HTTP/1.1\r\n\r\n"), .configWithoutToken)
        XCTAssertEqual(request("GET /Ferry.conf?t=\(ConfigPage.token)x HTTP/1.1\r\n\r\n"), .configWithoutToken)
        XCTAssertEqual(request("HEAD /Ferry.conf HTTP/1.1\r\n\r\n"), .pageHead, "no config headers either")
        // Everything a download needs is there, so only the missing token keeps the ready device unclaimed.
        var setup = WireGuardSetup.new()
        setup.prepareReady()
        let handler = ConfigPageHandler()
        let inputs = ConfigPageHandler.Inputs(letIn: true, onScreen: true, ready: setup.ready, host: "172.20.10.1",
                                              config: "[Interface]\n", stale: [], hosts: ["172.20.10.1"], now: Date(), nonce: "a1b2")
        XCTAssertEqual(handler.answer(.configWithoutToken, from: "172.20.10.3", inputs),
                       .answer(ConfigPage.page(.ready, tunnel: .notConnected, nonce: "a1b2", status: .notFound)), "the page with a 404, not a download")
        XCTAssertTrue(String(decoding: ConfigPage.page(.ready).body, as: UTF8.self).contains("href=\"/Ferry.conf?t=\(ConfigPage.token)\""))
        XCTAssertGreaterThanOrEqual(ConfigPage.token.count, 16)
    }

    /// On an IPv6-only carrier the page listens on a global address. Only the hotspot's own /64 and
    /// link-local clients are answered, not the internet (#159). IPv4 on the hotspot is NATed.
    func testOnlyClientsOnTheHotspotAreAnswered() {
        let hosts = ["172.20.10.1", "2607:fb91:88a2:e822::1"]
        XCTAssertTrue(ConfigPage.onHotspot("172.20.10.3", hosts: hosts))
        XCTAssertTrue(ConfigPage.onHotspot("2607:fb91:88a2:e822:1c2d:3e4f:5a6b:7c8d", hosts: hosts))
        XCTAssertTrue(ConfigPage.onHotspot("fe80::1c2d:3e4f:5a6b:7c8d%bridge100", hosts: hosts))
        XCTAssertTrue(ConfigPage.onHotspot("febf::1", hosts: hosts), "the top of fe80::/10")
        XCTAssertFalse(ConfigPage.onHotspot("fec0::1", hosts: hosts), "past link-local, and not in the /64")
        XCTAssertFalse(ConfigPage.onHotspot("2001:db8::7", hosts: hosts))
        XCTAssertFalse(ConfigPage.onHotspot("2607:fb91:88a2:e823::5", hosts: hosts), "the next /64")
        XCTAssertFalse(ConfigPage.onHotspot("2001:db8::7", hosts: ["172.20.10.1"]), "no IPv6 here at all")
        XCTAssertFalse(ConfigPage.onHotspot("somewhere:80", hosts: hosts), "not an address: refused, not let through")
        XCTAssertFalse(ConfigPage.onHotspot("172.20.10.999", hosts: hosts), "not an address either")
        XCTAssertFalse(ConfigPage.onHotspot("", hosts: hosts))
    }

    func testAHeadIsCompleteAtTheEmptyLine() {
        XCTAssertFalse(ConfigPage.headComplete(Data("GET / HTTP/1.1\r\nHost: x\r\n".utf8)))
        XCTAssertTrue(ConfigPage.headComplete(Data("GET / HTTP/1.1\r\nHost: x\r\n\r\n".utf8)))
    }

    /// The parts of a response, split the way a client reads it.
    private func parts(_ response: ConfigPage.Response) throws -> (status: String, headers: [String: String], body: Data) {
        let bytes = response.bytes
        let end = try XCTUnwrap(bytes.range(of: Data("\r\n\r\n".utf8)))
        let head = try XCTUnwrap(String(data: bytes[..<end.lowerBound], encoding: .utf8))
        var lines = head.components(separatedBy: "\r\n")
        let status = lines.removeFirst()
        var headers: [String: String] = [:]
        for line in lines {
            let pair = line.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            XCTAssertEqual(pair.count, 2, line)
            XCTAssertNil(headers[pair[0]], "\(pair[0]) twice")
            headers[pair[0]] = pair[1]
        }
        return (status, headers, Data(bytes[end.upperBound...]))
    }

    /// The config holds a private key: it's never cached, never shown as text, and the page runs no scripts.
    func testEveryAnswerIsClosedUncachedAndScriptFree() throws {
        let all: [(ConfigPage.Response, String)] = [
            (ConfigPage.page(.ready), "HTTP/1.1 200 OK"),
            (ConfigPage.page(.openFerry), "HTTP/1.1 200 OK"),
            (ConfigPage.page(.openFerry, status: .notFound), "HTTP/1.1 404 Not Found"),
            (ConfigPage.page(.noConfig, status: .unavailable), "HTTP/1.1 503 Service Unavailable"),
            (ConfigPage.config("[Interface]\n", fileName: "Ferry-Device.conf"), "HTTP/1.1 200 OK"),
            (ConfigPage.notFound, "HTTP/1.1 404 Not Found"),
            (ConfigPage.notGet, "HTTP/1.1 405 Method Not Allowed"),
            (ConfigPage.malformed, "HTTP/1.1 400 Bad Request"),
        ]
        for (response, status) in all {
            let p = try parts(response)
            XCTAssertEqual(p.status, status)
            XCTAssertEqual(p.headers["Content-Length"], String(response.body.count), status)
            XCTAssertEqual(p.body, response.body, status)
            XCTAssertEqual(p.headers["Cache-Control"], "no-store", status)
            XCTAssertEqual(p.headers["X-Content-Type-Options"], "nosniff", status)
            XCTAssertEqual(p.headers["Referrer-Policy"], "no-referrer", status)
            XCTAssertEqual(p.headers["Connection"], "close", status)
            XCTAssertTrue(p.headers["Content-Security-Policy"]?.hasPrefix("default-src 'none'") ?? false, status)
        }
        XCTAssertEqual(try parts(ConfigPage.notGet).headers["Allow"], "GET, HEAD")
    }

    func testAHeadAnswerHasTheGetsLengthAndNoBody() throws {
        let get = ConfigPage.config("[Interface]\n", fileName: "Ferry-Device.conf")
        let head = try parts(get.forHead)
        XCTAssertEqual(head.headers["Content-Length"], String(get.body.count))
        XCTAssertTrue(head.body.isEmpty)
        XCTAssertEqual(head.headers["Content-Disposition"], "attachment; filename=\"Ferry-Device.conf\"")
    }

    func testTheConfigDownloadsAsAFileNamedForTheDevice() throws {
        let text = "[Interface]\nPrivateKey = abc\n"
        let p = try parts(ConfigPage.config(text, fileName: "Ferry-Device-2.conf"))
        XCTAssertEqual(p.headers["Content-Type"], "application/octet-stream")
        XCTAssertEqual(p.headers["Content-Disposition"], "attachment; filename=\"Ferry-Device-2.conf\"")
        XCTAssertEqual(String(data: p.body, encoding: .utf8), text)
    }

    func testOnlyAReadyPageLinksTheConfig() throws {
        func html(_ state: ConfigPage.State) throws -> String {
            let p = try parts(ConfigPage.page(state))
            XCTAssertEqual(p.headers["Content-Type"], "text/html; charset=utf-8")
            return try XCTUnwrap(String(data: p.body, encoding: .utf8))
        }
        let ready = try html(.ready)
        XCTAssertTrue(ready.contains("href=\"/Ferry.conf?t=\(ConfigPage.token)\""))
        XCTAssertTrue(ready.contains("Then import it in the WireGuard app."))
        // The button comes first, then the steps, then the steps for each system.
        let button = try XCTUnwrap(ready.range(of: "Download the config"))
        let steps = try XCTUnwrap(ready.range(of: "<details"))
        XCTAssertLessThan(button.lowerBound, steps.lowerBound)
        XCTAssertEqual(ready.components(separatedBy: "<p>").count - 1, 3, "the button and two lines")
        let open = try html(.openFerry)
        XCTAssertFalse(open.contains("Ferry.conf"))
        XCTAssertTrue(open.contains("Open Ferry on the iPhone"))
        let closed = try html(.openAddDevice)
        XCTAssertFalse(closed.contains("Ferry.conf"))
        XCTAssertTrue(closed.contains("open Add a device"))
        let none = try html(.noConfig)
        XCTAssertFalse(none.contains("Ferry.conf"))
        XCTAssertTrue(none.contains("can't make a config"))
        for state in [ConfigPage.State.ready, .openFerry, .openAddDevice, .noConfig] {
            let page = try html(state)
            XCTAssertTrue(page.contains("<title>Ferry</title>"), "\(state)")
            XCTAssertTrue(page.contains("<h1>Connect to Ferry</h1>"), "\(state)")
            XCTAssertFalse(page.contains("Tether"), "\(state)")
            XCTAssertFalse(page.contains("\u{2014}") || page.contains("\u{2013}"), "no em or en dashes, \(state)")
            XCTAssertFalse(page.contains("<script"), "\(state)")
        }
    }

    private func html(_ state: ConfigPage.State) throws -> String {
        try XCTUnwrap(String(data: parts(ConfigPage.page(state)).body, encoding: .utf8))
    }

    /// The page ends at a working tunnel, not at the import (#179).
    func testTheReadyPageEndsWithTurningTheTunnelOn() throws {
        let ready = try html(.ready)
        let importLine = try XCTUnwrap(ready.range(of: "Then import it in the WireGuard app."))
        let last = try XCTUnwrap(ready.range(of: "<p>Turn the tunnel on. Ferry on the iPhone then shows this device as connected.</p>"))
        XCTAssertLessThan(importLine.lowerBound, last.lowerBound)
        XCTAssertLessThan(last.lowerBound, try XCTUnwrap(ready.range(of: "<details")).lowerBound)
    }

    /// The computer often has internet through the hotspot by now, so the install hints are links,
    /// and shown without a tap (#179).
    func testTheInstallHintsAreOpenLinks() throws {
        let ready = try html(.ready)
        XCTAssertTrue(ready.contains("<details open>"))
        XCTAssertTrue(ready.contains("<a href=\"https://www.wireguard.com/install/\">wireguard.com/install</a>"))
        XCTAssertTrue(ready.contains("<a href=\"https://apps.apple.com/app/wireguard/id1451685025\">the Mac App Store</a>"))
    }

    /// A waiting page moves on by itself once the iPhone is ready (#179). It goes back to the page,
    /// not to the URL it was served at: that can be a download link, and a download claims the device.
    func testOnlyTheWaitingPagesReloadThemselves() throws {
        let refresh = "<meta http-equiv=\"refresh\" content=\"5; url=/\">"
        XCTAssertFalse(try html(.ready).contains("http-equiv=\"refresh\""))
        for state in [ConfigPage.State.openFerry, .openAddDevice, .noConfig] {
            let page = try html(state)
            XCTAssertTrue(page.contains(refresh), "\(state)")
            XCTAssertFalse(page.contains("reload this page"), "\(state)")
        }
    }

    /// The instruction reads in the text colour, only the hints are grey (#179).
    func testOnlyTheHintsAreGrey() throws {
        let ready = try html(.ready)
        XCTAssertTrue(ready.contains("li, summary { color: var(--muted); }"))
        XCTAssertFalse(ready.contains("p, li, summary"))
        XCTAssertFalse(ready.contains("--card"), "defined and never used")
    }

    /// A config that no longer works is why the device can't connect, so the page says it first.
    func testAConfigThatNoLongerWorksIsSaidFirst() throws {
        func html(_ state: ConfigPage.State, _ stale: ConfigPage.Stale?) throws -> String {
            try XCTUnwrap(String(data: parts(ConfigPage.page(state, stale: stale)).body, encoding: .utf8))
        }
        let device = "This device's config no longer works. Delete its tunnel in WireGuard and add it again."
        let oldKeys = "A device here has an old config. If it's this one, delete its tunnel in WireGuard and add it again."
        let ready = try html(.ready, .thisDevice)
        let line = try XCTUnwrap(ready.range(of: device))
        XCTAssertLessThan(line.lowerBound, try XCTUnwrap(ready.range(of: "Download the config")).lowerBound)
        XCTAssertTrue(try html(.openFerry, .oldKeys).contains(oldKeys))
        XCTAssertTrue(try html(.openFerry, .oldKeys).contains("Open Ferry on the iPhone"))
        for state in [ConfigPage.State.ready, .openFerry, .openAddDevice, .noConfig] {
            let plain = try html(state, nil)
            XCTAssertFalse(plain.contains("no longer works") || plain.contains("old config"), "\(state)")
        }
    }

    /// Whether this device's tunnel works, in one line before the rest (#63). A config that no
    /// longer works says more, so that line comes instead.
    func testThePageSaysWhetherThisDeviceIsConnected() throws {
        func html(_ tunnel: ConfigPage.Tunnel?, stale: ConfigPage.Stale? = nil) throws -> String {
            try XCTUnwrap(String(data: parts(ConfigPage.page(.ready, stale: stale, tunnel: tunnel)).body, encoding: .utf8))
        }
        let connected = try html(.connected)
        let line = try XCTUnwrap(connected.range(of: "<p id=\"tunnel\">This device is connected to Ferry.</p>"))
        XCTAssertLessThan(line.lowerBound, try XCTUnwrap(connected.range(of: "Download the config")).lowerBound)
        XCTAssertTrue(try html(.notConnected).contains(
            "<p id=\"tunnel\">This device isn't connected to Ferry. If it has a config, turn its tunnel on in WireGuard.</p>"))
        XCTAssertFalse(try html(nil).contains("id=\"tunnel\""))
        let stale = try html(.notConnected, stale: .thisDevice)
        XCTAssertTrue(stale.contains("This device's config no longer works."))
        XCTAssertFalse(stale.contains("id=\"tunnel\""), "one line, and that one says more")
    }

    func testTheAddressLeavesOutPort80() {
        XCTAssertEqual(ConfigPage.url(host: "172.20.10.1", port: 80), "http://172.20.10.1")
        XCTAssertEqual(ConfigPage.url(host: "172.20.10.1", port: 8080), "http://172.20.10.1:8080")
        XCTAssertEqual(ConfigPage.url(host: "2607:fb91::1", port: 80), "http://[2607:fb91::1]")
        XCTAssertEqual(ConfigPage.url(host: "2607:fb91::1", port: 8080), "http://[2607:fb91::1]:8080")
        XCTAssertEqual(ConfigPage.url(host: "172.20.10.1"), "http://172.20.10.1")
        XCTAssertEqual(ConfigPage.port, 80)
        XCTAssertEqual(ConfigPage.configPath, "/Ferry.conf")
    }
}

/// What the config page answers, from what Model tells it about this request. Saving the
/// device is Model's: a download comes back as a decision for it.
final class ConfigPageHandlerTests: XCTestCase {
    private let start = Date(timeIntervalSince1970: 1_800_000_000)
    private let ready: WireGuardSetup.Peer = {
        var setup = WireGuardSetup.new()
        setup.prepareReady()
        return setup.ready!
    }()
    private let config = "[Interface]\nPrivateKey = x\n"
    /// The code in the link of the page this request would get.
    private let nonce = "0123456789abcdef"

    private func inputs(letIn: Bool = true, onScreen: Bool = true, noReady: Bool = false,
                        host: String? = "172.20.10.1", noConfigText: Bool = false, stale: [StaleConfig] = [],
                        live: [String] = [], hosts: [String] = ["172.20.10.1", "2001:db8::1"],
                        at: Date? = nil) -> ConfigPageHandler.Inputs {
        ConfigPageHandler.Inputs(letIn: letIn, onScreen: onScreen, ready: noReady ? nil : ready, host: host,
                                 config: noConfigText ? nil : config, stale: stale, hosts: hosts, now: at ?? start,
                                 nonce: nonce, live: live)
    }

    /// The address alone, from an endpoint with its port or a page client without one. Junk is nil,
    /// so it can never match a stale knock or a live tunnel.
    func testTheAddressAloneFromAnEndpoint() {
        let cases: [(endpoint: String?, address: String?, line: UInt)] = [
            ("172.20.10.3", "172.20.10.3", #line),
            ("172.20.10.3:51820", "172.20.10.3", #line),
            ("2001:db8::5", "2001:db8::5", #line),
            ("[2001:db8::5]:51820", "2001:db8::5", #line),
            ("[2001:db8::5]", "2001:db8::5", #line),
            ("fe80::5%bridge100", "fe80::5", #line), // the zone names this iPhone's interface
            ("[fe80::5%bridge100]:51820", "fe80::5", #line),
            (nil, nil, #line),
            ("", nil, #line),
            ("not an address", nil, #line),
            ("example.com:80", nil, #line),
            ("172.20.10.999:51820", nil, #line),
            ("[2001:db8::5", nil, #line),
            ("[2001:db8::5]junk", nil, #line),
        ]
        for c in cases {
            XCTAssertEqual(ConfigPageHandler.address(c.endpoint), c.address, c.endpoint ?? "none", line: c.line)
        }
    }

    func testThePageSaysWhatsMissing() {
        let handler = ConfigPageHandler()
        let cases: [(ConfigPageHandler.Inputs, ConfigPage.State, UInt)] = [
            (inputs(letIn: false), .openAddDevice, #line), // Add a device closed more than 10 minutes ago
            (inputs(letIn: false, onScreen: false), .openAddDevice, #line), // that comes first
            (inputs(onScreen: false), .openFerry, #line),
            (inputs(noReady: true), .noConfig, #line),
            (inputs(), .ready, #line),
        ]
        for (inputs, state, line) in cases {
            XCTAssertEqual(handler.answer(.page, from: "172.20.10.3", inputs), .answer(ConfigPage.page(state, tunnel: .notConnected, nonce: nonce)), line: line)
            XCTAssertEqual(handler.answer(.pageHead, from: "172.20.10.3", inputs), .answer(ConfigPage.page(state, tunnel: .notConnected, nonce: nonce).forHead), line: line)
        }
    }

    func testADownloadIsModelsToSave() {
        let handler = ConfigPageHandler()
        XCTAssertEqual(handler.answer(.config(), from: "172.20.10.3", inputs()), .download(ready, host: "172.20.10.1", config: config))
        XCTAssertEqual(handler.answer(.config(nonce: "a1"), from: "172.20.10.3", inputs()), .download(ready, host: "172.20.10.1", config: config),
                       "a first download with a code is still a download, only a repeat is answered here")
    }

    func testNoDownloadWithoutEverythingItNeeds() {
        let handler = ConfigPageHandler()
        let cases: [(ConfigPageHandler.Inputs, ConfigPage.State, UInt)] = [
            (inputs(letIn: false), .openAddDevice, #line),
            (inputs(onScreen: false), .openFerry, #line),
            (inputs(noReady: true), .noConfig, #line),
            // An IPv6-only carrier before a device joined: there's no address to point a config at.
            (inputs(host: nil), .ready, #line),
            (inputs(noConfigText: true), .ready, #line),
        ]
        for (inputs, state, line) in cases {
            XCTAssertEqual(handler.answer(.config(), from: "172.20.10.3", inputs), .answer(ConfigPage.page(state, tunnel: .notConnected, nonce: nonce, status: .notFound)), line: line)
            XCTAssertEqual(handler.answer(.configHead(), from: "172.20.10.3", inputs), .answer(ConfigPage.page(state, tunnel: .notConnected, nonce: nonce, status: .notFound).forHead), line: line)
        }
    }

    /// A HEAD says what a download would be and adds nothing.
    func testAHeadForTheConfigAddsNothing() {
        let handler = ConfigPageHandler()
        XCTAssertEqual(handler.answer(.configHead(), from: "172.20.10.3", inputs()),
                       .answer(ConfigPage.config(config, fileName: WireGuardSetup.fileName(for: "")).forHead))
        XCTAssertEqual(WireGuardSetup.fileName(for: ""), "Ferry.conf")
        XCTAssertEqual(handler.answer(.configHead(), from: "172.20.10.3", inputs(onScreen: false)),
                       .answer(ConfigPage.page(.openFerry, tunnel: .notConnected, status: .notFound).forHead))
    }

    /// A browser or download manager that fetches the same link twice mustn't list a second device.
    func testTheSameLinkAgainRightAwayGetsTheSameConfig() {
        var handler = ConfigPageHandler()
        let saved = ConfigPage.config(config, fileName: "Ferry-Device.conf")
        handler.downloaded(saved, by: "172.20.10.3", nonce: "a1", host: "172.20.10.1", at: start)
        let soon = start.addingTimeInterval(ConfigPageHandler.repeatWithin - 1)
        XCTAssertEqual(handler.answer(.config(nonce: "a1"), from: "172.20.10.3", inputs(at: soon)), .answer(saved))
        XCTAssertEqual(handler.answer(.configHead(nonce: "a1"), from: "172.20.10.3", inputs(at: soon)), .answer(saved.forHead))
        // Not once the window has closed or Ferry left the screen: no key goes out then (#160).
        XCTAssertEqual(handler.answer(.config(nonce: "a1"), from: "172.20.10.3", inputs(letIn: false, at: start.addingTimeInterval(1))),
                       .answer(ConfigPage.page(.openAddDevice, tunnel: .notConnected, status: .notFound)))
        XCTAssertEqual(handler.answer(.config(nonce: "a1"), from: "172.20.10.3", inputs(onScreen: false, at: start.addingTimeInterval(1))),
                       .answer(ConfigPage.page(.openFerry, tunnel: .notConnected, status: .notFound)))
        XCTAssertEqual(handler.answer(.config(nonce: "a1"), from: "172.20.10.3", inputs(noReady: true, at: start.addingTimeInterval(1))),
                       .answer(ConfigPage.page(.noConfig, tunnel: .notConnected, status: .notFound)),
                       "nor when there is no ready device any more")
        // Another device, or a few seconds later, is a new download.
        XCTAssertLessThanOrEqual(ConfigPageHandler.repeatWithin, 5)
        XCTAssertEqual(handler.answer(.config(nonce: "a1"), from: "172.20.10.4", inputs(at: start.addingTimeInterval(1))),
                       .download(ready, host: "172.20.10.1", config: config))
        XCTAssertEqual(handler.answer(.config(nonce: "a1"), from: "172.20.10.3", inputs(at: start.addingTimeInterval(ConfigPageHandler.repeatWithin))),
                       .download(ready, host: "172.20.10.1", config: config))
        XCTAssertEqual(handler.answer(.config(nonce: "a1"), from: "172.20.10.3", inputs(at: start.addingTimeInterval(60))),
                       .download(ready, host: "172.20.10.1", config: config), "long after, the link in the history is a new download")
    }

    /// Devices behind one router, and every request through a tunnel, ask from one address. Only the
    /// link from the page the first one got repeats its download: another device's own link, or
    /// none, is a new download, and a HEAD doesn't say a download just happened.
    func testAnotherLinkFromTheSameAddressIsANewDownload() {
        var handler = ConfigPageHandler()
        handler.downloaded(ConfigPage.config(config, fileName: "Ferry-Device.conf"), by: "172.20.10.1", nonce: "a1", host: "172.20.10.1", at: start)
        let soon = inputs(at: start.addingTimeInterval(1))
        let head = ConfigPage.config(config, fileName: WireGuardSetup.fileName(for: "")).forHead
        for nonce in ["b2", nil, "a", "a1b", "A1"] { // another link, none, and near misses of the first one's
            XCTAssertEqual(handler.answer(.config(nonce: nonce), from: "172.20.10.1", soon), .download(ready, host: "172.20.10.1", config: config),
                           nonce ?? "none")
            XCTAssertEqual(handler.answer(.configHead(nonce: nonce), from: "172.20.10.1", soon), .answer(head), nonce ?? "none")
        }
    }

    /// A download without a link code is never repeated, even for the same request again.
    func testADownloadWithoutACodeIsntRepeated() {
        var handler = ConfigPageHandler()
        handler.downloaded(ConfigPage.config(config, fileName: "Ferry-Device.conf"), by: "172.20.10.3", nonce: nil, host: "172.20.10.1", at: start)
        XCTAssertEqual(handler.answer(.config(), from: "172.20.10.3", inputs(at: start.addingTimeInterval(1))),
                       .download(ready, host: "172.20.10.1", config: config))
        XCTAssertEqual(handler.answer(.configHead(), from: "172.20.10.3", inputs(at: start.addingTimeInterval(1))),
                       .answer(ConfigPage.config(config, fileName: WireGuardSetup.fileName(for: "")).forHead))
    }

    /// A repeat only while the config would point at the same place: once the hotspot address a new
    /// config points at changes, a download right after one pointing at the old address gets a new
    /// config pointing at the new one.
    func testARepeatPointsWhereADownloadWouldNow() {
        var handler = ConfigPageHandler()
        let saved = ConfigPage.config(config, fileName: "Ferry-Device.conf")
        handler.downloaded(saved, by: "2001:db8::3", nonce: "a1", host: "2001:db8::1", at: start)
        XCTAssertEqual(handler.answer(.config(nonce: "a1"), from: "2001:db8::3", inputs(host: "2001:db8::1", at: start.addingTimeInterval(1))), .answer(saved))
        XCTAssertEqual(handler.answer(.config(nonce: "a1"), from: "2001:db8::3", inputs(host: "172.20.10.1", at: start.addingTimeInterval(1))),
                       .download(ready, host: "172.20.10.1", config: config))
        XCTAssertEqual(handler.answer(.configHead(nonce: "a1"), from: "2001:db8::3", inputs(host: "172.20.10.1", at: start.addingTimeInterval(1))),
                       .answer(ConfigPage.config(config, fileName: WireGuardSetup.fileName(for: "")).forHead))
    }

    /// The hotspot going, a reset or a removal: that config mustn't be handed out again.
    func testAForgottenDownloadIsntRepeated() {
        var handler = ConfigPageHandler()
        handler.downloaded(ConfigPage.config(config, fileName: "Ferry-Device.conf"), by: "172.20.10.3", nonce: "a1", host: "172.20.10.1", at: start)
        handler.forget()
        XCTAssertEqual(handler.answer(.config(nonce: "a1"), from: "172.20.10.3", inputs(at: start.addingTimeInterval(1))),
                       .download(ready, host: "172.20.10.1", config: config))
    }

    func testRequestsItDoesntServe() {
        let handler = ConfigPageHandler()
        XCTAssertEqual(handler.answer(.notFound, from: "x", inputs()), .answer(ConfigPage.notFound))
        XCTAssertEqual(handler.answer(.notGet, from: "x", inputs()), .answer(ConfigPage.notGet))
        XCTAssertEqual(handler.answer(.malformed, from: "x", inputs()), .answer(ConfigPage.malformed))
        XCTAssertEqual(handler.answer(.configWithoutToken, from: "172.20.10.3", inputs()),
                       .answer(ConfigPage.page(.ready, tunnel: .notConnected, nonce: nonce, status: .notFound)),
                       "the page with a 404, never the config")
    }

    // MARK: A config that no longer works (#63)

    /// A device whose config no longer works can't send through its tunnel, so it opens the page
    /// from the address it knocks from. The page says so for a minute after its last knock, and
    /// only to that device: another one's tunnel may work.
    func testTheDeviceWhoseConfigNoLongerWorksIsToldSo() {
        let handler = ConfigPageHandler()
        let knock = StaleConfig(kind: .device, at: start, from: "172.20.10.3:51820")
        let cases: [(client: String, at: Date, said: ConfigPage.Stale?, line: UInt)] = [
            ("172.20.10.3", start, .thisDevice, #line),
            ("172.20.10.3", start.addingTimeInterval(StaleConfig.shownFor - 1), .thisDevice, #line),
            ("172.20.10.3", start.addingTimeInterval(StaleConfig.shownFor), nil, #line), // it stopped trying
            ("172.20.10.4", start, nil, #line),
        ]
        for c in cases {
            XCTAssertEqual(handler.answer(.page, from: c.client, inputs(stale: [knock], at: c.at)),
                           .answer(ConfigPage.page(.ready, stale: c.said, tunnel: .notConnected, nonce: nonce)), line: c.line)
        }
        XCTAssertEqual(handler.answer(.page, from: "172.20.10.3", inputs(stale: [StaleConfig(kind: .device, at: start)])),
                       .answer(ConfigPage.page(.ready, tunnel: .notConnected, nonce: nonce)), "a knock that says nowhere is no device's")
        let v6 = StaleConfig(kind: .device, at: start, from: "[2001:db8::5]:51820")
        XCTAssertEqual(handler.answer(.page, from: "2001:db8::5", inputs(stale: [v6])), .answer(ConfigPage.page(.ready, stale: .thisDevice, nonce: nonce)),
                       "a handshake's endpoint has brackets and a port, a page client doesn't")
        XCTAssertEqual(handler.answer(.page, from: "2001:db8:0:0::5", inputs(stale: [v6])), .answer(ConfigPage.page(.ready, stale: .thisDevice, nonce: nonce)),
                       "the same address written another way (#303)")
    }

    /// Two removed devices may keep trying at once, and each hears about its own config, whichever
    /// knocked last. A device that knocked hears about itself before old server keys anyone may have.
    func testEachDeviceIsToldAboutItsOwnConfig() {
        let handler = ConfigPageHandler()
        let three = StaleConfig(kind: .device, at: start, from: "172.20.10.3:51820")
        let four = StaleConfig(kind: .device, at: start.addingTimeInterval(5), from: "172.20.10.4:51820")
        let oldKeys = StaleConfig(kind: .server, at: start)
        let cases: [(client: String, stale: [StaleConfig], said: ConfigPage.Stale?, line: UInt)] = [
            ("172.20.10.3", [three, four], .thisDevice, #line),
            ("172.20.10.4", [three, four], .thisDevice, #line),
            ("172.20.10.5", [three, four], nil, #line),
            ("172.20.10.5", [three, oldKeys], .oldKeys, #line),
            ("172.20.10.3", [oldKeys, three], .thisDevice, #line),
        ]
        for c in cases {
            XCTAssertEqual(handler.answer(.page, from: c.client, inputs(stale: c.stale, at: start.addingTimeInterval(10))),
                           .answer(ConfigPage.page(.ready, stale: c.said, tunnel: .notConnected, nonce: nonce)), line: c.line)
        }
    }

    /// wireguard-go doesn't say where a config for old server keys knocks from, so each device that
    /// opens the page hears it may be the one. Not a request from where Ferry listens: that came
    /// through a tunnel that works, or from the iPhone itself.
    func testAConfigForOldKeysMayBeAnyDeviceButOneThatCameThroughFerry() {
        let handler = ConfigPageHandler()
        let knock = StaleConfig(kind: .server, at: start)
        let cases: [(client: String, at: Date, said: ConfigPage.Stale?, line: UInt)] = [
            ("172.20.10.3", start, .oldKeys, #line),
            ("2001:db8::5", start, .oldKeys, #line),
            ("172.20.10.3", start.addingTimeInterval(StaleConfig.shownFor), nil, #line),
            ("172.20.10.1", start, nil, #line),
            ("2001:db8::1", start, nil, #line),
        ]
        for c in cases {
            XCTAssertEqual(handler.answer(.page, from: c.client, inputs(stale: [knock], at: c.at)),
                           .answer(ConfigPage.page(.ready, stale: c.said, tunnel: ["172.20.10.1", "2001:db8::1"].contains(c.client) ? .connected : .notConnected, nonce: nonce)), line: c.line)
        }
    }

    /// Whether this device's tunnel works (#63). A request from where Ferry listens came through
    /// Ferry: a tunnel that routes the page's address through it. WireGuard on Apple devices and
    /// wg-quick send it around the tunnel, so those ask from where a device whose tunnel is live
    /// connects from. Anything else on the hotspot isn't connected.
    func testThePageSaysWhetherThisDeviceIsConnected() {
        let handler = ConfigPageHandler()
        let cases: [(client: String, live: [String], said: ConfigPage.Tunnel?, line: UInt)] = [
            ("172.20.10.1", [], .connected, #line),
            ("2001:db8::1", [], .connected, #line),
            ("172.20.10.3", ["172.20.10.3"], .connected, #line),
            ("2001:db8::5", ["2001:db8::5"], .connected, #line),
            ("2001:db8:0:0::5", ["2001:db8::5"], .connected, #line), // the same address, written another way
            ("2001:db8:0::1", [], .connected, #line),
            ("172.20.10.3", ["172.20.10.4"], .notConnected, #line),
            ("172.20.10.3", [], .notConnected, #line),
            ("not an address", [], nil, #line),
        ]
        for c in cases {
            XCTAssertEqual(handler.answer(.page, from: c.client, inputs(live: c.live)),
                           .answer(ConfigPage.page(.ready, tunnel: c.said, nonce: nonce)), line: c.line)
        }
    }

    /// The device has to hear it whatever else the page says, and a download link it can't use
    /// says it too.
    func testTheLineComesWithEveryPage() {
        let handler = ConfigPageHandler()
        let knock = StaleConfig(kind: .device, at: start, from: "172.20.10.3:51820")
        XCTAssertEqual(handler.answer(.page, from: "172.20.10.3", inputs(onScreen: false, stale: [knock])),
                       .answer(ConfigPage.page(.openFerry, stale: .thisDevice)))
        XCTAssertEqual(handler.answer(.pageHead, from: "172.20.10.3", inputs(letIn: false, stale: [knock])),
                       .answer(ConfigPage.page(.openAddDevice, stale: .thisDevice).forHead))
        XCTAssertEqual(handler.answer(.config(), from: "172.20.10.3", inputs(noReady: true, stale: [knock])),
                       .answer(ConfigPage.page(.noConfig, stale: .thisDevice, status: .notFound)))
        XCTAssertEqual(handler.answer(.config(), from: "172.20.10.3", inputs(stale: [knock])),
                       .download(ready, host: "172.20.10.1", config: config), "a new config is what it needs")
    }

    /// A page that fails every round is logged once, and again after it listened in between.
    func testAFailureIsLoggedOnceUntilThePageListensAgain() {
        var handler = ConfigPageHandler()
        XCTAssertEqual(handler.failed("address in use"), "config page: address in use")
        XCTAssertNil(handler.failed("address in use"))
        XCTAssertEqual(handler.failed("no route"), "config page: no route")
        handler.listening()
        XCTAssertEqual(handler.failed("no route"), "config page: no route")
    }
}

/// When the code behind Add a device works, by the clock: while the sheet is on screen, and for 10
/// minutes after it closes or Ferry leaves the screen with it open.
final class AddWindowTests: XCTestCase {
    private let start = Date(timeIntervalSince1970: 1_800_000_000)
    private func minutes(_ m: Double) -> Date { start.addingTimeInterval(m * 60) }

    func testItStartsClosed() {
        XCTAssertFalse(AddWindow().isOpen(now: start, sceneActive: true), "a relaunch never brings an old code back")
        XCTAssertNil(AddWindow().ends)
    }

    func testOpenWhileTheSheetIsOnScreen() {
        var window = AddWindow()
        window.sheetOpened()
        XCTAssertTrue(window.isOpen(now: start, sceneActive: true))
        XCTAssertTrue(window.isOpen(now: minutes(60), sceneActive: true), "however long it stays open")
        XCTAssertFalse(window.isOpen(now: start, sceneActive: false), "the sheet alone doesn't hold it open off screen")
    }

    func testTenMinutesAfterTheSheetCloses() {
        var window = AddWindow()
        window.sheetOpened()
        window.sheetClosed(now: start, sceneActive: true)
        XCTAssertTrue(window.isOpen(now: minutes(9.9), sceneActive: true))
        XCTAssertFalse(window.isOpen(now: minutes(10), sceneActive: true))
        XCTAssertEqual(AddWindow.afterClose, 600)
        XCTAssertEqual(window.ends, minutes(10))
    }

    /// The sheet stays up while Ferry is in the background, but the person may be gone: the 10
    /// minutes run from leaving the screen.
    func testTenMinutesAfterLeavingTheScreenWithTheSheetOpen() {
        var window = AddWindow()
        window.sheetOpened()
        window.leftScreen(now: start)
        XCTAssertTrue(window.isOpen(now: minutes(9.9), sceneActive: false))
        XCTAssertFalse(window.isOpen(now: minutes(10), sceneActive: false))
        // Back on screen with the sheet still up, it's open again.
        XCTAssertTrue(window.isOpen(now: minutes(30), sceneActive: true))
    }

    /// Closing the sheet off screen doesn't start the 10 minutes again: they run from leaving.
    func testClosingOffScreenKeepsTheTimeFromLeaving() {
        var window = AddWindow()
        window.sheetOpened()
        window.leftScreen(now: start)
        window.sheetClosed(now: minutes(5), sceneActive: false)
        XCTAssertFalse(window.isOpen(now: minutes(10), sceneActive: false))
    }

    func testLeavingTheScreenWithoutTheSheetChangesNothing() {
        var window = AddWindow()
        window.leftScreen(now: start)
        XCTAssertFalse(window.isOpen(now: start, sceneActive: false))
        XCTAssertNil(window.ends)
    }
}

/// The shared config holds a private key, so no copy stays behind (#183).
final class ConfigFileTests: XCTestCase {
    private var folder: URL!
    private var before: URL!

    override func setUpWithError() throws {
        before = ConfigFile.directory
        folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        ConfigFile.directory = folder
    }

    override func tearDownWithError() throws {
        ConfigFile.directory = before
        try? FileManager.default.removeItem(at: folder)
    }

    private func files() throws -> [String] {
        try FileManager.default.contentsOfDirectory(atPath: folder.path).sorted()
    }

    func testRemovingLeavesNoConfigButOtherFilesStay() throws {
        let url = try XCTUnwrap(ConfigFile.write("[Interface]\n", named: ""))
        XCTAssertEqual(url.lastPathComponent, "Ferry.conf")
        try Data("old".utf8).write(to: folder.appendingPathComponent("Ferry-Device-2.conf")) // left by a crash
        try Data("x".utf8).write(to: folder.appendingPathComponent("other.txt"))
        try Data("x".utf8).write(to: folder.appendingPathComponent("Ferry.txt")) // Ferry's name, not a config
        try Data("x".utf8).write(to: folder.appendingPathComponent("Tether.conf")) // not Ferry's file
        ConfigFile.removeAll()
        XCTAssertEqual(try files(), ["Ferry.txt", "Tether.conf", "other.txt"])
    }

    /// #426: the file holds a private key, so it's written with complete protection, like the backup.
    func testTheFileIsWrittenWithCompleteProtection() throws {
        #if os(iOS)
        XCTAssertTrue(ConfigFile.writing.contains(.completeFileProtection))
        #endif
        XCTAssertTrue(ConfigFile.writing.contains(.atomic))
        let url = try XCTUnwrap(ConfigFile.write("[Interface]\nPrivateKey = x\n", named: "iPad"))
        XCTAssertEqual(url.lastPathComponent, "Ferry-iPad.conf")
        XCTAssertEqual(try String(contentsOf: url, encoding: .utf8), "[Interface]\nPrivateKey = x\n")
    }
}
