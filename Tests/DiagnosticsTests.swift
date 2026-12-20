import XCTest
@testable import TetherCore

final class DiagnosticsTests: XCTestCase {
    func testRowsFollowTheTraffic() {
        var d = ServerDiagnostics()
        d.listening = ["172.20.10.1:51820"]
        d.udpIn = 12
        d.udpFrom = "172.20.10.2:51820"
        d.rejected = 3
        d.packetsIn = 40
        d.disallowed = 2
        d.tcpTried = 5
        d.tcpFailed = 1
        d.proxyListening = ["172.20.10.1:8118"]
        d.proxyOpen = 2
        d.proxyRefused = 4
        let sections = Diagnostics.sections(d, sharing: true)
        XCTAssertEqual(sections.map(\.id), ["port", "tunnel", "proxy", "out"])
        XCTAssertEqual(sections[0].rows.first { $0.id == "listening" }?.value, "172.20.10.1:51820")
        XCTAssertEqual(sections[0].rows.first { $0.id == "udpIn" }?.value, "12")
        XCTAssertEqual(sections[1].rows.first { $0.id == "disallowed" }?.value, "2")
        XCTAssertEqual(sections[2].rows.first { $0.id == "proxyListening" }?.value, "172.20.10.1:8118")
        XCTAssertEqual(sections[2].rows.first { $0.id == "proxyRefused" }?.value, "4")
        XCTAssertEqual(sections[3].rows.first { $0.id == "tcpFailed" }?.value, "1")
        XCTAssertEqual(sections[3].rows.first { $0.id == "nat64" }?.value, "Not needed yet")
        XCTAssertFalse(sections[0].footer.isEmpty)
    }

    func testNotSharingSaysSoAndDropsTheZeroFooters() {
        let sections = Diagnostics.sections(ServerDiagnostics(), sharing: false)
        XCTAssertTrue(sections[0].footer.contains("isn't sharing"))
        XCTAssertEqual(sections[1].footer, "")
        XCTAssertEqual(sections[2].footer, "")
        XCTAssertEqual(sections[3].footer, "")
        XCTAssertEqual(sections[0].rows.first { $0.id == "listening" }?.value, "Not listening")
    }

    func testCopyAllListsEveryRowAndRedacts() {
        var d = ServerDiagnostics()
        d.listening = ["[2600:1000:2000:3000:4000:5000:6000:7000]:51820"]
        d.lastError = "dial tcp 93.184.216.34:443: connect: no route to host"
        let text = Diagnostics.forCopy(Diagnostics.all(Diagnostics.sections(d, sharing: true),
                                                       header: "Ferry diagnostics"))
        XCTAssertTrue(text.hasPrefix("Ferry diagnostics\n\nWireGuard port\nListening on: "))
        XCTAssertTrue(text.contains("TCP connections tried: 0"))
        XCTAssertFalse(text.contains("2000:3000"), "the iPhone's own IPv6 is shortened like the log's")
        XCTAssertFalse(text.contains("93.184.216.34"), "where a device's traffic went stays off it too")
    }

    func testCountersDecodeFromTheServerReply() throws {
        let json = #"{"listening":["172.20.10.1:51820"],"udpIn":7,"udpFrom":"","rejected":1,"replyFailed":0,"replyError":"","packetsIn":9,"disallowed":0,"tcpTried":2,"tcpFailed":0,"udpFailed":0,"nat64":"","lastError":""}"#
        let d = try JSONDecoder().decode(ServerDiagnostics.self, from: Data(json.utf8))
        XCTAssertEqual(d.udpIn, 7)
        XCTAssertEqual(d.packetsIn, 9)
        XCTAssertNil(d.proxyOpen, "a reply from before the proxy still decodes")
        let withProxy = #"{"listening":[],"udpIn":0,"udpFrom":"","rejected":0,"replyFailed":0,"replyError":"","packetsIn":0,"disallowed":0,"tcpTried":0,"tcpFailed":0,"udpFailed":0,"nat64":"","lastError":"","proxyListening":["172.20.10.1:8118"],"proxyOpen":3,"proxyRefused":2,"proxyCantListen":false}"#
        let p = try JSONDecoder().decode(ServerDiagnostics.self, from: Data(withProxy.utf8))
        XCTAssertEqual(p.proxyListening, ["172.20.10.1:8118"])
        XCTAssertEqual(p.proxyOpen, 3)
    }
}
