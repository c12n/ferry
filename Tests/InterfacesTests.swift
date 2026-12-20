import XCTest
@testable import TetherCore

final class InterfacesTests: XCTestCase {
    private let bridge4 = "bridge100: 172.20.10.1"
    private let bridge6 = "bridge100: 2600:1000:2000:3000::1"
    private let bridge6b = "bridge100: 2600:1000:2000:3000::2"

    func testAnIPv4CarrierUsesTheHotspotAddress() {
        let lines = ["pdp_ip0: 10.0.0.2", "pdp_ip0: 2600:1000::2", bridge4, bridge6]
        XCTAssertEqual(Interfaces.hotspotAddress(in: lines), "172.20.10.1")
        XCTAssertFalse(Interfaces.carrierIPv6Only(in: lines))
    }

    func testAnIPv6OnlyCarrierUsesTheBridgeIPv6Address() {
        let lines = ["pdp_ip0: 2600:1000::2", bridge4, bridge6]
        XCTAssertEqual(Interfaces.hotspotAddress(in: lines), "2600:1000:2000:3000::1")
        XCTAssertTrue(Interfaces.carrierIPv6Only(in: lines))
        XCTAssertEqual(Interfaces.hosts(for: "2600:1000:2000:3000::1"),
                       ["172.20.10.1", "2600:1000:2000:3000::1"],
                       "172.20.10.1 stays listened on for a device that takes IPv4")
    }

    func testACLATAddressIsNotCarrierIPv4() {
        let lines = ["pdp_ip0: 192.0.0.4", "pdp_ip0: 2600:1000::2", bridge4, bridge6]
        XCTAssertTrue(Interfaces.carrierIPv6Only(in: lines))
        XCTAssertEqual(Interfaces.hotspotAddress(in: lines), "2600:1000:2000:3000::1")
    }

    func testNoCellularIsNotIPv6Only() {
        XCTAssertFalse(Interfaces.carrierIPv6Only(in: [bridge4, bridge6]))
        XCTAssertEqual(Interfaces.hotspotAddress(in: [bridge4, bridge6]), "2600:1000:2000:3000::1",
                       "with no carrier IPv4 read, the bridge IPv6 address is still the reachable one")
    }

    func testTheKeptIPv6AddressWinsWhileTheBridgeHasIt() {
        let lines = ["pdp_ip0: 2600:1000::2", bridge4, bridge6, bridge6b]
        XCTAssertEqual(Interfaces.hotspotAddress(in: lines, keeping: "2600:1000:2000:3000::2"),
                       "2600:1000:2000:3000::2")
        XCTAssertEqual(Interfaces.hotspotAddress(in: lines, keeping: "2600:9999::9"),
                       "2600:1000:2000:3000::1", "a kept address the bridge lost is dropped")
    }

    func testLinkLocalAndOtherBridgesAreIgnored() {
        let lines = ["pdp_ip0: 2600:1000::2", bridge4, "bridge100: fe80::1%bridge100",
                     "bridge101: 2600:1000:2000:3000::9"]
        XCTAssertEqual(Interfaces.hotspotAddress(in: lines), "172.20.10.1",
                       "no usable IPv6 on the hotspot bridge falls back to IPv4")
        XCTAssertNil(Interfaces.hotspotAddress(in: ["en0: 192.168.1.2"]))
    }

    func testTheKeeperPersistsTheIPv6Address() {
        let suite = "ferry.interfaces.tests.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }
        var lines = ["pdp_ip0: 2600:1000::2", bridge4, bridge6, bridge6b]
        let keeper = HotspotAddressKeeper(defaults: defaults, interfaces: { lines })
        XCTAssertFalse(keeper.hadIPv6())
        XCTAssertEqual(keeper.address(), "2600:1000:2000:3000::1")
        XCTAssertTrue(keeper.hadIPv6())
        lines = ["pdp_ip0: 2600:1000::2", bridge4, bridge6b, bridge6]
        XCTAssertEqual(keeper.address(), "2600:1000:2000:3000::1",
                       "the kept address wins over list order on the next launch")
    }

    func testHostReachedFromAnEndpoint() {
        let v6 = "2600:1000:2000:3000::1"
        XCTAssertEqual(Interfaces.host(reachedFrom: "172.20.10.2:51820", boundHost: v6), "172.20.10.1")
        XCTAssertEqual(Interfaces.host(reachedFrom: "[2600:1000:2000:3000::5]:51820", boundHost: v6), v6)
        XCTAssertEqual(Interfaces.host(reachedFrom: "172.20.10.2:51820", boundHost: "172.20.10.1"), "172.20.10.1")
        XCTAssertNil(Interfaces.host(reachedFrom: "[2600:1000::5]:51820", boundHost: "172.20.10.1"))
        XCTAssertNil(Interfaces.host(reachedFrom: nil, boundHost: v6))
        XCTAssertNil(Interfaces.host(reachedFrom: "172.20.10.2:51820", boundHost: nil))
    }

    func testAConfigEndpointBracketsIPv6() {
        XCTAssertEqual(Hotspot.withPort("172.20.10.1", 51820), "172.20.10.1:51820")
        XCTAssertEqual(Hotspot.withPort("2600:1000::1", 51820), "[2600:1000::1]:51820")
        var setup = WireGuardSetup.new()
        let peer = setup.addPeer(name: "Mac")!
        XCTAssertTrue(setup.clientConfig(for: peer, host: "2600:1000::1")
            .contains("Endpoint = [2600:1000::1]:51820"))
        XCTAssertTrue(setup.clientConfig(for: peer).contains("Endpoint = 172.20.10.1:51820"))
    }

    func testClaimingKeepsWhereTheConfigPoints() throws {
        var setup = WireGuardSetup.new()
        setup.prepareReady()
        let ready = try XCTUnwrap(setup.ready)
        XCTAssertTrue(setup.claimReady(address: ready.address, host: "2600:1000::1"))
        XCTAssertEqual(setup.peers[0].host, "2600:1000::1")
        setup.pointPeers([ready.address], at: "172.20.10.1")
        XCTAssertEqual(setup.peers[0].host, "172.20.10.1")
    }

    func testAnOldSavedDeviceWithoutAHostStillLoads() throws {
        var setup = WireGuardSetup.new()
        _ = setup.addPeer(name: "iPad")
        let data = try JSONEncoder().encode(setup)
        var text = try XCTUnwrap(String(data: data, encoding: .utf8))
        text = text.replacingOccurrences(of: ",\"host\":\"172.20.10.1\"", with: "")
        let loaded = try JSONDecoder().decode(WireGuardSetup.self, from: Data(text.utf8))
        XCTAssertEqual(loaded.peers.count, 1)
        XCTAssertNil(loaded.peers[0].host)
    }
}

final class LogRedactionTests: XCTestCase {
    func testKeysComeOut() {
        let key = Data(repeating: 7, count: 32).base64EncodedString()
        XCTAssertEqual(LogRedaction.redact("peer \(key) connected"), "peer [key] connected")
        let hex = String(repeating: "ab", count: 32)
        XCTAssertEqual(LogRedaction.redact("key \(hex)"), "key [key]")
    }

    func testPublicAddressesAreShortenedAndPrivateOnesStay() {
        XCTAssertEqual(LogRedaction.redact("dial 93.184.216.34:443"), "dial 93.184.…:443")
        XCTAssertEqual(LogRedaction.redact("on 172.20.10.1:51820"), "on 172.20.10.1:51820")
        XCTAssertEqual(LogRedaction.redact("device 10.7.0.2"), "device 10.7.0.2")
        let v6 = LogRedaction.redact("listening on 2600:1000:2000:3000:4000:5000:6000:7000")
        XCTAssertTrue(v6.contains("2600:1000:…"), v6)
        XCTAssertFalse(v6.contains("7000"), v6)
    }

    func testLinesAreFlattenedAndCapped() {
        let redacted = LogRedaction.redact("one\ntwo\rthree")
        XCTAssertFalse(redacted.contains("\n"))
        XCTAssertLessThanOrEqual(LogRedaction.redact(String(repeating: "x", count: 900)).count, 500)
    }
}
