package main

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/waiter"
)

// Phase 1 (engine robustness) tests: the IPv6-only carrier line, NAT64, ping answers, the
// multi-host bind, re-listening, reopening after iOS closed the socket, and the router and
// policy interactions the port had to keep.

func TestParseHosts(t *testing.T) {
	hosts, err := parseHosts("172.20.10.1,2600:1000::1")
	if err != nil || len(hosts) != 2 || hosts[0].String() != "172.20.10.1" || !hosts[1].Is6() {
		t.Fatalf("hosts %v, %v", hosts, err)
	}
	for _, bad := range []string{"", "nonsense", "172.20.10.1,also bad", "[::1]:51820"} {
		if _, err := parseHosts(bad); err == nil {
			t.Fatalf("parseHosts(%q) should fail", bad)
		}
	}
}

func TestTheBindTakesOneSocketPerFamily(t *testing.T) {
	if _, _, err := (&hostBind{}).Open(0); err == nil {
		t.Fatal("no hosts should fail")
	}
	two := &hostBind{hosts: []netip.Addr{loopback, netip.MustParseAddr("127.0.0.2")}}
	if _, _, err := two.Open(0); err == nil {
		t.Fatal("two IPv4 hosts should fail")
	}
	b := &hostBind{hosts: []netip.Addr{loopback, netip.MustParseAddr("::1")}}
	receivers, port, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if len(receivers) != 2 || port == 0 {
		t.Fatalf("%d receivers on port %d, want two sockets on one port", len(receivers), port)
	}
	if _, _, err := b.Open(0); err == nil {
		t.Fatal("opening twice should fail")
	}
}

// A taken port is an error, never a random one: the devices' configs name 51820.
func TestATakenPortFailsTheStart(t *testing.T) {
	held, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	port := held.LocalAddr().(*net.UDPAddr).Port
	sPriv, _ := keyPair(t)
	s, err := Start([]netip.Addr{loopback}, port, sPriv)
	if err == nil {
		s.Close()
		t.Fatal("starting on a taken port should fail")
	}
	if !strings.Contains(err.Error(), "address already in use") {
		t.Fatalf("error %v, want address already in use", err)
	}
}

// Listening on the IPv6 address too keeps the session, and a failed re-listen keeps the old
// addresses working.
func TestListenOnAddsAnAddressAndKeepsTheSession(t *testing.T) {
	s, c := setup(t)
	if _, err := fetch(t, c, tcpServer(t, 100)); err != nil {
		t.Fatal(err)
	}
	if err := s.ListenOn([]netip.Addr{loopback, netip.MustParseAddr("::1")}); err != nil {
		t.Fatal(err)
	}
	if _, err := fetch(t, c, tcpServer(t, 100)); err != nil {
		t.Fatalf("after listening on ::1 too: %v", err)
	}
	if err := s.ListenOn([]netip.Addr{netip.MustParseAddr("192.0.2.1")}); err == nil {
		t.Fatal("listening on an address the iPhone doesn't have should fail")
	}
	if _, err := fetch(t, c, tcpServer(t, 100)); err != nil {
		t.Fatalf("after a failed re-listen the old addresses should still work: %v", err)
	}
	if err := s.ListenOn(nil); err == nil {
		t.Fatal("no addresses should fail")
	}
}

// iOS closes a suspended app's sockets during a phone call. The refresher listens again on the
// same port, and the device's session carries on.
func TestReopenAfterIOSClosedTheSocket(t *testing.T) {
	s, c := setup(t)
	if _, err := fetch(t, c, tcpServer(t, 100)); err != nil {
		t.Fatal(err)
	}
	s.bind.mu.Lock()
	conn := s.bind.v4
	s.bind.mu.Unlock()
	conn.Close() // as iOS closing it looks: reads fail, the socket is dead
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := fetch(t, c, tcpServer(t, 100)); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the server never listened again after its socket was closed")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestNAT64PrefixFromTheAnswer(t *testing.T) {
	p, ok := nat64In([]netip.Addr{netip.MustParseAddr("2600:1000::c000:aa")})
	if !ok || p.String() != "2600:1000::/96" {
		t.Fatalf("prefix %v %v", p, ok)
	}
	if _, ok := nat64In([]netip.Addr{netip.MustParseAddr("::ffff:192.0.0.170")}); ok {
		t.Fatal("an IPv4-mapped answer is no NAT64")
	}
	if _, ok := nat64In([]netip.Addr{netip.MustParseAddr("2600:1000::1")}); ok {
		t.Fatal("an answer without the well-known addresses has no prefix")
	}
}

func TestNAT64TranslationAndNoRoute(t *testing.T) {
	s := &Server{now: time.Now}
	s.nat64.lookup = func(context.Context) (netip.Prefix, error) {
		return netip.MustParsePrefix("64:ff9b::/96"), nil
	}
	via, ok := s.viaNAT64(context.Background(), netip.MustParseAddrPort("1.2.3.4:443"))
	if !ok || via.String() != "[64:ff9b::102:304]:443" {
		t.Fatalf("via %v %v", via, ok)
	}
	if back := s.fromNAT64(via); back.String() != "1.2.3.4:443" {
		t.Fatalf("back %v", back)
	}
	if _, ok := s.viaNAT64(context.Background(), netip.MustParseAddrPort("[2600:1000::1]:443")); ok {
		t.Fatal("an IPv6 destination needs no NAT64")
	}
	if !noRoute(fmt.Errorf("dial: %w", syscall.ENETUNREACH)) || !noRoute(syscall.EHOSTUNREACH) ||
		!noRoute(syscall.ENETDOWN) || noRoute(syscall.ECONNREFUSED) {
		t.Fatal("noRoute misreads the errors")
	}
}

// With no IPv4 route, a TCP connection goes through the carrier's NAT64 instead.
func TestTCPThroughNAT64WhenThereIsNoIPv4Route(t *testing.T) {
	s, c := setup(t)
	s.nat64.lookup = func(context.Context) (netip.Prefix, error) {
		return netip.MustParsePrefix("64:ff9b::/96"), nil
	}
	s.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, _ := net.SplitHostPort(address)
		if !strings.HasPrefix(host, "64:ff9b:") {
			return nil, fmt.Errorf("dial %s: %w", address, syscall.ENETUNREACH)
		}
		d := net.Dialer{Timeout: 5 * time.Second}
		return d.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
	}
	if n, err := fetch(t, c, tcpServer(t, 1000)); err != nil || n != 1000 {
		t.Fatalf("through the NAT64: %d bytes, %v", n, err)
	}
}

// With no IPv4 route, a UDP flow goes through the NAT64 and its replies come back as the IPv4
// address the device asked for.
func TestUDPThroughNAT64WhenThereIsNoIPv4Route(t *testing.T) {
	s, c := setup(t)
	s.nat64.lookup = func(context.Context) (netip.Prefix, error) {
		return netip.MustParsePrefix("64:ff9b::/96"), nil
	}
	s.sendTo = func(conn *net.UDPConn, payload []byte, to netip.AddrPort) error {
		if to.Addr().Is4() {
			return fmt.Errorf("send: %w", syscall.ENETUNREACH)
		}
		_, err := conn.WriteToUDPAddrPort(payload, netip.AddrPortFrom(loopback, to.Port()))
		return err
	}
	conn, err := c.net.Dial("udp", udpEcho(t))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	conn.Write([]byte("through nat64"))
	buf := make([]byte, 100)
	n, err := conn.Read(buf)
	if err != nil || string(buf[:n]) != "through nat64" {
		t.Fatalf("echo through the NAT64: %q %v", buf[:n], err)
	}
}

// pingFrom sends one echo request from the device and returns the reply. It registers for the
// reply before sending, so a reply that lands at once is still read.
func pingFrom(c *client, dst string, seq int, data []byte, wait time.Duration) (*icmp.Echo, error) {
	pc, err := c.net.DialPingAddr(netip.Addr{}, netip.MustParseAddr(dst))
	if err != nil {
		return nil, err
	}
	defer pc.Close()
	b, err := (&icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: 1, Seq: seq, Data: data}}).Marshal(nil)
	if err != nil {
		return nil, err
	}
	v := reflect.ValueOf(pc).Elem()
	ep := reflect.NewAt(v.FieldByName("ep").Type(), unsafe.Pointer(v.FieldByName("ep").UnsafeAddr())).Elem().Interface().(tcpip.Endpoint)
	wq := reflect.NewAt(v.FieldByName("wq").Type(), unsafe.Pointer(v.FieldByName("wq").UnsafeAddr())).Interface().(*waiter.Queue)
	e, replied := waiter.NewChannelEntry(waiter.EventIn)
	wq.EventRegister(&e)
	defer wq.EventUnregister(&e)
	if _, err := pc.Write(b); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	deadline := time.After(wait)
	var n int
	for {
		w := tcpip.SliceWriter(buf)
		res, rerr := ep.Read(&w, tcpip.ReadOptions{})
		if rerr == nil {
			n = res.Count
			break
		}
		if _, empty := rerr.(*tcpip.ErrWouldBlock); !empty {
			return nil, fmt.Errorf("ping read: %s", rerr)
		}
		select {
		case <-replied:
		case <-deadline:
			return nil, os.ErrDeadlineExceeded
		}
	}
	m, err := icmp.ParseMessage(1, buf[:n])
	if err != nil {
		return nil, err
	}
	echo, ok := m.Body.(*icmp.Echo)
	if m.Type != ipv4.ICMPTypeEchoReply || !ok {
		return nil, fmt.Errorf("got %v, not an echo reply", m.Type)
	}
	return echo, nil
}

func TestPingGoesThroughTheTunnelAndCounts(t *testing.T) {
	s, c := setup(t)
	for seq := range 3 {
		data := []byte(fmt.Sprintf("ping %d", seq))
		echo, err := pingFrom(c, remote, seq, data, 5*time.Second)
		if err != nil {
			t.Fatalf("ping %d: %v", seq, err)
		}
		if echo.Seq != seq || !bytes.Equal(echo.Data, data) {
			t.Fatalf("ping %d came back as seq %d %q", seq, echo.Seq, echo.Data)
		}
	}
	if st := s.Stats(); st.Up != 18 || st.Down != 18 {
		t.Fatalf("counted up %d down %d, want 18 each", st.Up, st.Down)
	}
}

// The server answers a ping to its own tunnel address, which routers ping to check the tunnel
// is up. A paused device gets no answer, like any other traffic of its. Nothing leaves the
// iPhone, so nothing counts as data.
func TestTheServerAnswersAPingToItsOwnAddress(t *testing.T) {
	s, c := setup(t)
	data := []byte("are you there")
	echo, err := pingFrom(c, "10.7.0.1", 4, data, 5*time.Second)
	if err != nil || echo.Seq != 4 || !bytes.Equal(echo.Data, data) {
		t.Fatalf("ping to the server: %v %v", echo, err)
	}
	big := bytes.Repeat([]byte("big"), 1000)
	if echo, err := pingFrom(c, "10.7.0.1", 9, big, 5*time.Second); err != nil || !bytes.Equal(echo.Data, big) {
		t.Fatalf("big ping to the server: %v", err)
	}
	if st := s.Stats(); st.Up != 0 || st.Down != 0 {
		t.Fatalf("counted up %d down %d, want nothing", st.Up, st.Down)
	}
	addr := netip.MustParseAddr("10.7.0.2")
	if err := s.SetPolicies([]PeerPolicy{{Address: addr, Blocked: true}}); err != nil {
		t.Fatal(err)
	}
	if echo, err := pingFrom(c, "10.7.0.1", 5, []byte("x"), 500*time.Millisecond); err == nil {
		t.Fatalf("a blocked device got a reply %v", echo)
	}
	if err := s.SetPolicies([]PeerPolicy{{Address: addr, NoForward: true}}); err != nil {
		t.Fatal(err)
	}
	if echo, err := pingFrom(c, "10.7.0.1", 6, []byte("x"), 500*time.Millisecond); err == nil {
		t.Fatalf("a device waiting for approval got a reply %v", echo)
	}
}

// An echo request over maxEcho is dropped; one of exactly maxEcho is answered.
func TestAnEchoRequestOverMaxEchoIsDropped(t *testing.T) {
	_, c := setup(t)
	data := make([]byte, maxEcho-header.ICMPv4MinimumSize)
	if _, err := pingFrom(c, "10.7.0.1", 0, data, 5*time.Second); err != nil {
		t.Fatalf("a ping of exactly %d bytes got no reply: %v", maxEcho, err)
	}
	if echo, err := pingFrom(c, "10.7.0.1", 1, append(data, 0), 500*time.Millisecond); err == nil {
		t.Fatalf("a ping of %d bytes got a reply, seq %d", maxEcho+1, echo.Seq)
	}
}

// iOS closes the ping socket during a call too. It is opened again, so pings work after it.
func TestPingWorksAfterIOSClosedItsSocket(t *testing.T) {
	s, c := setup(t)
	if _, err := pingFrom(c, remote, 0, []byte("before"), 5*time.Second); err != nil {
		t.Fatal(err)
	}
	s.pings.conn.Load().Close()
	var err error
	for seq := 1; seq <= 5; seq++ { // the first one may go out on the closed socket
		if _, err = pingFrom(c, remote, seq, []byte("after"), 2*time.Second); err == nil {
			return
		}
	}
	t.Fatal("no reply after the ping socket was closed:", err)
}

// The iPhone's own addresses and the hotspot's IPv6 subnet are out of the devices' reach;
// other private addresses (a Tailscale node sharing the carrier's range, say) stay reachable.
func TestLeavesRefusesOwnAddressesAndTheHotspotIPv6Subnet(t *testing.T) {
	s, _ := setup(t)
	own := netip.MustParseAddr("100.64.1.2")
	hotspot6 := netip.MustParsePrefix("2600:1000:2000:3000::/64")
	s.local.Store(&map[netip.Addr]struct{}{own: {}})
	s.hotspot6.Store(&hotspot6)
	for _, dst := range []string{"100.64.1.2", "2600:1000:2000:3000::5", "172.20.10.2", "10.7.0.9", "127.0.0.1"} {
		if s.leaves(netip.MustParseAddr(dst)) {
			t.Fatalf("%s should not leave the iPhone", dst)
		}
	}
	for _, dst := range []string{"100.64.1.3", "192.168.1.10", "2600:1000:2000:3001::5", "1.1.1.1"} {
		if !s.leaves(netip.MustParseAddr(dst)) {
			t.Fatalf("%s should stay reachable", dst)
		}
	}
	if p, ok := hotspotNet6([]net.Addr{&net.IPNet{
		IP: net.ParseIP("2600:1000:2000:3000::1"), Mask: net.CIDRMask(64, 128),
	}}, netip.MustParseAddr("2600:1000:2000:3000::1")); !ok || p.String() != "2600:1000:2000:3000::/64" {
		t.Fatalf("hotspotNet6 %v %v", p, ok)
	}
	if _, ok := hotspotNet6([]net.Addr{&net.IPNet{
		IP: net.ParseIP("2600:1000::1"), Mask: net.CIDRMask(48, 128),
	}}, netip.MustParseAddr("2600:1000::1")); ok {
		t.Fatal("a wider than /64 network is not one link's")
	}
}

// A paused router gives up the role, so another router can take over, and only an IPv4 packet
// sent for others makes a router: an IPv6 one doesn't.
func TestAPausedRouterGivesUpTheRole(t *testing.T) {
	s, c := setupRouter(t, netip.MustParseAddr("192.168.50.10"))
	if _, err := fetch(t, c, tcpServer(t, 100)); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	router := s.router
	s.mu.Unlock()
	if router != netip.MustParseAddr("10.7.0.2") {
		t.Fatalf("router %v, want the device that sent for its client", router)
	}
	if err := s.SetPolicies([]PeerPolicy{{Address: router, Blocked: true}}); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	router = s.router
	s.mu.Unlock()
	if router.IsValid() {
		t.Fatalf("router %v after it was blocked, want none", router)
	}
	// A stopped device can't take the role back from a log line either.
	s.mu.Lock()
	name := ""
	for n := range s.names {
		name = n
	}
	s.mu.Unlock()
	s.noticeRouter("IPv4 packet with disallowed source address from %s", name)
	s.mu.Lock()
	candidate := s.candidate
	s.mu.Unlock()
	if candidate.IsValid() {
		t.Fatalf("candidate %v, want none while blocked", candidate)
	}
	if err := s.SetPolicies([]PeerPolicy{{Address: router}}); err != nil {
		t.Fatal(err)
	}
	s.noticeRouter("IPv6 packet with disallowed source address from %s", name)
	s.mu.Lock()
	candidate = s.candidate
	s.mu.Unlock()
	if candidate.IsValid() {
		t.Fatalf("candidate %v from an IPv6 packet, want none", candidate)
	}
}

// The stats carry where a device connected from, so Swift can remember which hotspot address
// its config points at.
func TestStatsCarryTheEndpoint(t *testing.T) {
	s, c := setup(t)
	fetchAndShake(t, s, c, tcpServer(t, 100))
	st := s.Stats()
	if len(st.Peers) != 1 {
		t.Fatalf("peers %+v", st.Peers)
	}
	ep, err := netip.ParseAddrPort(st.Peers[0].Endpoint)
	if err != nil || !ep.Addr().IsLoopback() {
		t.Fatalf("endpoint %q: %v", st.Peers[0].Endpoint, err)
	}
}

func TestParsePeersRefusesNonTunnelAddresses(t *testing.T) {
	keys := make([]byte, 32)
	for _, addr := range []string{"10.7.0.1", "10.7.1.2", "192.168.1.2", "::1", "1.1.1.1"} {
		if _, err := parsePeers(keys, addr); err == nil {
			t.Fatalf("parsePeers accepted %s", addr)
		}
	}
	if _, err := parsePeers(keys, "10.7.0.254"); err != nil {
		t.Fatal(err)
	}
}

// A device's UDP cones are capped per device: one device at its cap doesn't stop another's.
func TestConesAreCappedPerDevice(t *testing.T) {
	sPriv, sPub := keyPair(t)
	aPriv, aPub := keyPair(t)
	_, bPub := keyPair(t)
	s, err := Start([]netip.Addr{loopback}, 0, sPriv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	viaLoopback(s)
	a := netip.MustParseAddr("10.7.0.2")
	b := netip.MustParseAddr("10.7.0.3")
	if err := s.SetPeers([]Peer{{PublicKey: aPub, Address: a}, {PublicKey: bPub, Address: b}}); err != nil {
		t.Fatal(err)
	}
	_ = newClient(t, s, sPub, aPriv, a)
	s.maxCones = 1
	if s.cone(netip.AddrPortFrom(a, 5000)) == nil {
		t.Fatal("first cone refused")
	}
	if s.cone(netip.AddrPortFrom(a, 5001)) != nil {
		t.Fatal("second cone past a cap of 1")
	}
	if s.cone(netip.AddrPortFrom(b, 5000)) == nil {
		t.Fatal("another device's cone was refused by the first device's cap")
	}
}

// Close waits for the forwards and is safe to call twice.
func TestCloseWaitsAndIsIdempotent(t *testing.T) {
	s, c := setup(t)
	if _, err := fetch(t, c, tcpServer(t, 100)); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { s.Close(); s.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Close hung")
	}
}

// A SYN that arrives after its device was paused starts nothing: the dial tracked before the
// pause is closed by SetPolicies, and one asked for after it is refused at track.
func TestTrackRefusesAStoppedDevice(t *testing.T) {
	s, _ := setup(t)
	addr := netip.MustParseAddr("10.7.0.2")
	s.mu.Lock()
	key := s.keys[addr]
	s.mu.Unlock()
	if err := s.SetPolicies([]PeerPolicy{{Address: addr, PausedUntil: time.Now().Add(time.Hour).Unix()}}); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.track(addr, addr, key, netip.Addr{}); ok {
		t.Fatal("a paused device's connection was tracked")
	}
	if s.owner(addr).IsValid() {
		t.Fatal("a paused device still owns its packets")
	}
	if err := s.SetPolicies([]PeerPolicy{{Address: addr}}); err != nil {
		t.Fatal(err)
	}
	untrack, ok := s.track(addr, addr, key, netip.Addr{})
	if !ok {
		t.Fatal("an unpaused device's connection was refused")
	}
	untrack()
	var wrong [32]byte
	if _, ok := s.track(addr, addr, wrong, netip.Addr{}); ok {
		t.Fatal("a connection under the wrong key was tracked")
	}
}

// The tun never announces itself up: that second bring-up is what used to move a server whose
// port was taken to a random port.
func TestTheTunDoesNotAnnounceItselfUp(t *testing.T) {
	tun := newStackTun()
	defer tun.Close()
	select {
	case event := <-tun.Events():
		t.Fatalf("event %v before the device is brought up", event)
	case <-time.After(100 * time.Millisecond):
	}
}
