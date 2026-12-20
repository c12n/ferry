package main

// Phase 3: DNS through Ferry, the local-networks setting, and the link measurements.
// The DNS tests run a fake upstream on loopback and reach it as remote, like the other
// tests' internet hosts (see viaLoopback).

import (
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// fakeDNS answers every query with one A record and counts what it was asked. It returns
// the upstream to give the server: the fake, reached as remote.
func fakeDNS(t *testing.T) (*dnsUpstream, *atomic.Int32) {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	var asked atomic.Int32
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			asked.Add(1)
			var query dnsmessage.Message
			if query.Unpack(buf[:n]) != nil {
				continue
			}
			answer := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: query.ID, Response: true, RecursionAvailable: true},
				Questions: query.Questions,
				Answers: []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: query.Questions[0].Name, Type: dnsmessage.TypeA,
						Class: dnsmessage.ClassINET, TTL: 60},
					Body: &dnsmessage.AResource{A: [4]byte{93, 184, 216, 34}},
				}},
			}
			if packed, err := answer.Pack(); err == nil {
				conn.WriteTo(packed, from)
			}
		}
	}()
	port := conn.LocalAddr().(*net.UDPAddr).Port
	return &dnsUpstream{udp: []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr(remote), uint16(port))}}, &asked
}

func dnsQuery(t *testing.T) []byte {
	t.Helper()
	query := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 0x1234, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("example.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	packed, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return packed
}

// askFerry sends one query to Ferry's DNS address and returns the answer, or nil when
// none came within the wait.
func askFerry(t *testing.T, c *client, query []byte, wait time.Duration) []byte {
	t.Helper()
	conn, err := c.net.Dial("udp", "10.7.0.1:53")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write(query); err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(wait))
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		return nil
	}
	return buf[:n]
}

func TestDNSLookupThroughFerryCountsOnce(t *testing.T) {
	s, c := setup(t)
	upstream, asked := fakeDNS(t)
	s.SetDNS(upstream)
	query := dnsQuery(t)
	answer := askFerry(t, c, query, 5*time.Second)
	if answer == nil {
		t.Fatal("no answer from Ferry's DNS")
	}
	var parsed dnsmessage.Message
	if err := parsed.Unpack(answer); err != nil || len(parsed.Answers) != 1 {
		t.Fatalf("answer = %v, %v", parsed.Answers, err)
	}
	if asked.Load() != 1 {
		t.Fatalf("upstream asked %d times, want 1", asked.Load())
	}
	// The query counts up and the answer down, once each: nothing else has passed.
	stats := s.Stats()
	if len(stats.Peers) != 1 || stats.Peers[0].Up != uint64(len(query)) || stats.Peers[0].Down != uint64(len(answer)) {
		t.Fatalf("peer traffic = %+v, want up %d down %d", stats.Peers, len(query), len(answer))
	}
}

// A device Ferry's policies stop gets no DNS either, and nothing is asked upstream for it:
// paused, blocked (a cap), and waiting for approval alike.
func TestDNSRespectsPolicies(t *testing.T) {
	s, c := setup(t)
	upstream, asked := fakeDNS(t)
	s.SetDNS(upstream)
	addr := netip.MustParseAddr("10.7.0.2")
	query := dnsQuery(t)
	for name, policy := range map[string]PeerPolicy{
		"paused":  {Address: addr, PausedUntil: time.Now().Add(time.Hour).Unix()},
		"blocked": {Address: addr, Blocked: true},
		"pending": {Address: addr, NoForward: true},
	} {
		if err := s.SetPolicies([]PeerPolicy{policy}); err != nil {
			t.Fatal(err)
		}
		if answer := askFerry(t, c, query, 1500*time.Millisecond); answer != nil {
			t.Fatalf("%s device got a DNS answer", name)
		}
	}
	if asked.Load() != 0 {
		t.Fatalf("upstream asked %d times for stopped devices", asked.Load())
	}
	if err := s.SetPolicies([]PeerPolicy{{Address: addr}}); err != nil {
		t.Fatal(err)
	}
	if answer := askFerry(t, c, query, 5*time.Second); answer == nil {
		t.Fatal("no answer once the device may pass traffic again")
	}
}

func TestParseDNSRefusesUnusableServers(t *testing.T) {
	for name, config := range map[string]*configDNS{
		"hotspot":     {UDP: []string{"172.20.10.1"}},
		"tunnel":      {UDP: []string{"10.7.0.1"}},
		"loopback":    {UDP: []string{"127.0.0.1"}},
		"link local":  {UDP: []string{"169.254.1.1"}},
		"three":       {UDP: []string{"1.1.1.1", "1.0.0.1", "9.9.9.9"}},
		"not an addr": {UDP: []string{"dns.example.com"}},
		"http doh":    {DoH: "http://dns.example.com/dns-query"},
		"doh user":    {DoH: "https://user@dns.example.com/dns-query"},
		"both":        {DoH: "https://dns.example.com/dns-query", UDP: []string{"1.1.1.1"}},
		"neither":     {},
	} {
		if _, err := parseDNS(config); err == nil {
			t.Errorf("%s: parseDNS accepted %+v", name, config)
		}
	}
	if _, err := parseDNS(&configDNS{UDP: []string{"1.1.1.1", "1.0.0.1"}}); err != nil {
		t.Errorf("two plain servers refused: %v", err)
	}
	if _, err := parseDNS(&configDNS{DoH: "https://dns.controld.com/ab12cd34ef"}); err != nil {
		t.Errorf("Control D profile refused: %v", err)
	}
}

// The local-networks setting adds its networks on top of Ferry's always-on refusals and
// never takes any away.
func TestBlockLocalSetting(t *testing.T) {
	s := &Server{}
	local := []string{"192.168.1.1", "10.0.0.5", "172.16.0.9", "100.64.1.2", "fd00::1"}
	always := []string{"172.20.10.1", "172.20.10.14", "10.7.0.1", "10.7.0.2", "127.0.0.1", "169.254.1.1"}
	for _, text := range local {
		if !s.leaves(netip.MustParseAddr(text)) {
			t.Errorf("%s refused with the setting off, want reachable as before", text)
		}
	}
	for _, text := range always {
		if s.leaves(netip.MustParseAddr(text)) {
			t.Errorf("%s reachable with the setting off, want always refused", text)
		}
	}
	s.SetBlockLocal(true)
	for _, text := range append(local, always...) {
		if s.leaves(netip.MustParseAddr(text)) {
			t.Errorf("%s reachable with the setting on, want refused", text)
		}
	}
	if !s.leaves(netip.MustParseAddr("8.8.8.8")) {
		t.Error("8.8.8.8 refused with the setting on, want the internet reachable")
	}
	s.SetBlockLocal(false)
	for _, text := range local {
		if !s.leaves(netip.MustParseAddr(text)) {
			t.Errorf("%s still refused after the setting went off", text)
		}
	}
}

// A connection dialed while the setting turns on is refused in track, not left open, and
// turning the setting on closes the local connections already open.
func TestTrackRefusesLocalDestinationWhenBlocked(t *testing.T) {
	addr := netip.MustParseAddr("10.7.0.2")
	key := [32]byte{1}
	s := &Server{
		now:   time.Now,
		keys:  map[netip.Addr][32]byte{addr: key},
		flows: map[netip.Addr]map[io.Closer]struct{}{},
		tcpTo: map[io.Closer]netip.Addr{},
	}
	local := netip.MustParseAddr("192.168.1.1")
	open := &closer{func() {}}
	untrack, ok := s.track(addr, addr, key, local, open)
	if !ok {
		t.Fatal("track refused a local connection with the setting off")
	}
	defer untrack()
	closed := make(chan struct{}, 1)
	s.mu.Lock()
	s.tcpTo[&closer{func() { closed <- struct{}{} }}] = local
	s.mu.Unlock()
	s.SetBlockLocal(true)
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("turning the setting on didn't close the open local connection")
	}
	if _, ok := s.track(addr, addr, key, local, &closer{func() {}}); ok {
		t.Fatal("track kept a local connection with the setting on")
	}
	if _, ok := s.track(addr, addr, key, netip.MustParseAddr("8.8.8.8"), &closer{func() {}}); !ok {
		t.Fatal("track refused an internet connection with the setting on")
	}
	// DNS has no destination to check: it stays open either way.
	if _, ok := s.track(addr, addr, key, netip.Addr{}, &closer{func() {}}); !ok {
		t.Fatal("track refused a DNS connection with the setting on")
	}
}

// A device that hasn't connected, or that Ferry's policies stop, isn't measured.
func TestProbeRefusedForStoppedDevice(t *testing.T) {
	s, c := setup(t)
	addr := netip.MustParseAddr("10.7.0.2")
	if err := s.Probe(addr, 3, 100*time.Millisecond); err == nil {
		t.Fatal("probe of a device that never connected was accepted")
	}
	fetchAndShake(t, s, c, tcpServer(t, 5))
	if err := s.SetPolicies([]PeerPolicy{{Address: addr, Blocked: true}}); err != nil {
		t.Fatal(err)
	}
	if err := s.Probe(addr, 3, 100*time.Millisecond); err == nil {
		t.Fatal("probe of a blocked device was accepted")
	}
}

// The carrier series runs on the stubbed ping: every reply is counted, and the result
// comes in the stats.
func TestCarrierProbeCountsReplies(t *testing.T) {
	s, _ := setup(t)
	s.ownPing = func(run *carrierRun, seq int) error {
		// ownPing runs with carrier.mu held, like the real socket write; the reply
		// comes back later, as it would off the wire.
		go s.carrier.reply(run, uint16(seq), time.Now())
		return nil
	}
	series, err := s.ProbeCarrier(netip.MustParseAddr("1.1.1.1"), 3, 100*time.Millisecond)
	if err != nil || series != 1 {
		t.Fatalf("ProbeCarrier = %d, %v", series, err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if got := s.Stats().Carrier; got.Series == 1 && got.Sent == 3 && got.Got == 3 && !got.Measuring {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("carrier stats = %+v", s.Stats().Carrier)
}
