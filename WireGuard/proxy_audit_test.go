package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// The proxy audit's findings, as tests: each fails on the code the audit read
// and passes on the fix, or pins behaviour the fix relies on.

// A truncated A record must end dnsAnswers, not loop on the same header.
func TestProxyDNSAnswersTruncatedRecord(t *testing.T) {
	// Header: response, one question, one answer. Question example.com A.
	// Answer: name pointer, A, IN, TTL, rdlength 4, but only 2 bytes follow.
	reply := []byte{
		0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0,
		7, 'e', 'x', 'a', 'm', 'p', 'l', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1,
		0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2,
	}
	done := make(chan []netip.Addr, 1)
	go func() { done <- dnsAnswers(reply, dnsmessage.TypeA) }()
	select {
	case addrs := <-done:
		if len(addrs) != 0 {
			t.Fatalf("truncated answer gave %v", addrs)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("dnsAnswers looped on a truncated record")
	}
}

// One address in two spellings is one binding, and the same setting sent
// again does nothing.
func TestProxySetProxyNormalizesAndDedupes(t *testing.T) {
	s, cPub, addr, _ := setupProxy(t)
	mapped := netip.MustParseAddr("::ffff:127.0.0.1")
	clients := []ProxyClient{{From: mapped, Address: addr, Key: cPub,
		Until: time.Now().Add(time.Hour)}}
	if err := s.SetProxy(true, clients); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	_, bound := s.proxy.clients[loopback]
	generation := s.proxy.generation
	s.mu.Unlock()
	if !bound {
		t.Fatal("a 4-in-6 binding wasn't stored under its IPv4 address")
	}
	if err := s.SetProxy(true, clients); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	again := s.proxy.generation
	s.mu.Unlock()
	if again != generation {
		t.Fatal("the same proxy setting bumped the generation and rescheduled expiry")
	}
	dup := []ProxyClient{
		{From: loopback, Address: addr, Key: cPub, Until: time.Now().Add(time.Hour)},
		{From: mapped, Address: addr, Key: cPub, Until: time.Now().Add(time.Hour)},
	}
	if err := s.SetProxy(true, dup); err == nil {
		t.Fatal("two spellings of one address were both bound")
	}
}

// A binding idle with no connection open lapses early; one in use stays.
func TestProxyBindingIdleLapse(t *testing.T) {
	s, _, _, at := setupProxy(t)
	s.mu.Lock()
	s.proxy.lastUse[loopback] = s.now().Add(-proxyBindingIdle - time.Minute)
	generation := s.proxy.generation
	s.mu.Unlock()
	s.expireProxy(generation)
	s.mu.Lock()
	_, bound := s.proxy.clients[loopback]
	s.mu.Unlock()
	if bound {
		t.Fatal("an idle binding outlived its idle time")
	}
	// Bound again and in use: the lapse waits for the connection.
	s2, _, _, at2 := setupProxy(t)
	_ = at
	target := echoServer(t)
	c, status := connectThrough(t, at2, target)
	if !strings.Contains(status, "200") {
		t.Fatal(status)
	}
	s2.mu.Lock()
	s2.proxy.lastUse[loopback] = s2.now().Add(-proxyBindingIdle - time.Minute)
	generation = s2.proxy.generation
	s2.mu.Unlock()
	s2.expireProxy(generation)
	s2.mu.Lock()
	_, bound = s2.proxy.clients[loopback]
	s2.mu.Unlock()
	if !bound {
		t.Fatal("a binding in use lapsed under its connection")
	}
	c.Close()
}

// One device can't hold every dial being made.
func TestProxyPerDeviceDialCap(t *testing.T) {
	s, cPub, addr, _ := setupProxy(t)
	s.mu.Lock()
	s.proxy.dialsBy[addr] = maxProxyDialsPerClient
	run := s.proxy.run
	s.mu.Unlock()
	sess := &proxySession{from: loopback, owner: addr, key: cPub,
		until: time.Now().Add(time.Hour)}
	if _, err := run.dial(context.Background(), sess, remote, 80); err == nil ||
		!strings.Contains(err.Error(), "too many") {
		t.Fatalf("dial past the per-device cap: %v", err)
	}
}

// CONNECT dials its authority (the request target), never the Host header:
// Go folds the authority into req.Host, so a disagreeing Host header cannot
// redirect the dial.
func TestProxyConnectDialsItsAuthority(t *testing.T) {
	_, _, _, at := setupProxy(t)
	target := echoServer(t)
	c, status := func() (net.Conn, string) {
		c := proxyDial(t, at)
		io.WriteString(c, "CONNECT "+target+" HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
		r := bufio.NewReader(c)
		status, _ := r.ReadString('\n')
		for {
			line, err := r.ReadString('\n')
			if err != nil || line == "\r\n" {
				break
			}
		}
		return c, status
	}()
	if !strings.Contains(status, "200") {
		t.Fatalf("CONNECT to its authority: %q", status)
	}
	io.WriteString(c, "hello")
	buf := make([]byte, 5)
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("echo through CONNECT: %q, %v", buf, err)
	}
}

// SOCKS BND.ADDR names Ferry's side of the control connection, not the
// iPhone-side socket the far end sees.
func TestSocksBoundAddressIsTheProxy(t *testing.T) {
	_, _, _, at := setupProxy(t)
	target := echoServer(t)
	host, port, _ := net.SplitHostPort(target)
	p, _ := netip.ParseAddrPort(net.JoinHostPort(host, port))
	c := socksGreet(t, at)
	req := []byte{5, 1, 0, 1}
	b := p.Addr().As4()
	req = append(req, b[:]...)
	req = binary.BigEndian.AppendUint16(req, p.Port())
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(c, reply); err != nil || reply[1] != socksOK {
		t.Fatalf("SOCKS CONNECT reply %v, %v", reply, err)
	}
	_, proxyPort, _ := net.SplitHostPort(at)
	want, err := strconv.Atoi(proxyPort)
	if err != nil {
		t.Fatal(err)
	}
	if got := binary.BigEndian.Uint16(reply[8:10]); got != uint16(want) {
		t.Fatalf("BND port %d, want the proxy's %s", got, proxyPort)
	}
}

// A name with one answer inside is refused whole for SOCKS UDP too, and a
// failed system lookup still counts its query on the device.
func TestProxyLookupWholeNameAndFailedCounting(t *testing.T) {
	s, cPub, addr, _ := setupProxy(t)
	s.SetDNS(nil)
	s.SetBlockLocal(true)
	s.mu.Lock()
	run := s.proxy.run
	s.proxy.systemLookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr(remote), netip.MustParseAddr("192.168.1.1")}, nil
	}
	counts := s.trafficOfLocked(addr)
	lim := s.limitersOfLocked(addr)
	s.mu.Unlock()
	sess := &proxySession{from: loopback, owner: addr, key: cPub,
		until: time.Now().Add(time.Hour), counts: counts, lim: lim}
	assoc := &socksAssoc{run: run, sess: sess, names: map[string]socksName{},
		ctx: context.Background()}
	if _, ok := assoc.resolve("rebind.example"); ok {
		t.Fatal("a name answering inside resolved for SOCKS UDP")
	}
	before := counts.up.Load()
	s.mu.Lock()
	s.proxy.systemLookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return nil, errors.New("no such host")
	}
	s.mu.Unlock()
	if _, err := run.lookup(context.Background(), sess, "missing.example", false); err == nil {
		t.Fatal("a failed lookup answered")
	}
	if counts.up.Load() <= before {
		t.Fatal("a failed lookup counted nothing on the device")
	}
}
