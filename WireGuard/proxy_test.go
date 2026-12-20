package main

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// setupProxy starts a server with one paired device bound to loopback, the proxy on,
// and returns the server, the device's key and address, and where the proxy listens.
// Destinations use remote, which viaLoopback sends to test listeners, as the tunnel
// tests do.
func setupProxy(t *testing.T) (*Server, [32]byte, netip.Addr, string) {
	t.Helper()
	sPriv, _ := keyPair(t)
	_, cPub := keyPair(t)
	s, err := Start([]netip.Addr{loopback}, 0, sPriv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	viaLoopback(s)
	addr := netip.MustParseAddr("10.7.0.2")
	if err := s.SetPeers([]Peer{{PublicKey: cPub, Address: addr}}); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.proxy.at = netip.AddrPortFrom(loopback, 0)
	s.proxy.clientsNet = netip.MustParsePrefix("127.0.0.0/8")
	s.mu.Unlock()
	if err := s.SetProxy(true, []ProxyClient{{
		From: loopback, Address: addr, Key: cPub, Until: time.Now().Add(time.Hour),
	}}); err != nil {
		t.Fatal(err)
	}
	return s, cPub, addr, proxyAddr(t, s)
}

func proxyAddr(t *testing.T, s *Server) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		st := s.Stats().Proxy
		if len(st.Addresses) > 0 && !strings.HasSuffix(st.Addresses[0], ":0") {
			return st.Addresses[0]
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("proxy never listened")
	return ""
}

// echoServer answers each connection by echoing what it reads.
func echoServer(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	return viaRemote(l.Addr().String())
}

func proxyDial(t *testing.T, at string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", at, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	t.Cleanup(func() { c.Close() })
	return c
}

// connectThrough makes an HTTP CONNECT through the proxy and returns the connection
// and the status line.
func connectThrough(t *testing.T, at, target string) (net.Conn, string) {
	t.Helper()
	c := proxyDial(t, at)
	if _, err := io.WriteString(c, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(c)
	status, err := r.ReadString('\n')
	if err != nil {
		return c, ""
	}
	for {
		line, err := r.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
	}
	if strings.Contains(status, "200") && r.Buffered() > 0 {
		t.Fatal("bytes arrived with the CONNECT answer")
	}
	return c, strings.TrimSpace(status)
}

func TestProxyConnectCountsOnTheDevice(t *testing.T) {
	s, _, addr, at := setupProxy(t)
	target := echoServer(t)
	c, status := connectThrough(t, at, target)
	if !strings.Contains(status, "200") {
		t.Fatalf("CONNECT status %q", status)
	}
	if _, err := io.WriteString(c, "hello"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("echo %q, %v", buf, err)
	}
	c.Close()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for _, p := range s.Stats().Peers {
			if p.Address == addr.String() && p.Up >= 5 && p.Down >= 5 {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("proxy bytes not counted on the device: %+v", s.Stats().Peers)
}

func TestProxyPlainHTTP(t *testing.T) {
	s, _, _, at := setupProxy(t)
	var gotRequest string
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		for {
			line, err := r.ReadString('\n')
			gotRequest += line
			if err != nil || line == "\r\n" {
				break
			}
		}
		io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
	}()
	target := viaRemote(l.Addr().String())
	c := proxyDial(t, at)
	io.WriteString(c, "GET http://"+target+"/path?q=1 HTTP/1.1\r\nHost: "+target+
		"\r\nProxy-Authorization: Basic c2VjcmV0\r\nProxy-Connection: keep-alive\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(body) != "hello" {
		t.Fatalf("plain HTTP %d %q", resp.StatusCode, body)
	}
	if strings.Contains(gotRequest, "Proxy-Authorization") || strings.Contains(gotRequest, "c2VjcmV0") {
		t.Fatalf("proxy headers reached the far end:\n%s", gotRequest)
	}
	if !strings.Contains(gotRequest, "GET /path?q=1 ") {
		t.Fatalf("origin request line:\n%s", gotRequest)
	}
	_ = s
}

func TestProxyRefusesUnpairedAndWrongKeyAndExpired(t *testing.T) {
	s, cPub, addr, at := setupProxy(t)
	cases := map[string][]ProxyClient{
		"unpaired": {},
		"wrong key": {{From: loopback, Address: addr, Key: [32]byte{9},
			Until: time.Now().Add(time.Hour)}},
		"expired": {{From: loopback, Address: addr, Key: cPub,
			Until: time.Now().Add(-time.Minute)}},
		"another address": {{From: netip.MustParseAddr("127.0.0.2"), Address: addr, Key: cPub,
			Until: time.Now().Add(time.Hour)}},
	}
	target := echoServer(t)
	for name, clients := range cases {
		if err := s.SetProxy(true, clients); err != nil {
			t.Fatal(err)
		}
		_, status := connectThrough(t, at, target)
		if strings.Contains(status, "200") {
			t.Fatalf("%s: CONNECT succeeded", name)
		}
	}
	if s.Stats().Proxy.Refused == 0 {
		t.Fatal("refused clients weren't counted")
	}
}

func TestProxyPolicyRefusesAndRevokesLive(t *testing.T) {
	s, _, addr, at := setupProxy(t)
	target := echoServer(t)
	// Paused: no new connection.
	if err := s.SetPolicies([]PeerPolicy{{Address: addr,
		PausedUntil: time.Now().Add(time.Hour).Unix()}}); err != nil {
		t.Fatal(err)
	}
	if _, status := connectThrough(t, at, target); strings.Contains(status, "200") {
		t.Fatal("a paused device got proxy service")
	}
	// Approval wait and cap block refuse the same way.
	for _, policy := range []PeerPolicy{
		{Address: addr, NoForward: true},
		{Address: addr, Blocked: true},
	} {
		if err := s.SetPolicies([]PeerPolicy{policy}); err != nil {
			t.Fatal(err)
		}
		if _, status := connectThrough(t, at, target); strings.Contains(status, "200") {
			t.Fatalf("policy %+v got proxy service", policy)
		}
	}
	// Allowed again, then capped mid-connection: the live connection ends.
	if err := s.SetPolicies([]PeerPolicy{{Address: addr}}); err != nil {
		t.Fatal(err)
	}
	c, status := connectThrough(t, at, target)
	if !strings.Contains(status, "200") {
		t.Fatalf("CONNECT after unpause: %q", status)
	}
	io.WriteString(c, "hello")
	buf := make([]byte, 5)
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPolicies([]PeerPolicy{{Address: addr, Blocked: true}}); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(buf); err == nil {
		t.Fatal("a capped device's live proxy connection stayed open")
	}
}

func TestProxyRemovalAndOffCutLive(t *testing.T) {
	s, cPub, addr, at := setupProxy(t)
	target := echoServer(t)
	c, status := connectThrough(t, at, target)
	if !strings.Contains(status, "200") {
		t.Fatal(status)
	}
	// Removing the device closes its proxy connection with its tunnel flows.
	if err := s.SetPeers(nil); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("a removed device's proxy connection stayed open")
	}
	// Back, then the proxy off: listener and connections go.
	if err := s.SetPeers([]Peer{{PublicKey: cPub, Address: addr}}); err != nil {
		t.Fatal(err)
	}
	c2, status := connectThrough(t, at, target)
	if !strings.Contains(status, "200") {
		t.Fatal(status)
	}
	if err := s.SetProxy(false, nil); err != nil {
		t.Fatal(err)
	}
	c2.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c2.Read(make([]byte, 1)); err == nil {
		t.Fatal("turning the proxy off left a connection open")
	}
	if _, err := net.DialTimeout("tcp", at, time.Second); err == nil {
		t.Fatal("turning the proxy off left the listener open")
	}
}

func TestProxyDestinationsStayOut(t *testing.T) {
	s, _, _, at := setupProxy(t)
	// The phone, a hotspot neighbour, the tunnel, loopback, link-local and CLAT are
	// refused at dial time, whatever the client asks.
	for _, target := range []string{
		"172.20.10.1:80", "172.20.10.2:80", "10.7.0.1:53", "10.7.0.2:80",
		"127.0.0.1:80", "169.254.1.1:80", "192.0.0.2:80", "[::1]:80", "[fe80::1]:80",
	} {
		_, status := connectThrough(t, at, target)
		if !strings.Contains(status, "502") {
			t.Fatalf("CONNECT %s: %q, want 502", target, status)
		}
	}
	// A name that resolves inside is refused whole, even with a good answer beside
	// the bad one: DNS rebinding gets no dial.
	s.mu.Lock()
	s.proxy.systemLookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr(remote), netip.MustParseAddr("192.168.1.1")}, nil
	}
	s.mu.Unlock()
	s.SetDNS(nil)
	_, status := connectThrough(t, at, "rebind.example:80")
	if !strings.Contains(status, "502") {
		t.Fatalf("rebinding name: %q, want 502", status)
	}
	// Local networks follow the setting: blocked refuses a LAN address, allowed
	// dials it (and fails here only because nothing listens).
	s.SetBlockLocal(true)
	_, status = connectThrough(t, at, "192.168.1.50:9")
	if !strings.Contains(status, "502") {
		t.Fatalf("local network while blocked: %q", status)
	}
}

func TestProxyBadRequests(t *testing.T) {
	_, _, _, at := setupProxy(t)
	cases := map[string]string{
		"origin form":     "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
		"absolute https":  "GET https://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
		"connect no port": "CONNECT example.com HTTP/1.1\r\nHost: example.com\r\n\r\n",
		"connect zone":    "CONNECT [fe80::1%25en0]:80 HTTP/1.1\r\nHost: x\r\n\r\n",
		"connect zero":    "CONNECT example.com:0 HTTP/1.1\r\nHost: example.com\r\n\r\n",
	}
	for name, request := range cases {
		c := proxyDial(t, at)
		io.WriteString(c, request)
		r := bufio.NewReader(c)
		status, _ := r.ReadString('\n')
		if strings.Contains(status, "200") {
			t.Fatalf("%s succeeded: %q", name, status)
		}
		c.Close()
	}
	// Neither HTTP nor SOCKS5: closed without a word.
	c := proxyDial(t, at)
	c.Write([]byte{0x16, 0x03, 0x01})
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("a TLS ClientHello to the proxy port got an answer")
	}
}

func TestProxySlowClientTimesOut(t *testing.T) {
	s, cPub, addr, at := setupProxy(t)
	s.mu.Lock()
	s.proxy.handshake = 100 * time.Millisecond
	s.mu.Unlock()
	// A fresh run picks the short handshake up.
	if err := s.SetProxy(false, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.SetProxy(true, []ProxyClient{{From: loopback, Address: addr, Key: cPub,
		Until: time.Now().Add(time.Hour)}}); err != nil {
		t.Fatal(err)
	}
	at = proxyAddr(t, s)
	c := proxyDial(t, at)
	start := time.Now()
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("a silent client was kept")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("a silent client held its place too long")
	}
}
