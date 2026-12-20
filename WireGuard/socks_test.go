package main

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

// socksGreet does the no-auth greeting and returns the connection.
func socksGreet(t *testing.T, at string) net.Conn {
	t.Helper()
	c := proxyDial(t, at)
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(c, reply); err != nil || reply[0] != 5 || reply[1] != 0 {
		t.Fatalf("greeting reply %v, %v", reply, err)
	}
	return c
}

func socksRequest(t *testing.T, c net.Conn, cmd byte, target netip.AddrPort) byte {
	t.Helper()
	req := []byte{5, cmd, 0, 1}
	b := target.Addr().As4()
	req = append(req, b[:]...)
	req = binary.BigEndian.AppendUint16(req, target.Port())
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(c, reply); err != nil {
		t.Fatal(err)
	}
	return reply[1]
}

func TestSocksConnect(t *testing.T) {
	_, _, _, at := setupProxy(t)
	target := echoServer(t)
	host, port, _ := net.SplitHostPort(target)
	c := socksGreet(t, at)
	p, _ := netip.ParseAddrPort(net.JoinHostPort(host, port))
	if code := socksRequest(t, c, 1, p); code != socksOK {
		t.Fatalf("SOCKS CONNECT code %d", code)
	}
	io.WriteString(c, "hello")
	buf := make([]byte, 5)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("echo %q, %v", buf, err)
	}
}

func TestSocksRefusesWithoutNoAuthAndBadTargets(t *testing.T) {
	_, _, _, at := setupProxy(t)
	c := proxyDial(t, at)
	c.Write([]byte{5, 1, 2}) // username/password only
	reply := make([]byte, 2)
	if _, err := io.ReadFull(c, reply); err != nil || reply[1] != 0xff {
		t.Fatalf("greeting without no-auth: %v, %v", reply, err)
	}
	c = socksGreet(t, at)
	if code := socksRequest(t, c, 1, netip.MustParseAddrPort("172.20.10.2:80")); code == socksOK {
		t.Fatal("SOCKS CONNECT reached a hotspot neighbour")
	}
	c = socksGreet(t, at)
	if code := socksRequest(t, c, 2, netip.MustParseAddrPort(remote+":80")); code != socksCommandNotSupp {
		t.Fatalf("BIND code %d, want command not supported", code)
	}
}

// socksUDPEcho answers each datagram with itself.
func socksUDPEcho(t *testing.T) netip.AddrPort {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			conn.WriteToUDPAddrPort(buf[:n], from)
		}
	}()
	return netip.AddrPortFrom(netip.MustParseAddr(remote),
		uint16(conn.LocalAddr().(*net.UDPAddr).Port))
}

func TestSocksUDPAssociate(t *testing.T) {
	s, _, addr, at := setupProxy(t)
	echo := socksUDPEcho(t)
	c := socksGreet(t, at)
	// ASSOCIATE with no client port named: the first datagram's port is taken.
	req := []byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(c, reply); err != nil || reply[1] != socksOK {
		t.Fatalf("ASSOCIATE reply %v, %v", reply, err)
	}
	relay := netip.AddrPortFrom(netip.AddrFrom4([4]byte(reply[4:8])),
		binary.BigEndian.Uint16(reply[8:10]))
	udp, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: relay.Addr().AsSlice(), Port: int(relay.Port())})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	udp.SetDeadline(time.Now().Add(10 * time.Second))
	header := []byte{0, 0, 0, 1}
	b := echo.Addr().As4()
	header = append(header, b[:]...)
	header = binary.BigEndian.AppendUint16(header, echo.Port())
	if _, err := udp.Write(append(header, []byte("hello")...)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1024)
	n, err := udp.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if n != len(header)+5 || string(buf[len(header):n]) != "hello" {
		t.Fatalf("UDP echo %q", buf[:n])
	}
	if got := netip.AddrFrom4([4]byte(buf[4:8])); got.String() != remote {
		t.Fatalf("reply came from %s, want %s", got, remote)
	}
	// Counted on the device, both ways.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for _, p := range s.Stats().Peers {
			if p.Address == addr.String() && p.Up >= 5 && p.Down >= 5 {
				goto counted
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("SOCKS UDP bytes not counted on the device")
counted:
	// A datagram for a hotspot neighbour is dropped, and a cap ends the association.
	header[4], header[5], header[6], header[7] = 172, 20, 10, 2
	udp.Write(append(header, []byte("hello")...))
	udp.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if _, err := udp.Read(buf); err == nil {
		t.Fatal("a datagram to a hotspot neighbour was answered")
	}
	if err := s.SetPolicies([]PeerPolicy{{Address: addr, Blocked: true}}); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("a capped device's association control stayed open")
	}
}
