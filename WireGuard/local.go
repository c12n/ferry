package main

import (
	"io"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
)

// localNets are the networks the local-networks setting keeps the devices out of, besides the
// ones the iPhone is on (#230): the private ranges a home or office Wi-Fi and most VPNs use, the
// carrier-grade NAT range Tailscale uses, and IPv6 unique local addresses, which a router's IPv6
// clients can reach over TCP (see routedNets). A public network that only a VPN on the iPhone
// routes can't be told apart by its address, so it stays open. So does 198.18.0.0/15: a proxy app
// like Clash on the iPhone can answer Ferry's own DNS with fake addresses there, and blocking them
// would cut the devices off the internet. The hotspot's own subnet, the tunnel, loopback and the
// iPhone's own addresses are refused whatever the setting says, see forwardable and leaves: the
// setting only ever adds these networks on top.
var localNets = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("fc00::/7"),
}

// fakeIPNet is where proxy apps like Clash put fake addresses, and often their own interface, see localNets.
var fakeIPNet = netip.MustParsePrefix("198.18.0.0/15")

// widestOnLink is the widest network of the iPhone's own that counts as local, per family. A VPN
// that gives its interface an odd mask, like /1, would otherwise block the internet.
const widestOnLink4, widestOnLink6 = 16, 48

// onLinkOf is the networks the iPhone's interfaces are on, as InterfaceAddrs gives them, without
// the ones too wide to be a local network and the ones that stay inside anyway.
func onLinkOf(addrs []net.Addr) []netip.Prefix {
	var nets []netip.Prefix
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		addr, ok := netip.AddrFromSlice(n.IP)
		if !ok || !forwardable(addr.Unmap()) {
			continue
		}
		addr = addr.Unmap()
		ones, _ := n.Mask.Size()
		widest := widestOnLink4
		if addr.Is6() {
			widest = widestOnLink6
		}
		if ones < widest {
			continue
		}
		// A proxy app's own interface sits in fakeIPNet: blocking its network would cut the internet.
		if p, err := addr.Prefix(ones); err == nil && !fakeIPNet.Contains(addr) {
			nets = append(nets, p)
		}
	}
	return nets
}

// isLocal says whether dst is on a local network: in localNets or on a network the iPhone is on.
func (s *Server) isLocal(dst netip.Addr) bool {
	dst = dst.Unmap()
	for _, p := range localNets {
		if p.Contains(dst) {
			return true
		}
	}
	if onLink := s.onLink.Load(); onLink != nil {
		for _, p := range *onLink {
			if p.Contains(dst) {
				return true
			}
		}
	}
	return false
}

// blocks says whether the local-networks setting keeps the devices from dst.
func (s *Server) blocks(dst netip.Addr) bool {
	return s.blockLocal.Load() && s.isLocal(dst)
}

// SetBlockLocal keeps the devices out of the local networks, or lets them in again (#230).
// Turning it on resets the TCP connections already open to a local address. UDP and ping check
// every packet, so they follow by themselves. It's set under s.mu, which track reads it under,
// so a connection dialed while it turns on is either refused there or closed here.
func (s *Server) SetBlockLocal(block bool) {
	s.mu.Lock()
	was := s.blockLocal.Swap(block)
	s.mu.Unlock()
	s.closeBlocked()
	if was != block {
		text := "devices can reach the iPhone's local networks"
		if block {
			text = "devices can't reach the iPhone's local networks"
		}
		s.logLine("%s", text)
	}
}

// closeBlocked resets the open TCP connections the setting now covers: after it turns on, and
// after the iPhone's networks change. Closed after s.mu is let go, as SetPeers does.
func (s *Server) closeBlocked() {
	if !s.blockLocal.Load() {
		return
	}
	s.mu.Lock()
	var closing []io.Closer
	for c, to := range s.tcpTo {
		if s.isLocal(to) {
			closing = append(closing, c)
		}
	}
	s.mu.Unlock()
	for _, c := range closing {
		c.Close()
	}
}

// hotspotNet6 is the on-link network of the hotspot's IPv6 address host, as InterfaceAddrs gives
// it: the hotspot's clients take their addresses there. Only a /64 or narrower one counts: a wider
// one isn't one link's, and the address is the iPhone's global one. False when host isn't among
// addrs.
func hotspotNet6(addrs []net.Addr, host netip.Addr) (netip.Prefix, bool) {
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		if addr, ok := netip.AddrFromSlice(n.IP); !ok || addr.Unmap() != host {
			continue
		}
		ones, bits := n.Mask.Size()
		if bits != 128 || ones < 64 {
			return netip.Prefix{}, false
		}
		p, err := host.Prefix(ones)
		return p, err == nil
	}
	return netip.Prefix{}, false
}

// forwardable says whether a device may reach dst through the iPhone, by the address alone. The
// iPhone's own loopback, the tunnel's addresses, the hotspot's IPv4 subnet, multicast and
// broadcast stay inside: an mDNS query from the iPad would otherwise become a flow spraying
// multicast from the iPhone, and a packet for the hotspot would reach the phone itself or a
// neighbouring device, which belong on the hotspot, not in the tunnel. The iPhone's other own
// addresses and the hotspot's IPv6 subnet change, so the server checks them too, see leaves.
// clatNet is where a 464XLAT carrier puts the iPhone's own IPv4 address (192.0.0.2), and
// thisHostNet is "this host on this network": neither is ever a device's to reach, even in
// the moment before refreshLocal has read the address itself.
var (
	clatNet     = netip.MustParsePrefix("192.0.0.0/29")
	thisHostNet = netip.MustParsePrefix("0.0.0.0/8")
)

func forwardable(dst netip.Addr) bool {
	dst = dst.Unmap()
	return dst.IsValid() && !dst.IsLoopback() && !dst.IsMulticast() && !dst.IsUnspecified() &&
		!dst.IsLinkLocalUnicast() && dst != netip.AddrFrom4([4]byte{255, 255, 255, 255}) &&
		!tunnelNet.Contains(dst) && !hotspotNet.Contains(dst) &&
		!clatNet.Contains(dst) && !thisHostNet.Contains(dst)
}

// bridgeNetsOf is the subnets of the iPhone's bridge interfaces, the hotspot's among them:
// their other addresses are neighbouring hotspot devices, which stay inside whatever the
// local-networks setting says, like 172.20.10.0/28. Only a link-sized subnet counts, so a
// bridge with an odd wide mask can't take a network the devices should reach.
func bridgeNetsOf(ifaces []net.Interface) []netip.Prefix {
	var nets []netip.Prefix
	for _, iface := range ifaces {
		if !strings.HasPrefix(iface.Name, "bridge") {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			addr, ok := netip.AddrFromSlice(n.IP)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			ones, bits := n.Mask.Size()
			if addr.Is4() && (bits != 32 || ones < 24) || addr.Is6() && (bits != 128 || ones < 64) {
				continue
			}
			if p, err := addr.Prefix(ones); err == nil {
				nets = append(nets, p)
			}
		}
	}
	return nets
}

// leaves says whether a device's packet for dst may go out through the iPhone: forwardable, not
// to one of the iPhone's own addresses, and not to a hotspot subnet, IPv4, IPv6 or a bridge's.
// Those reach whatever listens on the iPhone itself, other apps' local servers included, or a
// neighbouring hotspot device, and no device needs them through the tunnel. A TCP connection
// opened to a new own address before the next read, at most localEvery later, is closed by that
// read, see refreshLocal.
func (s *Server) leaves(dst netip.Addr) bool {
	dst = dst.Unmap()
	if local := s.local.Load(); local != nil {
		if _, own := (*local)[dst]; own {
			return false
		}
	}
	if p := s.hotspot6.Load(); p != nil && p.Contains(dst) {
		return false
	}
	if nets := s.bridgeNets.Load(); nets != nil {
		for _, p := range *nets {
			if p.Contains(dst) {
				return false
			}
		}
	}
	return forwardable(dst) && !s.blocks(dst)
}

// refreshLocal reads the iPhone's own addresses: the hotspot's, cellular, Wi-Fi and a VPN's tunnel
// address. Exact addresses only, never their networks: a cellular address in 100.64.0.0/10 shares
// that range with the other nodes of a Tailscale network, which the devices still reach. The one
// network kept is the hotspot's IPv6 subnet, whose clients are neighbours on the hotspot, like
// 172.20.10.0/28. On an error the last ones are kept, and it's returned.
func (s *Server) refreshLocal() error {
	s.listing.Lock()
	defer s.listing.Unlock()
	s.mu.Lock()
	listAddrs, listInterfaces := s.listAddrs, s.listInterfaces
	var hosts []netip.Addr
	if s.bind != nil {
		s.bind.mu.Lock()
		hosts = append(hosts, s.bind.hosts...)
		s.bind.mu.Unlock()
	}
	s.mu.Unlock()
	addrs, err := listAddrs()
	if err != nil {
		return err
	}
	own := map[netip.Addr]struct{}{}
	for _, a := range addrs {
		n, ok := a.(*net.IPNet) // all InterfaceAddrs gives
		if !ok {
			continue
		}
		// Loopback and link-local stay inside anyway, see forwardable.
		if addr, ok := netip.AddrFromSlice(n.IP); ok && forwardable(addr.Unmap()) {
			own[addr.Unmap()] = struct{}{}
		}
	}
	var hotspot6 *netip.Prefix
	for _, host := range hosts {
		if host.Is6() {
			if p, ok := hotspotNet6(addrs, host); ok {
				hotspot6 = &p
			}
		}
	}
	changed := !maps.Equal(*s.local.Load(), own)
	if old := s.hotspot6.Load(); (old == nil) != (hotspot6 == nil) || old != nil && hotspot6 != nil && *old != *hotspot6 {
		changed = true
	}
	s.hotspot6.Store(hotspot6)
	if listInterfaces != nil {
		if ifaces, err := listInterfaces(); err == nil {
			nets := bridgeNetsOf(ifaces)
			if old := s.bridgeNets.Load(); old == nil || !slices.Equal(*old, nets) {
				changed = true
			}
			s.bridgeNets.Store(&nets)
		}
	}
	onLink := onLinkOf(addrs)
	s.onLink.Store(&onLink)
	s.local.Store(&own)
	s.closeBlocked() // a new network can make an open connection's destination local
	if changed {
		// A connection opened to an address that has since become the iPhone's own (a new
		// cellular address, say) ends now, not whenever it idles out. UDP and ping check
		// every packet, so only TCP needs this.
		s.mu.Lock()
		var closing []io.Closer
		for c, to := range s.tcpTo {
			if !s.leaves(to) {
				closing = append(closing, c)
			}
		}
		s.mu.Unlock()
		for _, c := range closing {
			c.Close()
		}
	}
	return nil
}
