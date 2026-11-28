// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

package naive

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	xdns "github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/transport/internet"
)

// attemptTimeout bounds one address while another is left to try, so a dead first address of a name does not
// eat the whole connect budget. The last address gets what the context allows.
const attemptTimeout = 6 * time.Second

// dialer is the N.Dialer of an engine: it opens the sockets cronet runs the HTTP/2 or HTTP/3 session over, to the
// naive server.
//
// cronet hands it the server as a name: its own fake DNS answers the engine's lookup of the server name with a
// placeholder and never asks the resolver, so resolving is this dialer's job and goes through Xray's DNS (which
// knows the config's DNS servers, hosts and fake DNS). Then there are two ways to open the socket:
//
//   - Plain: internet.DialSystem with the outbound's socket options, so the desktop egress controller (link
//     binding, link merging) and sockopt (mark, interface, ...) apply. Over an ordinary TCP socket it returns the
//     bare *net.TCPConn, and cronet dups its descriptor and takes the socket over: the fast path, no relay. UDP
//     (QUIC) is returned as a connected *net.UDPConn for the same reason.
//   - Chain: with a dialerProxy the connection must leave through another outbound, so the handler's own
//     internet.Dialer is used with the unresolved name. That connection is a pipe, not a socket: cronet relays it
//     through a socket pair, which costs CPU but is the only way through a chain.
type dialer struct {
	env     *atomic.Pointer[dialEnv]
	sockopt *internet.SocketConfig
}

func newDialer(env *atomic.Pointer[dialEnv], sockopt *internet.SocketConfig) N.Dialer {
	return &dialer{env: env, sockopt: sockopt}
}

func (d *dialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("naive: listening for packets is not supported")
}

func (d *dialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	var nw xnet.Network
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		nw = xnet.Network_TCP
	case N.NetworkUDP:
		nw = xnet.Network_UDP
	default:
		return nil, fmt.Errorf("naive: unsupported network %q", network)
	}
	env := d.env.Load()
	if env == nil {
		return nil, errors.New("naive: the engine has no outbound to dial through")
	}
	if d.sockopt.GetDialerProxy() != "" {
		return d.dialChain(ctx, env, nw, destination)
	}
	return d.dialSystem(ctx, env, nw, destination)
}

func destinationOf(nw xnet.Network, address xnet.Address, port uint16) xnet.Destination {
	return xnet.Destination{Address: address, Port: xnet.Port(port), Network: nw}
}

// dialChain dials through the outbound named by dialerProxy, which resolves the name itself.
func (d *dialer) dialChain(ctx context.Context, env *dialEnv, nw xnet.Network, destination M.Socksaddr) (net.Conn, error) {
	if env.dialer == nil {
		return nil, errors.New("naive: the outbound has no dialer for its dialerProxy")
	}
	var address xnet.Address
	if destination.IsFqdn() {
		address = xnet.DomainAddress(destination.Fqdn)
	} else {
		address = xnet.IPAddress(destination.Addr.AsSlice())
	}
	dest := destinationOf(nw, address, destination.Port)
	// The outbound handler's Dial reads the session's outbound (sendThrough), so there has to be one.
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: dest, Name: protocolName}})
	conn, err := env.dialer.Dial(ctx, dest)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// dialSystem resolves the name and dials the addresses in turn.
func (d *dialer) dialSystem(ctx context.Context, env *dialEnv, nw xnet.Network, destination M.Socksaddr) (net.Conn, error) {
	ips, err := d.resolve(ctx, env, destination)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for i, ip := range ips {
		attempt, cancel := ctx, context.CancelFunc(func() {})
		if i < len(ips)-1 {
			attempt, cancel = context.WithTimeout(ctx, attemptTimeout)
		}
		conn, err := d.dialIP(attempt, env, nw, ip, destination.Port)
		cancel()
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	if lastErr == nil {
		lastErr = xdns.ErrEmptyResponse
	}
	return nil, lastErr
}

func (d *dialer) dialIP(ctx context.Context, env *dialEnv, nw xnet.Network, ip net.IP, port uint16) (net.Conn, error) {
	dest := destinationOf(nw, xnet.IPAddress(ip), port)
	ob := &session.Outbound{Target: dest, Name: protocolName}
	if env.dialer != nil {
		env.dialer.SetOutboundGateway(ctx, ob) // sendThrough, when the outbound has one
	}
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{ob})
	conn, err := internet.DialSystem(ctx, dest, d.sockopt)
	if err != nil {
		return nil, err
	}
	if nw == xnet.Network_UDP {
		return connectedUDP(conn, dest)
	}
	return conn, nil
}

// resolve turns the destination into addresses to dial, through Xray's DNS for a name.
func (d *dialer) resolve(ctx context.Context, env *dialEnv, destination M.Socksaddr) ([]net.IP, error) {
	if !destination.IsFqdn() {
		return []net.IP{destination.Addr.Unmap().AsSlice()}, nil
	}
	if env.dns == nil {
		return nil, errors.New("naive: the engine has no DNS to resolve the server name")
	}
	strategy := d.sockopt.GetDomainStrategy()
	v4, v6 := true, true
	if strategy.HasStrategy() {
		v4, v6 = strategy.PreferIP4(), strategy.PreferIP6()
	}
	ips, err := lookupIP(ctx, env.dns, destination.Fqdn, xdns.IPOption{IPv4Enable: v4, IPv6Enable: v6})
	if (err != nil || len(ips) == 0) && strategy.HasFallback() {
		ips, err = lookupIP(ctx, env.dns, destination.Fqdn, xdns.IPOption{IPv4Enable: strategy.FallbackIP4(), IPv6Enable: strategy.FallbackIP6()})
	}
	if err != nil {
		return nil, fmt.Errorf("naive: resolve %s: %w", destination.Fqdn, err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("naive: resolve %s: %w", destination.Fqdn, xdns.ErrEmptyResponse)
	}
	return ips, nil
}

// lookupIP asks Xray's DNS, which takes no context, without outliving the caller's.
func lookupIP(ctx context.Context, c xdns.Client, domain string, option xdns.IPOption) ([]net.IP, error) {
	if ctx.Done() == nil {
		ips, _, err := c.LookupIP(domain, option)
		return ips, err
	}
	type result struct {
		ips []net.IP
		err error
	}
	out := make(chan result, 1)
	go func() {
		ips, _, err := c.LookupIP(domain, option)
		out <- result{ips, err}
	}()
	select {
	case r := <-out:
		return r.ips, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// udpConn is a connected UDP socket that cronet can take over: sing's CastReader finds the *net.UDPConn through
// Upstream, and the addresses are the connected socket's own (the Go socket made for ListenPacket does not know them).
type udpConn struct {
	*net.UDPConn
	local, remote *net.UDPAddr
}

func (c *udpConn) LocalAddr() net.Addr     { return c.local }
func (c *udpConn) RemoteAddr() net.Addr    { return c.remote }
func (c *udpConn) Upstream() any           { return c.UDPConn }
func (c *udpConn) ReaderReplaceable() bool { return true }
func (c *udpConn) WriterReplaceable() bool { return true }

// connectedUDP turns what internet.DialSystem returns for UDP into a connected socket cronet can use.
//
// DialSystem returns a *net.PacketConnWrapper around an unconnected *net.UDPConn from ListenPacket (the transports
// of Xray send with WriteTo). Chromium writes to the descriptor it is given without an address, and wants the
// socket's own address, so the socket is connected here. Anything that is not such a socket (a chain's pipe, a
// wrapped socket) is returned as it is and relayed.
func connectedUDP(conn net.Conn, dest xnet.Destination) (net.Conn, error) {
	wrapper, ok := conn.(*xnet.PacketConnWrapper)
	if !ok {
		return conn, nil
	}
	sock, ok := wrapper.PacketConn.(*net.UDPConn)
	if !ok {
		return conn, nil
	}
	remote, ok := netip.AddrFromSlice(dest.Address.IP())
	if !ok {
		_ = conn.Close()
		return nil, fmt.Errorf("naive: %v is not an IP address", dest.Address)
	}
	remoteAddr := netip.AddrPortFrom(remote.Unmap(), uint16(dest.Port))
	local, err := connectUDPSocket(sock, remoteAddr)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("naive: connect the UDP socket to %v: %w", remoteAddr, err)
	}
	return &udpConn{
		UDPConn: sock,
		local:   net.UDPAddrFromAddrPort(local),
		remote:  net.UDPAddrFromAddrPort(remoteAddr),
	}, nil
}
