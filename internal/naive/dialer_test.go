// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

package naive

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// fakeChain is the outbound handler's internet.Dialer a dialerProxy chain goes through.
type fakeChain struct {
	dests []xnet.Destination
	conn  net.Conn
	err   error
	gates int
}

func (f *fakeChain) Dial(ctx context.Context, dest xnet.Destination) (stat.Connection, error) {
	f.dests = append(f.dests, dest)
	if f.err != nil {
		return nil, f.err
	}
	return f.conn, nil
}
func (f *fakeChain) DestIpAddress() net.IP                                        { return nil }
func (f *fakeChain) SetOutboundGateway(ctx context.Context, ob *session.Outbound) { f.gates++ }

func newTestDialer(env *dialEnv, sockopt *internet.SocketConfig) N.Dialer {
	var ptr atomic.Pointer[dialEnv]
	if env != nil {
		ptr.Store(env)
	}
	return newDialer(&ptr, sockopt)
}

func TestDialerResolvesFQDNThroughXrayDNS(t *testing.T) {
	l, accepted := listenTCP(t)
	port := uint16(l.Addr().(*net.TCPAddr).Port)
	fake := &fakeDNS{answers: map[string][]net.IP{"naive.example.com": {net.ParseIP("127.0.0.1")}}}
	d := newTestDialer(&dialEnv{dns: fake}, nil)

	conn, err := d.DialContext(context.Background(), "tcp", M.ParseSocksaddrHostPort("naive.example.com", port))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	select {
	case c := <-accepted:
		c.Close()
	case <-time.After(5 * time.Second):
		t.Fatal("the listener saw no connection")
	}
	if got := fake.lookups(); len(got) != 1 || got[0] != "naive.example.com" {
		t.Fatalf("lookups = %v, want the server name once", got)
	}
}

func TestDialerFastPathReturnsRawTCPConn(t *testing.T) {
	l, _ := listenTCP(t)
	port := uint16(l.Addr().(*net.TCPAddr).Port)
	fake := &fakeDNS{answers: map[string][]net.IP{"naive.example.com": {net.ParseIP("127.0.0.1")}}}
	d := newTestDialer(&dialEnv{dns: fake}, nil)

	conn, err := d.DialContext(context.Background(), "tcp", M.ParseSocksaddrHostPort("naive.example.com", port))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// cronet dups the descriptor of a *net.TCPConn; anything else costs a relay through a socket pair.
	if _, ok := conn.(*net.TCPConn); !ok {
		t.Fatalf("conn is %T, want *net.TCPConn", conn)
	}
}

func TestDialerIPLiteralSkipsDNS(t *testing.T) {
	l, _ := listenTCP(t)
	fake := &fakeDNS{}
	d := newTestDialer(&dialEnv{dns: fake}, nil)
	conn, err := d.DialContext(context.Background(), "tcp", M.SocksaddrFromNet(l.Addr()))
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if got := fake.lookups(); len(got) != 0 {
		t.Fatalf("lookups = %v for an IP address", got)
	}
}

func TestDialerTriesTheNextAddress(t *testing.T) {
	l, _ := listenTCP(t)
	port := uint16(l.Addr().(*net.TCPAddr).Port)
	// ::1 has nothing listening (or no IPv6 at all); the dialer must go on to the next address.
	fake := &fakeDNS{answers: map[string][]net.IP{"naive.example.com": {net.ParseIP("::1"), net.ParseIP("127.0.0.1")}}}
	d := newTestDialer(&dialEnv{dns: fake}, nil)
	conn, err := d.DialContext(context.Background(), "tcp", M.ParseSocksaddrHostPort("naive.example.com", port))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	conn.Close()
}

func TestDialerReportsLastErrorWhenEveryAddressFails(t *testing.T) {
	l, _ := listenTCP(t)
	port := uint16(l.Addr().(*net.TCPAddr).Port)
	_ = l.Close()
	fake := &fakeDNS{answers: map[string][]net.IP{"naive.example.com": {net.ParseIP("127.0.0.1")}}}
	d := newTestDialer(&dialEnv{dns: fake}, nil)
	if _, err := d.DialContext(context.Background(), "tcp", M.ParseSocksaddrHostPort("naive.example.com", port)); err == nil {
		t.Fatal("dial to a closed port succeeded")
	}
}

func TestDialerDNSFailure(t *testing.T) {
	fake := &fakeDNS{err: errors.New("no such host")}
	d := newTestDialer(&dialEnv{dns: fake}, nil)
	_, err := d.DialContext(context.Background(), "tcp", M.ParseSocksaddrHostPort("naive.example.com", 443))
	if err == nil {
		t.Fatal("dial succeeded without an address")
	}
}

func TestDialerHonoursTheDomainStrategy(t *testing.T) {
	tests := []struct {
		name       string
		strategy   internet.DomainStrategy
		wantV4     bool
		wantV6     bool
		wantLookup int // lookups when the first one answers nothing
	}{
		{"as is", internet.DomainStrategy_AS_IS, true, true, 1},
		{"ipv4 only", internet.DomainStrategy_USE_IP4, true, false, 1},
		{"ipv6 only", internet.DomainStrategy_USE_IP6, false, true, 1},
		{"ipv4 then ipv6", internet.DomainStrategy_USE_IP46, true, false, 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeDNS{answers: map[string][]net.IP{}}
			d := newTestDialer(&dialEnv{dns: fake}, &internet.SocketConfig{DomainStrategy: tc.strategy})
			_, _ = d.DialContext(context.Background(), "tcp", M.ParseSocksaddrHostPort("naive.example.com", 443))
			fake.mu.Lock()
			defer fake.mu.Unlock()
			if len(fake.options) != tc.wantLookup {
				t.Fatalf("lookups = %d, want %d", len(fake.options), tc.wantLookup)
			}
			if got := fake.options[0]; got.IPv4Enable != tc.wantV4 || got.IPv6Enable != tc.wantV6 {
				t.Fatalf("first lookup asked v4=%v v6=%v, want v4=%v v6=%v", got.IPv4Enable, got.IPv6Enable, tc.wantV4, tc.wantV6)
			}
		})
	}
}

func TestDialerDNSLookupObeysContext(t *testing.T) {
	fake := &fakeDNS{block: make(chan struct{})}
	defer close(fake.block)
	d := newTestDialer(&dialEnv{dns: fake}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := d.DialContext(ctx, "tcp", M.ParseSocksaddrHostPort("naive.example.com", 443))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline exceeded", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("the dial waited for the DNS lookup after the context ended")
	}
}

func TestDialerUsesTheDialerProxyChain(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	chain := &fakeChain{conn: client}
	fake := &fakeDNS{}
	d := newTestDialer(&dialEnv{dns: fake, dialer: chain}, &internet.SocketConfig{DialerProxy: "hop"})

	conn, err := d.DialContext(context.Background(), "tcp", M.ParseSocksaddrHostPort("naive.example.com", 8443))
	if err != nil {
		t.Fatal(err)
	}
	if conn != client {
		t.Fatal("the chain's connection was not returned as it is")
	}
	if len(chain.dests) != 1 {
		t.Fatalf("chain dialed %d times", len(chain.dests))
	}
	got := chain.dests[0]
	if got.Network != xnet.Network_TCP || got.Port != 8443 || !got.Address.Family().IsDomain() || got.Address.Domain() != "naive.example.com" {
		t.Fatalf("chain destination = %v, want tcp:naive.example.com:8443 (the next hop resolves the name)", got)
	}
	if got := fake.lookups(); len(got) != 0 {
		t.Fatalf("local DNS was used for a chained dial: %v", got)
	}
}

func TestDialerChainErrorIsReturned(t *testing.T) {
	want := errors.New("hop down")
	d := newTestDialer(&dialEnv{dialer: &fakeChain{err: want}}, &internet.SocketConfig{DialerProxy: "hop"})
	if _, err := d.DialContext(context.Background(), "tcp", M.ParseSocksaddrHostPort("naive.example.com", 443)); !errors.Is(err, want) {
		t.Fatalf("err = %v, want %v", err, want)
	}
}

func TestDialerQUICGetsAConnectedUDPConn(t *testing.T) {
	server, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	port := uint16(server.LocalAddr().(*net.UDPAddr).Port)
	fake := &fakeDNS{answers: map[string][]net.IP{"naive.example.com": {net.ParseIP("127.0.0.1")}}}
	d := newTestDialer(&dialEnv{dns: fake}, nil)

	conn, err := d.DialContext(context.Background(), "udp", M.ParseSocksaddrHostPort("naive.example.com", port))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// cronet dups the descriptor of a *net.UDPConn it finds through the sing wrappers, and Chromium sends on it
	// without an address, so the socket must be connected and report its real local address.
	udp, ok := N.CastReader[*net.UDPConn](conn)
	if !ok || udp == nil {
		t.Fatalf("conn is %T: cronet cannot reach a *net.UDPConn through it", conn)
	}
	if got := conn.RemoteAddr().String(); got != server.LocalAddr().String() {
		t.Fatalf("remote = %s, want %s", got, server.LocalAddr())
	}
	local, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || local.IP.IsUnspecified() || local.Port == 0 {
		t.Fatalf("local address %v is not the connected socket's", conn.LocalAddr())
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write on the connected socket: %v", err)
	}
	_ = server.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 16)
	n, from, err := server.ReadFromUDP(buf)
	if err != nil || string(buf[:n]) != "ping" {
		t.Fatalf("server read %q, %v", buf[:n], err)
	}
	if from.Port != local.Port {
		t.Fatalf("datagram came from port %d, the conn says %d", from.Port, local.Port)
	}
}

func TestDialerQUICThroughTheChain(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	chain := &fakeChain{conn: b}
	d := newTestDialer(&dialEnv{dialer: chain}, &internet.SocketConfig{DialerProxy: "hop"})
	conn, err := d.DialContext(context.Background(), "udp", M.ParseSocksaddrHostPort("naive.example.com", 443))
	if err != nil {
		t.Fatal(err)
	}
	if conn != b || chain.dests[0].Network != xnet.Network_UDP {
		t.Fatalf("conn %T, dests %v", conn, chain.dests)
	}
}

func TestDialerRejectsOtherNetworks(t *testing.T) {
	d := newTestDialer(&dialEnv{dns: &fakeDNS{}}, nil)
	if _, err := d.DialContext(context.Background(), "unix", M.ParseSocksaddrHostPort("x", 1)); err == nil {
		t.Fatal("a unix network was accepted")
	}
	if _, err := d.ListenPacket(context.Background(), M.ParseSocksaddrHostPort("x", 1)); err == nil {
		t.Fatal("ListenPacket must be unsupported")
	}
}

func TestDialerWithoutEnvironmentFails(t *testing.T) {
	d := newTestDialer(nil, nil)
	if _, err := d.DialContext(context.Background(), "tcp", M.ParseSocksaddrHostPort("naive.example.com", 443)); err == nil {
		t.Fatal("a dial before any outbound attached succeeded")
	}
}

func TestDialerFollowsTheNewestEnvironment(t *testing.T) {
	l, _ := listenTCP(t)
	port := uint16(l.Addr().(*net.TCPAddr).Port)
	stale := &fakeDNS{err: errors.New("instance closed")}
	fresh := &fakeDNS{answers: map[string][]net.IP{"naive.example.com": {net.ParseIP("127.0.0.1")}}}

	var ptr atomic.Pointer[dialEnv]
	ptr.Store(&dialEnv{dns: stale})
	d := newDialer(&ptr, nil)
	if _, err := d.DialContext(context.Background(), "tcp", M.ParseSocksaddrHostPort("naive.example.com", port)); err == nil {
		t.Fatal("stale environment answered")
	}
	ptr.Store(&dialEnv{dns: fresh})
	conn, err := d.DialContext(context.Background(), "tcp", M.ParseSocksaddrHostPort("naive.example.com", port))
	if err != nil {
		t.Fatalf("dial after the environment changed: %v", err)
	}
	conn.Close()
}

// raceDialer is a dialer whose per-address dialling the test scripts.
func raceDialer(dial func(ctx context.Context, ip net.IP) (net.Conn, error)) (N.Dialer, *fakeDNS) {
	fake := &fakeDNS{answers: map[string][]net.IP{"naive.example.com": {net.ParseIP("2001:db8::1"), net.ParseIP("192.0.2.1")}}}
	d := newTestDialer(&dialEnv{dns: fake}, nil).(*dialer)
	d.dialAddress = func(ctx context.Context, env *dialEnv, nw xnet.Network, ip net.IP, port uint16) (net.Conn, error) {
		return dial(ctx, ip)
	}
	return d, fake
}

func TestDialerRacesAHangingAddress(t *testing.T) {
	var cancelled atomic.Bool
	hung := make(chan struct{})
	d, _ := raceDialer(func(ctx context.Context, ip net.IP) (net.Conn, error) {
		if ip.To4() == nil { // the blackholed IPv6 address
			<-ctx.Done()
			cancelled.Store(true)
			close(hung)
			return nil, ctx.Err()
		}
		c, _ := net.Pipe()
		return c, nil
	})
	start := time.Now()
	conn, err := d.DialContext(context.Background(), "tcp", M.ParseSocksaddrHostPort("naive.example.com", 443))
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if elapsed < raceDelay/2 || elapsed > 2*time.Second {
		t.Fatalf("dial took %v, want about %v", elapsed, raceDelay)
	}
	select {
	case <-hung:
	case <-time.After(2 * time.Second):
		t.Fatal("the losing attempt was not cancelled")
	}
}

func TestDialerClosesALoserThatConnectsAnyway(t *testing.T) {
	loser, loserPeer := net.Pipe()
	defer loserPeer.Close()
	d, _ := raceDialer(func(ctx context.Context, ip net.IP) (net.Conn, error) {
		if ip.To4() == nil {
			<-ctx.Done() // cancelled, but the socket was made at the same moment
			return loser, nil
		}
		c, _ := net.Pipe()
		return c, nil
	})
	conn, err := d.DialContext(context.Background(), "tcp", M.ParseSocksaddrHostPort("naive.example.com", 443))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	loserPeer.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := loserPeer.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("the loser's connection was not closed: %v", err)
	}
}

func TestDialerStartsTheNextAddressAtOnceWhenOneFails(t *testing.T) {
	d, _ := raceDialer(func(ctx context.Context, ip net.IP) (net.Conn, error) {
		if ip.To4() == nil {
			return nil, errors.New("network is unreachable")
		}
		c, _ := net.Pipe()
		return c, nil
	})
	start := time.Now()
	conn, err := d.DialContext(context.Background(), "tcp", M.ParseSocksaddrHostPort("naive.example.com", 443))
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if elapsed := time.Since(start); elapsed > raceDelay/2 {
		t.Fatalf("dial took %v after an immediate failure, want no wait", elapsed)
	}
}

func TestDialerRaceReportsTheLastErrorAndObeysTheContext(t *testing.T) {
	d, _ := raceDialer(func(ctx context.Context, ip net.IP) (net.Conn, error) {
		return nil, errors.New("refused " + ip.String())
	})
	_, err := d.DialContext(context.Background(), "tcp", M.ParseSocksaddrHostPort("naive.example.com", 443))
	if err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("err = %v", err)
	}

	d, _ = raceDialer(func(ctx context.Context, ip net.IP) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := d.DialContext(ctx, "tcp", M.ParseSocksaddrHostPort("naive.example.com", 443)); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want the context's", err)
	}
}
