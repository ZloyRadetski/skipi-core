// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

package naive

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	"github.com/xtls/xray-core/features/dns"
)

// fakeDNS is Xray's DNS feature answering from a table and recording every lookup.
type fakeDNS struct {
	mu      sync.Mutex
	answers map[string][]net.IP
	err     error
	options []dns.IPOption
	domains []string
	block   chan struct{} // when set, a lookup waits for it to be closed
}

func (f *fakeDNS) Type() interface{} { return dns.ClientType() }
func (f *fakeDNS) Start() error      { return nil }
func (f *fakeDNS) Close() error      { return nil }

func (f *fakeDNS) LookupIP(domain string, option dns.IPOption) ([]net.IP, uint32, error) {
	if f.block != nil {
		<-f.block
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.domains = append(f.domains, domain)
	f.options = append(f.options, option)
	if f.err != nil {
		return nil, 0, f.err
	}
	var out []net.IP
	for _, ip := range f.answers[domain] {
		if (ip.To4() != nil && option.IPv4Enable) || (ip.To4() == nil && option.IPv6Enable) {
			out = append(out, ip)
		}
	}
	if len(out) == 0 {
		return nil, 0, dns.ErrEmptyResponse
	}
	return out, 300, nil
}

func (f *fakeDNS) lookups() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.domains...)
}

// fakeClient stands in for the cronet client.
type fakeClient struct {
	id     int
	dial   func(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error)
	closed atomic.Bool
	dials  atomic.Int64
}

func (c *fakeClient) DialContext(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
	c.dials.Add(1)
	if c.closed.Load() {
		return nil, net.ErrClosed
	}
	if c.dial == nil {
		return nil, net.ErrClosed
	}
	return c.dial(ctx, network, dest)
}

func (c *fakeClient) Close() error {
	c.closed.Store(true)
	return nil
}

// fakeFactory counts engine starts and keeps every client it made.
type fakeFactory struct {
	mu      sync.Mutex
	clients []*fakeClient
	specs   []engineSpec
	err     error
	hold    chan struct{} // when set, a start waits for it to be closed
	running atomic.Int64
	peak    atomic.Int64
	dial    func(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error)
}

func (f *fakeFactory) start(spec engineSpec) (client, error) {
	now := f.running.Add(1)
	defer f.running.Add(-1)
	for {
		peak := f.peak.Load()
		if now <= peak || f.peak.CompareAndSwap(peak, now) {
			break
		}
	}
	if f.hold != nil {
		<-f.hold
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	c := &fakeClient{id: len(f.clients) + 1, dial: f.dial}
	f.clients = append(f.clients, c)
	f.specs = append(f.specs, spec)
	return c, nil
}

func (f *fakeFactory) started() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.clients)
}

func (f *fakeFactory) client(i int) *fakeClient {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.clients[i]
}

// fakeClock is the pool's timer: nothing fires until the test says so.
type fakeClock struct {
	mu     sync.Mutex
	timers []*fakeTimer
}

type fakeTimer struct {
	d       time.Duration
	f       func()
	stopped bool
	fired   bool
	clock   *fakeClock
}

func (c *fakeClock) afterFunc(d time.Duration, f func()) timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &fakeTimer{d: d, f: f, clock: c}
	c.timers = append(c.timers, t)
	return t
}

func (t *fakeTimer) Stop() bool {
	t.clock.mu.Lock()
	defer t.clock.mu.Unlock()
	was := !t.stopped && !t.fired
	t.stopped = true
	return was
}

// pending is the timers that are armed.
func (c *fakeClock) pending() []*fakeTimer {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []*fakeTimer
	for _, t := range c.timers {
		if !t.stopped && !t.fired {
			out = append(out, t)
		}
	}
	return out
}

// fire runs every armed timer, as if its time had come, and reports how many ran.
func (c *fakeClock) fire() int {
	armed := c.pending()
	for _, t := range armed {
		c.mu.Lock()
		if t.stopped || t.fired {
			c.mu.Unlock()
			continue
		}
		t.fired = true
		c.mu.Unlock()
		t.f()
	}
	return len(armed)
}

// newTestPool is a pool whose starts and timers the test drives.
func newTestPool(t *testing.T) (*pool, *fakeFactory, *fakeClock) {
	t.Helper()
	f := &fakeFactory{}
	clock := &fakeClock{}
	p := newPool()
	p.start = f.start
	p.afterFunc = clock.afterFunc
	return p, f, clock
}

// swapFactory makes the package-level factory (the seam the handlers use) the fake for one test.
func swapFactory(t *testing.T, f *fakeFactory) {
	t.Helper()
	prev := factory
	factory = f.start
	t.Cleanup(func() { factory = prev })
}

// swapPool gives the handlers of one test a pool of their own.
func swapPool(t *testing.T, p *pool) {
	t.Helper()
	prev := defaultPool
	defaultPool = p
	t.Cleanup(func() { defaultPool = prev })
}

// listenTCP is a local listener that accepts and keeps connections until the test ends.
func listenTCP(t *testing.T) (*net.TCPListener, chan net.Conn) {
	t.Helper()
	l, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	accepted := make(chan net.Conn, 16)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	t.Cleanup(func() {
		_ = l.Close()
		for {
			select {
			case c := <-accepted:
				_ = c.Close()
			default:
				return
			}
		}
	})
	return l, accepted
}
