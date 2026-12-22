// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

package naive

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/transport/internet"
)

func testConfig(address string) *Config { return &Config{Address: address, Port: 443} }

func acquire(p *pool, cfg *Config, sockopt *internet.SocketConfig) *lease {
	return p.acquire(makeKey(cfg, sockopt), cfg, sockopt)
}

func mustUse(t *testing.T, l *lease) (client, func()) {
	t.Helper()
	c, done, err := l.use(context.Background(), &dialEnv{})
	if err != nil {
		t.Fatalf("use: %v", err)
	}
	return c, done
}

// useOnce opens and ends one stream, so the engine is started and has nothing in flight.
func useOnce(t *testing.T, l *lease) client {
	t.Helper()
	c, done := mustUse(t, l)
	done()
	return c
}

func TestPoolStartsEngineLazily(t *testing.T) {
	p, f, _ := newTestPool(t)
	l := acquire(p, testConfig("a.example.com"), nil)
	if f.started() != 0 {
		t.Fatal("acquiring a lease started an engine")
	}
	mustUse(t, l)
	if f.started() != 1 {
		t.Fatalf("started = %d, want 1", f.started())
	}
}

func TestPoolReusesEngineForTheSameKey(t *testing.T) {
	p, f, _ := newTestPool(t)
	a := acquire(p, testConfig("a.example.com"), nil)
	b := acquire(p, testConfig("a.example.com"), nil)
	ca, _ := mustUse(t, a)
	cb, _ := mustUse(t, b)
	if ca != cb {
		t.Fatal("two handlers of one config got different engines")
	}
	if f.started() != 1 {
		t.Fatalf("started = %d, want 1", f.started())
	}
}

func TestPoolSeparatesDifferentKeys(t *testing.T) {
	p, f, _ := newTestPool(t)
	cfgQUIC := testConfig("a.example.com")
	cfgQUIC.Quic = true
	leases := []*lease{
		acquire(p, testConfig("a.example.com"), nil),
		acquire(p, testConfig("b.example.com"), nil),
		acquire(p, cfgQUIC, nil),
		acquire(p, testConfig("a.example.com"), &internet.SocketConfig{DialerProxy: "hop"}),
	}
	seen := map[client]bool{}
	for _, l := range leases {
		c, _ := mustUse(t, l)
		seen[c] = true
	}
	if len(seen) != 4 || f.started() != 4 {
		t.Fatalf("engines = %d, started = %d, want 4 each", len(seen), f.started())
	}
}

func TestMakeKey(t *testing.T) {
	base := &Config{Address: "a", Port: 1, Headers: map[string]string{"A": "1", "B": "2", "C": "3"}}
	same := &Config{Address: "a", Port: 1, Headers: map[string]string{"C": "3", "B": "2", "A": "1"}}
	if makeKey(base, nil) != makeKey(same, nil) {
		t.Fatal("header order changed the key")
	}
	if makeKey(base, nil) != makeKey(base, &internet.SocketConfig{}) {
		t.Fatal("empty socket options are not the same as none")
	}
	variants := map[string]*Config{
		"address":     {Address: "b", Port: 1, Headers: base.Headers},
		"port":        {Address: "a", Port: 2, Headers: base.Headers},
		"user":        {Address: "a", Port: 1, User: "u", Pass: "p", Headers: base.Headers},
		"quic":        {Address: "a", Port: 1, Quic: true, Headers: base.Headers},
		"server name": {Address: "a", Port: 1, ServerName: "s", Headers: base.Headers},
		"headers":     {Address: "a", Port: 1, Headers: map[string]string{"A": "1"}},
		"concurrency": {Address: "a", Port: 1, InsecureConcurrency: 3, Headers: base.Headers},
		"window":      {Address: "a", Port: 1, ReceiveWindow: 1 << 20, Headers: base.Headers},
	}
	for name, cfg := range variants {
		if makeKey(cfg, nil) == makeKey(base, nil) {
			t.Errorf("%s does not change the key", name)
		}
	}
	if makeKey(base, &internet.SocketConfig{DialerProxy: "x"}) == makeKey(base, nil) {
		t.Error("dialerProxy does not change the key")
	}
	if makeKey(base, &internet.SocketConfig{DialerProxy: "x"}) == makeKey(base, &internet.SocketConfig{DialerProxy: "y"}) {
		t.Error("two dialerProxy tags share a key")
	}
	if makeKey(base, &internet.SocketConfig{Mark: 5}) == makeKey(base, nil) {
		t.Error("socket options (mark) do not change the key")
	}
}

func TestPoolClosesIdleEngineAfterTimeout(t *testing.T) {
	p, f, clock := newTestPool(t)
	l := acquire(p, testConfig("a.example.com"), nil)
	_, done := mustUse(t, l)
	done()
	if len(clock.pending()) != 0 {
		t.Fatal("an engine with a handler was put on the idle timer")
	}
	l.release()
	timers := clock.pending()
	if len(timers) != 1 || timers[0].d != 60*time.Second {
		t.Fatalf("idle timers = %v, want one of 60s", timers)
	}
	if f.client(0).closed.Load() {
		t.Fatal("engine closed before the idle time passed")
	}
	clock.fire()
	if !f.client(0).closed.Load() {
		t.Fatal("engine still open after the idle time")
	}
	if p.size() != 0 {
		t.Fatalf("pool keeps %d entries after the idle close", p.size())
	}
	// A later handler of the same config starts a fresh engine.
	l2 := acquire(p, testConfig("a.example.com"), nil)
	mustUse(t, l2)
	if f.started() != 2 {
		t.Fatalf("started = %d, want 2", f.started())
	}
}

func TestPoolNeverStartedEngineLeavesNothingBehind(t *testing.T) {
	p, f, clock := newTestPool(t)
	l := acquire(p, testConfig("a.example.com"), nil)
	l.release()
	clock.fire()
	if p.size() != 0 || f.started() != 0 {
		t.Fatalf("size = %d, started = %d", p.size(), f.started())
	}
}

func TestPoolReacquireCancelsIdleClose(t *testing.T) {
	p, f, clock := newTestPool(t)
	first := acquire(p, testConfig("a.example.com"), nil)
	c1 := useOnce(t, first)
	first.release()
	if len(clock.pending()) != 1 {
		t.Fatal("the idle timer is not armed after the last handler left")
	}
	second := acquire(p, testConfig("a.example.com"), nil)
	if len(clock.pending()) != 0 {
		t.Fatal("the idle timer is still armed after a handler came back")
	}
	clock.fire()
	c2 := useOnce(t, second)
	if c1 != c2 || f.client(0).closed.Load() || f.started() != 1 {
		t.Fatal("the engine did not survive a core restart within the idle time")
	}
}

func TestPoolStaleTimerDoesNotCloseARevivedEngine(t *testing.T) {
	p, f, clock := newTestPool(t)
	first := acquire(p, testConfig("a.example.com"), nil)
	useOnce(t, first)
	first.release()
	stale := clock.pending()[0]
	second := acquire(p, testConfig("a.example.com"), nil)
	useOnce(t, second)
	stale.f() // a timer that already left its queue when the handler came back
	if f.client(0).closed.Load() {
		t.Fatal("a stale idle timer closed an engine that has a handler again")
	}
}

func TestPoolWaitsForStreamsInFlightBeforeIdleClose(t *testing.T) {
	p, f, clock := newTestPool(t)
	l := acquire(p, testConfig("a.example.com"), nil)
	_, done := mustUse(t, l)
	l.release()
	clock.fire()
	if f.client(0).closed.Load() {
		t.Fatal("engine closed under a stream in flight")
	}
	done()
	if len(clock.pending()) != 1 {
		t.Fatal("the idle timer was not armed again when the last stream ended")
	}
	clock.fire()
	if !f.client(0).closed.Load() {
		t.Fatal("engine not closed after the last stream ended")
	}
}

func TestPoolReleaseIsIdempotent(t *testing.T) {
	p, _, _ := newTestPool(t)
	a := acquire(p, testConfig("a.example.com"), nil)
	b := acquire(p, testConfig("a.example.com"), nil)
	a.release()
	a.release()
	if p.size() != 1 {
		t.Fatalf("size = %d: a double release dropped the other handler's reference", p.size())
	}
	if _, _, err := b.use(context.Background(), &dialEnv{}); err != nil {
		t.Fatal(err)
	}
}

func TestPoolUseAfterReleaseFails(t *testing.T) {
	p, f, _ := newTestPool(t)
	l := acquire(p, testConfig("a.example.com"), nil)
	l.release()
	if _, _, err := l.use(context.Background(), &dialEnv{}); err == nil {
		t.Fatal("a released lease started an engine")
	}
	if f.started() != 0 {
		t.Fatal("engine started for a released lease")
	}
}

func TestPoolStartFailureIsNotCached(t *testing.T) {
	p, f, _ := newTestPool(t)
	f.err = errors.New("boom")
	l := acquire(p, testConfig("a.example.com"), nil)
	if _, _, err := l.use(context.Background(), &dialEnv{}); err == nil || err.Error() != "boom" {
		t.Fatalf("err = %v, want boom", err)
	}
	f.mu.Lock()
	f.err = nil
	f.mu.Unlock()
	_, done, err := l.use(context.Background(), &dialEnv{})
	if err != nil {
		t.Fatalf("second try: %v", err)
	}
	done()
}

func TestPoolConcurrentUsersShareOneStart(t *testing.T) {
	p, f, _ := newTestPool(t)
	f.hold = make(chan struct{})
	l := acquire(p, testConfig("a.example.com"), nil)

	const users = 16
	results := make(chan client, users)
	for range users {
		go func() {
			c, done, err := l.use(context.Background(), &dialEnv{})
			if err != nil {
				results <- nil
				return
			}
			done()
			results <- c
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(f.hold)
	var first client
	for range users {
		c := <-results
		if c == nil {
			t.Fatal("a user failed")
		}
		if first == nil {
			first = c
		} else if c != first {
			t.Fatal("users got different engines")
		}
	}
	if f.started() != 1 {
		t.Fatalf("started = %d, want 1", f.started())
	}
}

func TestPoolLimitsConcurrentStarts(t *testing.T) {
	p, f, _ := newTestPool(t)
	f.hold = make(chan struct{})

	const engines = 12
	var wg sync.WaitGroup
	for i := range engines {
		l := acquire(p, testConfig("host"+string(rune('a'+i))+".example.com"), nil)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, done, err := l.use(context.Background(), &dialEnv{}); err == nil {
				done()
			}
		}()
	}
	deadline := time.Now().Add(5 * time.Second)
	for f.running.Load() < maxConcurrentStarts && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond) // the rest must be waiting, not starting
	if got := f.running.Load(); got != maxConcurrentStarts {
		t.Fatalf("running starts = %d, want %d", got, maxConcurrentStarts)
	}
	close(f.hold)
	wg.Wait()
	if f.peak.Load() > maxConcurrentStarts {
		t.Fatalf("peak concurrent starts = %d, limit %d", f.peak.Load(), maxConcurrentStarts)
	}
	if f.started() != engines {
		t.Fatalf("started = %d, want %d", f.started(), engines)
	}
}

func TestPoolStarterThatGivesUpDoesNotFailTheOthers(t *testing.T) {
	p, f, _ := newTestPool(t)
	// Fill every start slot so the next start has to wait for one.
	f.hold = make(chan struct{})
	for i := range maxConcurrentStarts {
		l := acquire(p, testConfig("busy"+string(rune('a'+i))+".example.com"), nil)
		go func() { _, _, _ = l.use(context.Background(), &dialEnv{}) }()
	}
	for f.running.Load() < maxConcurrentStarts {
		time.Sleep(time.Millisecond)
	}

	l := acquire(p, testConfig("late.example.com"), nil)
	giveUp, cancel := context.WithCancel(context.Background())
	firstErr := make(chan error, 1)
	go func() {
		_, _, err := l.use(giveUp, &dialEnv{})
		firstErr <- err
	}()
	time.Sleep(20 * time.Millisecond)
	second := make(chan error, 1)
	go func() {
		_, done, err := l.use(context.Background(), &dialEnv{})
		if err == nil {
			done()
		}
		second <- err
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()
	if err := <-firstErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("first caller err = %v, want context.Canceled", err)
	}
	close(f.hold)
	if err := <-second; err != nil {
		t.Fatalf("the second caller inherited the first caller's cancellation: %v", err)
	}
}

func TestPoolUseHonoursContextWhileWaitingForAStart(t *testing.T) {
	p, f, _ := newTestPool(t)
	f.hold = make(chan struct{})
	defer close(f.hold)
	l := acquire(p, testConfig("a.example.com"), nil)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, _, err := l.use(ctx, &dialEnv{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline exceeded", err)
	}
}

func TestPoolUseAttachesTheNewestEnvironment(t *testing.T) {
	p, _, _ := newTestPool(t)
	l := acquire(p, testConfig("a.example.com"), nil)
	one, two := &dialEnv{}, &dialEnv{}
	_, done, _ := l.use(context.Background(), one)
	done()
	if l.engine.env.Load() != one {
		t.Fatal("first environment not attached")
	}
	_, done, _ = l.use(context.Background(), two)
	done()
	if l.engine.env.Load() != two {
		t.Fatal("a later Process did not replace the stale environment of an older instance")
	}
}

// Handlers come and go while streams open and end; no stream may meet a closed engine and no engine may leak.
func TestPoolRefcountRaces(t *testing.T) {
	p, f, clock := newTestPool(t)
	// Idle timers fire at once, the harshest schedule.
	p.afterFunc = func(d time.Duration, fn func()) timer {
		tm := clock.afterFunc(d, fn)
		go func() { clock.fire() }()
		return tm
	}
	cfg := testConfig("a.example.com")
	var used atomic.Int64
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 200 {
				l := acquire(p, cfg, nil)
				c, done, err := l.use(context.Background(), &dialEnv{})
				if err != nil {
					t.Errorf("use: %v", err)
					return
				}
				if fc := c.(*fakeClient); fc.closed.Load() {
					t.Error("stream opened on a closed engine")
				}
				used.Add(1)
				done()
				l.release()
			}
		}()
	}
	wg.Wait()
	// An engine leaves the pool just before it is closed, so an empty pool alone does not mean all are closed.
	allClosed := func() bool {
		for i := range f.started() {
			if !f.client(i).closed.Load() {
				return false
			}
		}
		return true
	}
	for deadline := time.Now().Add(5 * time.Second); (p.size() != 0 || !allClosed()) && time.Now().Before(deadline); {
		clock.fire()
		time.Sleep(time.Millisecond)
	}
	for i := range f.started() {
		if !f.client(i).closed.Load() {
			t.Fatalf("engine %d leaked: still open with no handler", i)
		}
	}
	if p.size() != 0 {
		t.Fatalf("pool keeps %d entries", p.size())
	}
	if used.Load() != 16*200 {
		t.Fatalf("used = %d", used.Load())
	}
}

func TestReceiveWindowDefaults(t *testing.T) {
	tests := []struct {
		name string
		goos string
		cfg  *Config
		want uint64
	}{
		{"android http2", "android", &Config{}, 8 << 20},
		{"android quic", "android", &Config{Quic: true}, 0},
		{"desktop http2", "windows", &Config{}, 0},
		{"desktop quic", "linux", &Config{Quic: true}, 0},
		{"explicit wins on android", "android", &Config{ReceiveWindow: 3 << 20}, 3 << 20},
		{"explicit on desktop", "darwin", &Config{ReceiveWindow: 3 << 20}, 3 << 20},
	}
	for _, tc := range tests {
		if got := receiveWindow(tc.cfg, tc.goos); got != tc.want {
			t.Errorf("%s: window = %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestPoolPassesTheWindowAndAdaptersToTheFactory(t *testing.T) {
	p, f, _ := newTestPool(t)
	l := acquire(p, &Config{Address: "a.example.com", Port: 443, ReceiveWindow: 5 << 20}, nil)
	mustUse(t, l)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.specs[0].ReceiveWindow != 5<<20 || f.specs[0].Dialer == nil || f.specs[0].DNS == nil {
		t.Fatalf("spec = %+v", f.specs[0])
	}
}

// closerClient is a fake client that counts CloseAllConnections, as the cronet client has it.
type closerClient struct {
	*fakeClient
	closedAll atomic.Int64
}

func (c *closerClient) CloseAllConnections() { c.closedAll.Add(1) }

func TestPoolCloseAllConnectionsReachesStartedEngines(t *testing.T) {
	p, _, _ := newTestPool(t)
	made := map[string]*closerClient{}
	var mu sync.Mutex
	p.start = func(spec engineSpec) (client, error) {
		c := &closerClient{fakeClient: &fakeClient{}}
		mu.Lock()
		made[spec.Config.Address] = c
		mu.Unlock()
		return c, nil
	}
	started := acquire(p, testConfig("a.example.com"), nil)
	useOnce(t, started)
	_ = acquire(p, testConfig("b.example.com"), nil) // never started: nothing to close

	p.closeAllConnections()

	mu.Lock()
	defer mu.Unlock()
	if len(made) != 1 || made["a.example.com"].closedAll.Load() != 1 {
		t.Fatalf("started engines = %d, closed = %v", len(made), made)
	}
	if made["a.example.com"].closed.Load() {
		t.Fatal("the engine itself was closed, only its connections should go")
	}
	// A client without the method (the plain fake) is skipped without a panic.
	p2, _, _ := newTestPool(t)
	useOnce(t, acquire(p2, testConfig("c.example.com"), nil))
	p2.closeAllConnections()
}

func TestPoolReleaseClearsItsOwnEnvironmentOnly(t *testing.T) {
	p, _, _ := newTestPool(t)
	cfg := testConfig("a.example.com")
	one, two := &dialEnv{dns: &fakeDNS{}}, &dialEnv{dns: &fakeDNS{}}
	a := acquire(p, cfg, nil)
	b := acquire(p, cfg, nil)
	_, done, err := a.use(context.Background(), one)
	if err != nil {
		t.Fatal(err)
	}
	done()
	a.release()
	if a.engine.env.Load() != nil {
		t.Fatal("a closed handler's environment is still attached to the engine")
	}

	_, done, err = b.use(context.Background(), two)
	if err != nil {
		t.Fatal(err)
	}
	done()
	c := acquire(p, cfg, nil) // a restarted core's handler
	_, done, _ = c.use(context.Background(), one)
	done()
	b.release() // the older handler closing must not take away the newer one's environment
	if a.engine.env.Load() != one {
		t.Fatal("a handler's close cleared an environment that is not its own")
	}
}

// blockingCloserClient holds CloseAllConnections open until released and records whether Close ran meanwhile:
// cronet's CloseAllConnections walks the engines with no lock against Close, which destroys them.
type blockingCloserClient struct {
	*fakeClient
	inside       chan struct{}
	release      chan struct{}
	closing      atomic.Bool
	closedInside atomic.Bool
}

func (c *blockingCloserClient) CloseAllConnections() {
	c.closing.Store(true)
	close(c.inside)
	<-c.release
	c.closing.Store(false)
}

func (c *blockingCloserClient) Close() error {
	if c.closing.Load() {
		c.closedInside.Store(true)
	}
	return c.fakeClient.Close()
}

func TestPoolIdleCloseWaitsForCloseAllConnections(t *testing.T) {
	p, _, clock := newTestPool(t)
	c := &blockingCloserClient{fakeClient: &fakeClient{}, inside: make(chan struct{}), release: make(chan struct{})}
	p.start = func(engineSpec) (client, error) { return c, nil }
	l := acquire(p, testConfig("a.example.com"), nil)
	useOnce(t, l)
	l.release() // the engine is now on the idle timer

	closeAllDone := make(chan struct{})
	go func() { p.closeAllConnections(); close(closeAllDone) }()
	<-c.inside

	// The idle time runs out while the connections are being dropped.
	expired := make(chan struct{})
	go func() { clock.fire(); close(expired) }()
	select {
	case <-expired:
	case <-time.After(100 * time.Millisecond):
	}
	if c.closedInside.Load() {
		t.Fatal("the engine was closed (destroyed) while CloseAllConnections was still walking it")
	}
	close(c.release)
	<-closeAllDone
	<-expired
	if !c.closed.Load() {
		t.Fatal("the idle engine was never closed")
	}
}

// A latency probe of a subscription starts an engine per naive server; once the probe instances are closed nobody
// holds them, and each would keep its threads and tens of megabytes for the idle minute. closeIdle drops them at
// once, and leaves what a running core holds or a stream still uses.
func TestPoolCloseIdleDropsOnlyEnginesNobodyHolds(t *testing.T) {
	p, f, clock := newTestPool(t)
	probed := acquire(p, testConfig("probed.example.com"), nil)
	useOnce(t, probed)
	probed.release() // the probe instance closed: on the idle timer now

	held := acquire(p, testConfig("tunnel.example.com"), nil)
	useOnce(t, held) // the running core's handler

	streaming := acquire(p, testConfig("stream.example.com"), nil)
	_, done := mustUse(t, streaming)
	streaming.release() // released, but a stream is still open

	p.closeIdle()

	if !f.client(0).closed.Load() {
		t.Fatal("the engine nobody holds is still open")
	}
	if f.client(1).closed.Load() || f.client(2).closed.Load() {
		t.Fatal("an engine that is held or still streaming was closed")
	}
	if p.size() != 2 {
		t.Fatalf("pool keeps %d engines, want the 2 in use", p.size())
	}
	clock.fire() // the closed engine's idle timer, if still armed, must do nothing
	done()
	if f.started() != 3 {
		t.Fatalf("started = %d", f.started())
	}
}
