// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

package naive

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	mdns "github.com/miekg/dns"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	xdns "github.com/xtls/xray-core/app/dns/types"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"google.golang.org/protobuf/proto"
)

const (
	// idleTimeout is how long an engine nobody refers to or uses stays up. A core restart (a network change, a
	// reload) builds new handlers within seconds, and they find the engine, with its warm connections, still there.
	idleTimeout = 60 * time.Second
	// maxConcurrentStarts bounds engines starting at once: a latency probe of a whole subscription asks for
	// dozens, and every engine is a native thread pool and tens of megabytes.
	maxConcurrentStarts = 4

	// androidHTTP2ReceiveWindow replaces the library's 128 MiB HTTP/2 window on Android, where a few
	// streams on a slow link would otherwise hold more memory than the whole app is allowed.
	androidHTTP2ReceiveWindow = 8 << 20
)

var errLeaseReleased = errors.New("naive: the outbound is closed")

// client is what the pool needs of the cronet NaiveClient; tests replace it.
type client interface {
	DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error)
	Close() error
}

// connectionCloser is what the cronet NaiveClient offers besides client: dropping every connection of the engine
// (HTTP/2 and QUIC sessions, streams included) while the engine itself stays up. It is a separate interface so the
// fake clients of the tests need not have it.
type connectionCloser interface {
	CloseAllConnections()
}

// CloseAllConnections drops every connection of every started engine, the open streams too, and makes the next
// stream open a new session. Warm engines outlive a core restart (idleTimeout), and their sessions are bound to the
// network that was current when they were made, so the core calls this when the network changes.
func CloseAllConnections() { defaultPool.closeAllConnections() }

func (p *pool) closeAllConnections() {
	p.mu.Lock()
	var clients []client
	for _, e := range p.engines {
		if e.client != nil {
			clients = append(clients, e.client)
		}
	}
	p.mu.Unlock()
	// Outside the lock: closing a connection calls back into the engine's threads, which must not wait for the pool.
	// Under nativeMu: cronet's CloseAllConnections walks the native engines with no lock against Close, which
	// destroys them, so an engine reaching its idle close meanwhile would be used after it was freed.
	p.nativeMu.Lock()
	defer p.nativeMu.Unlock()
	for _, c := range clients {
		if cc, ok := c.(connectionCloser); ok {
			cc.CloseAllConnections()
		}
	}
}

// CloseIdleEngines closes at once every started engine nobody holds and no stream uses, instead of after the idle
// time. A latency probe calls it when its instance is closed: it may have started an engine per naive server, and
// each is a native thread pool and tens of megabytes. An engine the running core holds stays.
func CloseIdleEngines() { defaultPool.closeIdle() }

func (p *pool) closeIdle() {
	p.mu.Lock()
	var clients []client
	for key, e := range p.engines {
		if e.refs > 0 || e.inflight > 0 || e.client == nil || e.starting != nil {
			continue
		}
		clients = append(clients, e.client)
		e.client = nil
		e.cancelIdleLocked()
		delete(p.engines, key)
	}
	p.mu.Unlock()
	p.nativeMu.Lock()
	defer p.nativeMu.Unlock()
	for _, c := range clients {
		_ = c.Close()
	}
}

// engineSpec is everything a factory needs to make and start one client.
type engineSpec struct {
	Config *Config
	// Dialer opens the sockets of the engine (to the server) and DNS answers the names the engine itself asks for.
	Dialer N.Dialer
	DNS    func(ctx context.Context, request *mdns.Msg) *mdns.Msg
	// ReceiveWindow is the stream window in bytes, 0 for the library's own default.
	ReceiveWindow uint64
}

// factory makes and starts a client for a spec. It is a variable so tests can run the pool without cronet; the
// default is the build's platform factory (engine_cronet.go, or the stub that reports the missing support).
var factory = platformFactory

// defaultPool is the pool every handler of the process uses.
var defaultPool = newPool()

type timer interface{ Stop() bool }

// engineKey identifies the engines that can be shared: same server, credentials, protocol, headers and the same
// socket options (a dialerProxy chain or a bound interface leads somewhere else).
type engineKey [sha256.Size]byte

// makeKey fingerprints a config and the socket options its outbound dials with.
func makeKey(cfg *Config, sockopt *internet.SocketConfig) engineKey {
	marshal := proto.MarshalOptions{Deterministic: true}
	h := sha256.New()
	for _, m := range []proto.Message{cfg, sockopt} {
		var b []byte
		if m != nil && !isNilMessage(m) {
			b, _ = marshal.Marshal(m) // cannot fail for these messages
		}
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(b)))
		h.Write(n[:])
		h.Write(b)
	}
	var key engineKey
	h.Sum(key[:0])
	return key
}

func isNilMessage(m proto.Message) bool { return !m.ProtoReflect().IsValid() }

// receiveWindow is the stream receive window for an engine: the configured one, else the platform's default.
func receiveWindow(cfg *Config, goos string) uint64 {
	if cfg.GetReceiveWindow() != 0 {
		return cfg.GetReceiveWindow()
	}
	if goos == "android" && !cfg.GetQuic() {
		return androidHTTP2ReceiveWindow
	}
	return 0
}

// pool shares engines between the handlers (and probe instances) that talk to the same server.
//
// A handler takes a lease when it is created and drops it when it is closed. The engine behind a lease is started
// by the first stream that needs it, and stays while the lease is held or a stream is open. Once neither is true it
// is closed after idleTimeout, unless a lease for the same key turns up first (a restarting core builds its
// handlers anew).
type pool struct {
	mu      sync.Mutex
	engines map[engineKey]*engine
	// nativeMu keeps a client's Close (which destroys its native engines) from running while CloseAllConnections
	// walks them. Never taken under mu.
	nativeMu sync.Mutex

	startSlots chan struct{}
	idle       time.Duration
	// start makes the client of an engine; afterFunc is time.AfterFunc. Tests replace both.
	start     func(engineSpec) (client, error)
	afterFunc func(time.Duration, func()) timer
}

func newPool() *pool {
	return &pool{
		engines:    make(map[engineKey]*engine),
		startSlots: make(chan struct{}, maxConcurrentStarts),
		idle:       idleTimeout,
		start:      func(spec engineSpec) (client, error) { return factory(spec) },
		afterFunc:  func(d time.Duration, f func()) timer { return time.AfterFunc(d, f) },
	}
}

// size is the number of engines the pool knows (started or not).
func (p *pool) size() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.engines)
}

// chainDialer is the way of an outbound to its next hop (see parentDialer). Tests replace it.
type chainDialer interface {
	Dial(ctx context.Context, dest xnet.Destination) (stat.Connection, error)
	SetOutboundGateway(ctx context.Context, ob *session.Outbound)
}

// dialEnv is the part of a running Xray instance an engine reaches: the instance's DNS and the outbound handler's
// dialer (the way into a dialerProxy chain). It is swapped for the newest one whenever a stream starts, so an
// engine that outlives its instance never dials through a closed one.
type dialEnv struct {
	dns    xdns.Client
	dialer chainDialer
}

type engine struct {
	pool    *pool
	key     engineKey
	cfg     *Config
	sockopt *internet.SocketConfig
	env     atomic.Pointer[dialEnv]

	// Guarded by pool.mu.
	refs     int // leases
	inflight int // streams in use
	client   client
	starting *startCall
	idle     timer
	gen      uint64 // identifies the armed idle timer, so one that already fired for an older state does nothing
}

// startCall is one start of an engine; callers wait on done.
type startCall struct {
	done    chan struct{}
	err     error
	aborted bool // every caller gave up before the start began
	waiters int  // guarded by pool.mu
}

// lease is one handler's reference to an engine.
type lease struct {
	engine   *engine
	released atomic.Bool
	env      *dialEnv // the last environment this lease gave the engine; guarded by pool.mu
}

// acquire registers one more holder of the engine for key, creating the (not yet started) engine if needed.
func (p *pool) acquire(key engineKey, cfg *Config, sockopt *internet.SocketConfig) *lease {
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.engines[key]
	if e == nil {
		e = &engine{pool: p, key: key, cfg: cfg, sockopt: sockopt}
		p.engines[key] = e
	}
	e.refs++
	e.cancelIdleLocked()
	return &lease{engine: e}
}

// release drops the handler's reference. It is safe to call more than once.
func (l *lease) release() {
	if l.released.Swap(true) {
		return
	}
	e := l.engine
	e.pool.mu.Lock()
	defer e.pool.mu.Unlock()
	e.refs--
	// The handler is closed, and so is the Xray instance it belonged to: Chromium reconnecting a session of the warm
	// engine must not dial through that instance. Only this lease's own environment goes; one that a newer handler
	// stored stays. This runs under pool.mu, as does the store in use, so a stream that is starting is either
	// stored before the clear (and cleared) or sees the released lease and never stores.
	if l.env != nil {
		e.env.CompareAndSwap(l.env, nil)
	}
	e.settleLocked()
}

// use returns the started engine's client and a function to call when the stream ends. env becomes the engine's
// view of the running instance. The first caller starts the engine; the others wait for that start.
func (l *lease) use(ctx context.Context, env *dialEnv) (client, func(), error) {
	e := l.engine
	p := e.pool
	p.mu.Lock()
	for {
		if l.released.Load() {
			p.mu.Unlock()
			return nil, nil, errLeaseReleased
		}
		if e.client != nil {
			e.inflight++
			c := e.client
			l.env = env
			e.env.Store(env)
			p.mu.Unlock()
			return c, e.finish, nil
		}
		call := e.starting
		if call == nil {
			call = &startCall{done: make(chan struct{})}
			e.starting = call
			go e.runStart(call)
		}
		call.waiters++
		p.mu.Unlock()

		select {
		case <-call.done:
			p.mu.Lock()
			call.waiters--
			if call.err != nil && !call.aborted {
				p.mu.Unlock()
				return nil, nil, call.err
			}
		case <-ctx.Done():
			p.mu.Lock()
			call.waiters--
			p.mu.Unlock()
			return nil, nil, ctx.Err()
		}
	}
}

// finish ends one stream.
func (e *engine) finish() {
	e.pool.mu.Lock()
	defer e.pool.mu.Unlock()
	e.inflight--
	e.settleLocked()
}

// runStart starts the engine on behalf of every caller waiting in use. It runs on its own goroutine: a caller that
// gives up must not cancel the start the others wait for, and the start itself cannot be cancelled.
func (e *engine) runStart(call *startCall) {
	p := e.pool
	p.startSlots <- struct{}{}
	defer func() { <-p.startSlots }()

	p.mu.Lock()
	if call.waiters == 0 {
		// Everybody gave up while the start waited for a slot (a probe that timed out): do not start for nobody.
		call.aborted = true
		e.endStartLocked(call, nil, nil)
		p.mu.Unlock()
		return
	}
	p.mu.Unlock()

	c, err := p.start(engineSpec{
		Config:        e.cfg,
		Dialer:        newDialer(&e.env, e.sockopt),
		DNS:           newResolver(&e.env),
		ReceiveWindow: receiveWindow(e.cfg, runtime.GOOS),
	})

	p.mu.Lock()
	e.endStartLocked(call, c, err)
	p.mu.Unlock()
}

func (e *engine) endStartLocked(call *startCall, c client, err error) {
	e.starting = nil
	call.err = err
	if err == nil && c != nil {
		e.client = c
	}
	close(call.done)
	e.settleLocked()
}

// settleLocked decides what an engine nobody holds becomes: gone when it never started, on the idle timer when it
// did. Holders and streams in flight keep it as it is.
func (e *engine) settleLocked() {
	if e.refs > 0 || e.inflight > 0 {
		return
	}
	p := e.pool
	switch {
	case e.client == nil && e.starting == nil:
		if p.engines[e.key] == e {
			delete(p.engines, e.key)
		}
	case e.client != nil && e.idle == nil:
		e.gen++
		gen := e.gen
		e.idle = p.afterFunc(p.idle, func() { e.expire(gen) })
	}
}

func (e *engine) cancelIdleLocked() {
	if e.idle != nil {
		e.idle.Stop()
		e.idle = nil
	}
	e.gen++
}

// expire closes the engine when its idle time has really passed: nobody took a lease or opened a stream since the
// timer with this generation was armed.
func (e *engine) expire(gen uint64) {
	p := e.pool
	p.mu.Lock()
	if e.gen != gen || e.refs > 0 || e.inflight > 0 || e.client == nil {
		p.mu.Unlock()
		return
	}
	c := e.client
	e.client, e.idle = nil, nil
	if p.engines[e.key] == e {
		delete(p.engines, e.key)
	}
	p.mu.Unlock()
	p.nativeMu.Lock()
	defer p.nativeMu.Unlock()
	_ = c.Close()
}
