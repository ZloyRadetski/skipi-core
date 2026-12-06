// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

// Package naive is the NaiveProxy client as a native Xray outbound (`"protocol": "naive"`).
//
// NaiveProxy hides a proxy inside Chromium's own network stack: requests go out over HTTP/2 (or HTTP/3) CONNECT with
// the TLS and HTTP fingerprint of Chrome. The stack comes from cronet (github.com/sagernet/cronet-go): linked
// statically on Android, loaded at run time from libcronet next to the Core library on the desktop (build tag
// with_purego, see library.go). A build with neither still registers the outbound; its streams fail with
// "naive: not available in this build".
//
// The pieces:
//
//	conf.go      the JSON settings and their validation (needs patches/xray-naive, see its README)
//	outbound.go  the handler: one stream per connection, copied both ways
//	pool.go      engines (a running cronet client) shared by key, started lazily, closed when idle
//	dialer.go    how the engine opens its sockets: Xray's DNS, sockopt, the desktop egress, dialerProxy chains
//	resolver.go  the engine's own DNS lookups through Xray's DNS
//	library.go   finding libcronet on the desktop
package naive

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"

	M "github.com/sagernet/sing/common/metadata"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xerrors "github.com/xtls/xray-core/common/errors"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

func init() {
	common.Must(common.RegisterConfig((*Config)(nil), createHandler))
}

// Handler is the outbound proxy of one naive server.
type Handler struct {
	config          *Config
	sockopt         *internet.SocketConfig
	usesDialerProxy bool

	dns    dns.Client
	policy policy.Manager
	lease  *lease

	envOnce sync.Once
	env     *dialEnv

	// Per-outbound traffic counters (outbound>>>TAG>>>traffic>>>uplink/downlink), resolved once on the first stream.
	instance    *core.Instance
	counterOnce sync.Once
	uplink      stats.Counter
	downlink    stats.Counter
}

var (
	_ common.Closable = (*Handler)(nil)

	errNoTarget = errors.New("naive: target not specified")
	errUDP      = errors.New("naive: UDP is not supported")
)

// createHandler builds the handler of an outbound; the core's features it needs arrive when they exist.
func createHandler(ctx context.Context, config interface{}) (interface{}, error) {
	h := &Handler{config: config.(*Config), instance: core.FromContext(ctx)}
	if stream, ok := session.StreamSettingsFromContext(ctx).(*internet.MemoryStreamConfig); ok && stream != nil {
		h.sockopt = stream.SocketSettings
	}
	if err := core.RequireFeatures(ctx, func(d dns.Client, pm policy.Manager) error {
		h.init(d, pm, defaultPool)
		return nil
	}); err != nil {
		return nil, err
	}
	return h, nil
}

// newHandler is createHandler with its dependencies given.
func newHandler(config *Config, sockopt *internet.SocketConfig, d dns.Client, pm policy.Manager, p *pool) *Handler {
	h := &Handler{config: config, sockopt: sockopt}
	h.init(d, pm, p)
	return h
}

func (h *Handler) init(d dns.Client, pm policy.Manager, p *pool) {
	h.dns, h.policy = d, pm
	h.usesDialerProxy = h.sockopt.GetDialerProxy() != ""
	h.lease = p.acquire(makeKey(h.config, h.sockopt), h.config, h.sockopt)
}

// Close drops the handler's hold on its engine; the engine itself goes after the idle time. Streams in flight finish.
func (h *Handler) Close() error {
	if h.lease != nil {
		h.lease.release()
	}
	return nil
}

// Process opens one stream through the naive server to the target and copies both ways until either side ends.
//
// There is no half-close: the stream cronet gives has no way to end only the upload. When the client has sent
// everything, the response gets the policy's DownlinkOnly time to finish, as with Xray's other outbounds that cannot
// half-close (HTTP).
func (h *Handler) Process(ctx context.Context, link *transport.Link, dialer internet.Dialer) error {
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 {
		return errNoTarget
	}
	ob := outbounds[len(outbounds)-1]
	if !ob.Target.IsValid() {
		return errNoTarget
	}
	ob.Name = protocolName
	ob.CanSpliceCopy = 3 // the stream is no socket of ours
	if ob.Target.Network == xnet.Network_UDP {
		return errUDP
	}
	if h.lease == nil {
		return errors.New("naive: the outbound is not ready")
	}

	h.envOnce.Do(func() { h.env = &dialEnv{dns: h.dns, dialer: dialer} })
	cl, done, err := h.lease.use(ctx, h.env)
	if err != nil {
		return xerrors.New("failed to start the naive engine").Base(err)
	}
	defer done()

	conn, err := cl.DialContext(ctx, "tcp", socksaddr(ob.Target))
	if err != nil {
		return xerrors.New("failed to open a naive stream to ", ob.Target).Base(err)
	}
	defer conn.Close()
	if !h.usesDialerProxy {
		// With a dialerProxy the outbound's own Dial already counts the bytes on the wire to the next hop, so
		// counting the stream as well would count the traffic twice.
		h.counterOnce.Do(func() { h.uplink, h.downlink = h.trafficCounters(ob.Tag) })
		if h.uplink != nil || h.downlink != nil {
			conn = &stat.CounterConnection{Connection: conn, ReadCounter: h.downlink, WriteCounter: h.uplink}
		}
	}
	xerrors.LogInfo(ctx, "naive stream opened to ", ob.Target, " through ", h.config.Address)

	sessionPolicy := h.policy.ForLevel(0)
	var newCtx context.Context
	var newCancel context.CancelFunc
	if session.TimeoutOnlyFromContext(ctx) {
		newCtx, newCancel = context.WithCancel(context.Background())
	}
	ctx, cancel := context.WithCancel(ctx)
	timer := signal.CancelAfterInactivity(ctx, func() {
		cancel()
		if newCancel != nil {
			newCancel()
		}
	}, sessionPolicy.Timeouts.ConnectionIdle)

	requestDone := func() error {
		defer timer.SetTimeout(sessionPolicy.Timeouts.DownlinkOnly)
		return buf.Copy(link.Reader, buf.NewWriter(conn), buf.UpdateActivity(timer))
	}
	responseDone := func() error {
		defer timer.SetTimeout(sessionPolicy.Timeouts.UplinkOnly)
		reader := newChunkReader(conn)
		// Here, on the goroutine that reads: the large buffer goes back only when no read can use it.
		defer reader.release()
		return buf.Copy(reader, link.Writer, buf.UpdateActivity(timer))
	}
	if newCtx != nil {
		ctx = newCtx
	}

	responseDonePost := task.OnSuccess(responseDone, task.Close(link.Writer))
	if err := task.Run(ctx, requestDone, responseDonePost); err != nil {
		return xerrors.New("connection ends").Base(err)
	}
	return nil
}

const (
	// chunkStart is the size of the first read of a stream: an idle stream holds no more than xray's own buffer.
	chunkStart = buf.Size
	// chunkMax is the largest read. Every Read of a cronet stream is a mutex, a semaphore, a call into the native
	// library and a round trip through a channel, so a download in 8 KiB reads (what buf.NewReader makes) spends
	// more time on that than on the data; 32 KiB cuts it by four.
	chunkMax = 32 << 10
)

// chunkReader reads the stream in big pieces and hands them on as xray buffers.
//
// The read buffer starts small and becomes chunkMax once a read fills it, so a stream that carries a download gets
// the big reads and one that carries a few small answers never holds more than chunkStart. The large buffer comes
// from a pool and goes back with release, when the stream ends. The data is
// copied once, out of the read buffer into pooled xray buffers (buf.Size each), which the writer owns and releases.
// There is one read per ReadMultiBuffer call, so the writer's pace is still the reader's: nothing is read ahead.
type chunkReader struct {
	conn   net.Conn
	tmp    []byte
	pooled *[]byte // the large buffer tmp is, once taken from the pool
	err    error   // an error that came with data, returned after it
}

var chunkBuffers = sync.Pool{New: func() any { b := make([]byte, chunkMax); return &b }}

// Seams for the large pooled read buffer, so tests can count them.
var (
	takeChunkBuffer   = func() *[]byte { return chunkBuffers.Get().(*[]byte) }
	returnChunkBuffer = func(b *[]byte) { chunkBuffers.Put(b) }
)

// release gives the large read buffer back to the pool. The reader must not be read after it.
func (r *chunkReader) release() {
	if r.pooled != nil {
		returnChunkBuffer(r.pooled)
		r.pooled, r.tmp = nil, nil
	}
}

func newChunkReader(conn net.Conn) *chunkReader { return &chunkReader{conn: conn} }

// ReadMultiBuffer implements buf.Reader.
func (r *chunkReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if r.err != nil {
		return nil, r.err
	}
	if r.tmp == nil {
		r.tmp = make([]byte, chunkStart)
	}
	n, err := r.conn.Read(r.tmp)
	var mb buf.MultiBuffer
	if n > 0 {
		mb = buf.MergeBytes(nil, r.tmp[:n])
		if n == len(r.tmp) && r.pooled == nil {
			r.pooled = takeChunkBuffer()
			r.tmp = *r.pooled
		}
	}
	if err != nil {
		if len(mb) > 0 {
			r.err = err
			return mb, nil
		}
		return nil, err
	}
	return mb, nil
}

// socksaddr is the target in the form cronet takes: a name stays a name (the server resolves it).
func socksaddr(dest xnet.Destination) M.Socksaddr {
	if dest.Address.Family().IsDomain() {
		return M.ParseSocksaddrHostPort(dest.Address.Domain(), uint16(dest.Port))
	}
	addr, _ := netip.AddrFromSlice(dest.Address.IP())
	return M.SocksaddrFrom(addr.Unmap(), uint16(dest.Port))
}

// trafficCounters returns the counters Xray's own outbounds count into, as app/proxyman/outbound does for the
// connections it dials: only when the policy asks for them and the stats feature exists. The stream carries the
// payload (what the app sends and receives); the bytes on the wire to the server are not visible, they belong to cronet.
func (h *Handler) trafficCounters(tag string) (uplink, downlink stats.Counter) {
	if tag == "" || h.instance == nil {
		return nil, nil
	}
	pm, _ := h.instance.GetFeature(policy.ManagerType()).(policy.Manager)
	sm, _ := h.instance.GetFeature(stats.ManagerType()).(stats.Manager)
	if pm == nil || sm == nil {
		return nil, nil
	}
	system := pm.ForSystem().Stats
	if system.OutboundUplink {
		if c, _ := sm.GetOrRegisterCounter("outbound>>>" + tag + ">>>traffic>>>uplink"); c != nil {
			uplink = c
		}
	}
	if system.OutboundDownlink {
		if c, _ := sm.GetOrRegisterCounter("outbound>>>" + tag + ">>>traffic>>>downlink"); c != nil {
			downlink = c
		}
	}
	return uplink, downlink
}
