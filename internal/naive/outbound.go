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
	"github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/policy"
	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xerrors "github.com/xtls/xray-core/common/errors"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"google.golang.org/protobuf/proto"
)

func init() {
	core.ProxyOutbounds[serial.GetMessageType((*Config)(nil))] = core.ProxyOutboundCreator{
		NewConfig: func() proto.Message { return new(Config) },
		Build:     createHandler,
	}
}

// Handler is the outbound proxy of one naive server.
type Handler struct {
	config          *Config
	sockopt         *internet.SocketConfig
	usesDialerProxy bool

	policy *policy.Instance
	lease  *lease
	env    *dialEnv

	// parent is the outbound this handler belongs to: its traffic counters (outbound>>>TAG>>>traffic>>>uplink and
	// downlink, there when the policy asks for them) and its way to dial. Nil in tests.
	parent *proxyman.Handler
}

var (
	_ common.Closable = (*Handler)(nil)
	_ proxy.Outbound  = (*Handler)(nil)

	errNoTarget = errors.New("naive: target not specified")
	errUDP      = errors.New("naive: UDP is not supported")
)

// createHandler builds the handler of an outbound.
func createHandler(ctx context.Context, config proto.Message) (proxy.Outbound, error) {
	instance := core.FromContext(ctx)
	parent := proxyman.FromContext(ctx)
	if instance == nil || parent == nil {
		return nil, errors.New("naive: the handler can only be created as an outbound of an instance")
	}
	h := newHandler(config.(*Config), parent.StreamSettings.SocketSettings, instance.DNS, instance.Policy,
		&parentDialer{parent}, defaultPool)
	h.parent = parent
	return h, nil
}

// newHandler is createHandler with its dependencies given.
func newHandler(config *Config, sockopt *internet.SocketConfig, d dns.Client, pm *policy.Instance, chain chainDialer, p *pool) *Handler {
	return &Handler{
		config:          config,
		sockopt:         sockopt,
		usesDialerProxy: sockopt.GetDialerProxy() != "",
		policy:          pm,
		lease:           p.acquire(makeKey(config, sockopt), config, sockopt),
		env:             &dialEnv{dns: d, dialer: chain},
	}
}

// parentDialer dials through the outbound a handler belongs to and counts the bytes of what it dials.
type parentDialer struct{ parent *proxyman.Handler }

func (d *parentDialer) SetOutboundGateway(ctx context.Context, ob *session.Outbound) {
	d.parent.SetOutboundGateway(ctx, ob)
}

func (d *parentDialer) Dial(ctx context.Context, dest xnet.Destination) (stat.Connection, error) {
	var conn stat.Connection
	var err error
	if dest.Network == xnet.Network_UDP {
		conn, err = d.parent.StreamSettings.FinalMask.DialUDP(ctx, dest)
	} else {
		conn, err = d.parent.Transport.Dial(ctx, dest)
	}
	if err != nil {
		return nil, err
	}
	return d.parent.WrapStatConn(conn), nil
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
func (h *Handler) Process(ctx context.Context, link *buf.Link) error {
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
	if !h.usesDialerProxy && h.parent != nil {
		// With a dialerProxy the bytes on the wire to the next hop are counted (see parentDialer), so counting the
		// stream as well would count the traffic twice. Without one the stream is all there is to count: the
		// sockets to the server belong to cronet.
		conn = h.parent.WrapStatConn(conn)
	}
	xerrors.LogInfo(ctx, "naive stream opened to ", ob.Target, " through ", h.config.Address)

	sessionPolicy := h.policy.ForLevel(0)
	ctx, cancel := context.WithCancel(ctx)
	timer := signal.CancelAfterInactivity(ctx, cancel, sessionPolicy.Timeouts.ConnectionIdle)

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
