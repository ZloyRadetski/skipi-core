// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

package naive

import (
	"sync/atomic"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

// testHandler is a handler on a pool of its own, with the default policy and a DNS table.
func testHandler(t *testing.T, cfg *Config, p *pool) *Handler {
	t.Helper()
	h := newHandler(cfg, nil, &fakeDNS{}, policy.DefaultManager{}, p)
	t.Cleanup(func() { _ = h.Close() })
	return h
}

// testLink is the two pipes of a dispatched connection: the test writes requests into up and reads
// responses out of down; Process sees the other ends.
type testLink struct {
	up   *pipe.Writer
	down *pipe.Reader
	link *transport.Link
}

func newTestLink() *testLink {
	ur, uw := pipe.New(pipe.WithSizeLimit(1 << 20))
	dr, dw := pipe.New(pipe.WithSizeLimit(1 << 20))
	return &testLink{up: uw, down: dr, link: &transport.Link{Reader: ur, Writer: dw}}
}

func processCtx(target xnet.Destination) context.Context {
	return session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: target}})
}

func tcpTarget(host string, port uint16) xnet.Destination {
	return xnet.TCPDestination(xnet.ParseAddress(host), xnet.Port(port))
}

func TestProcessRefusesUDP(t *testing.T) {
	f := &fakeFactory{}
	p, _, _ := newTestPool(t)
	p.start = f.start
	h := testHandler(t, testConfig("naive.example.com"), p)
	target := xnet.UDPDestination(xnet.ParseAddress("192.0.2.1"), 53)
	err := h.Process(processCtx(target), newTestLink().link, nil)
	if err == nil || !strings.Contains(err.Error(), "naive: UDP is not supported") {
		t.Fatalf("err = %v, want the UDP refusal", err)
	}
	if f.started() != 0 {
		t.Fatal("an engine was started for a UDP request")
	}
}

func TestProcessNeedsATarget(t *testing.T) {
	p, f, _ := newTestPool(t)
	h := testHandler(t, testConfig("naive.example.com"), p)
	err := h.Process(processCtx(xnet.Destination{}), newTestLink().link, nil)
	if err == nil || !strings.Contains(err.Error(), "target") {
		t.Fatalf("err = %v", err)
	}
	if f.started() != 0 {
		t.Fatal("an engine was started without a target")
	}
}

func TestProcessRelaysBothWays(t *testing.T) {
	p, f, _ := newTestPool(t)
	var gotNetwork string
	var gotDest M.Socksaddr
	server, remote := net.Pipe()
	f.dial = func(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
		gotNetwork, gotDest = network, dest
		return remote, nil
	}
	h := testHandler(t, testConfig("naive.example.com"), p)
	l := newTestLink()

	done := make(chan error, 1)
	go func() { done <- h.Process(processCtx(tcpTarget("example.org", 80)), l.link, nil) }()

	// The origin side: read the request, answer, close.
	go func() {
		defer server.Close()
		request := make([]byte, 4)
		if _, err := io.ReadFull(server, request); err != nil || string(request) != "ping" {
			t.Errorf("origin read %q, %v", request, err)
			return
		}
		_, _ = server.Write([]byte("pong"))
	}()

	if err := l.up.WriteMultiBuffer(buf.MergeBytes(nil, []byte("ping"))); err != nil {
		t.Fatal(err)
	}
	mb, err := l.down.ReadMultiBuffer()
	if err != nil {
		t.Fatal(err)
	}
	if got := string(readAll(mb)); got != "pong" {
		t.Fatalf("response = %q", got)
	}
	// Upstream finished: closing the request side lets Process end once the response side is done.
	_ = l.up.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Process = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Process did not return after both directions ended")
	}
	if gotNetwork != "tcp" || gotDest.Fqdn != "example.org" || gotDest.Port != 80 {
		t.Fatalf("stream opened to %s %v, want tcp example.org:80", gotNetwork, gotDest)
	}
}

func readAll(mb buf.MultiBuffer) []byte {
	var out []byte
	for _, b := range mb {
		out = append(out, b.Bytes()...)
	}
	buf.ReleaseMulti(mb)
	return out
}

func TestProcessPassesIPTargetsAsAddresses(t *testing.T) {
	p, f, _ := newTestPool(t)
	var gotDest M.Socksaddr
	f.dial = func(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
		gotDest = dest
		return nil, errors.New("stop here")
	}
	h := testHandler(t, testConfig("naive.example.com"), p)
	_ = h.Process(processCtx(tcpTarget("198.51.100.9", 8080)), newTestLink().link, nil)
	if gotDest.IsFqdn() || gotDest.Addr.String() != "198.51.100.9" || gotDest.Port != 8080 {
		t.Fatalf("destination = %v", gotDest)
	}
}

func TestProcessReportsAStreamThatCannotBeOpened(t *testing.T) {
	p, f, _ := newTestPool(t)
	f.dial = func(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
		return nil, errors.New("407 proxy authentication required")
	}
	h := testHandler(t, testConfig("naive.example.com"), p)
	err := h.Process(processCtx(tcpTarget("example.org", 80)), newTestLink().link, nil)
	if err == nil || !strings.Contains(err.Error(), "407") {
		t.Fatalf("err = %v, want the cause", err)
	}
}

func TestProcessReportsAnEngineThatCannotStart(t *testing.T) {
	p, f, _ := newTestPool(t)
	f.err = errors.New("naive: libcronet.dll not found at C:\\app\\libcronet.dll")
	h := testHandler(t, testConfig("naive.example.com"), p)
	err := h.Process(processCtx(tcpTarget("example.org", 80)), newTestLink().link, nil)
	if err == nil || !strings.Contains(err.Error(), "libcronet.dll not found") {
		t.Fatalf("err = %v", err)
	}
}

func TestProcessEndsWhenTheContextIsCancelled(t *testing.T) {
	p, f, _ := newTestPool(t)
	server, remote := net.Pipe()
	defer server.Close()
	f.dial = func(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) { return remote, nil }
	h := testHandler(t, testConfig("naive.example.com"), p)
	l := newTestLink()

	ctx, cancel := context.WithCancel(processCtx(tcpTarget("example.org", 80)))
	done := make(chan error, 1)
	go func() { done <- h.Process(ctx, l.link, nil) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Process did not end after the context was cancelled")
	}
	// The stream is closed: the origin side sees the end.
	_ = server.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := server.Read(make([]byte, 1)); err == nil {
		t.Fatal("the stream is still open after Process returned")
	}
}

func TestProcessReusesTheEngine(t *testing.T) {
	p, f, _ := newTestPool(t)
	f.dial = func(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
		return nil, errors.New("closed")
	}
	h := testHandler(t, testConfig("naive.example.com"), p)
	for range 3 {
		_ = h.Process(processCtx(tcpTarget("example.org", 80)), newTestLink().link, nil)
	}
	if f.started() != 1 {
		t.Fatalf("started = %d, want 1", f.started())
	}
}

func TestProcessAttachesItsDialer(t *testing.T) {
	p, f, _ := newTestPool(t)
	f.dial = func(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
		return nil, errors.New("closed")
	}
	h := testHandler(t, testConfig("naive.example.com"), p)
	chain := &fakeChain{}
	_ = h.Process(processCtx(tcpTarget("example.org", 80)), newTestLink().link, chain)
	env := h.lease.engine.env.Load()
	if env == nil || env.dialer != chain || env.dns == nil {
		t.Fatalf("environment = %+v, want the handler's dialer and DNS", env)
	}
}

func TestHandlerCloseReleasesTheEngine(t *testing.T) {
	p, f, clock := newTestPool(t)
	f.dial = func(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
		return nil, errors.New("closed")
	}
	h := newHandler(testConfig("naive.example.com"), nil, &fakeDNS{}, policy.DefaultManager{}, p)
	_ = h.Process(processCtx(tcpTarget("example.org", 80)), newTestLink().link, nil)
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	if err := h.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if n := clock.fire(); n != 1 {
		t.Fatalf("idle timers = %d, want 1", n)
	}
	if !f.client(0).closed.Load() {
		t.Fatal("engine not closed after its last handler went away and the idle time passed")
	}
	// A handler that is closed refuses new streams.
	err := h.Process(processCtx(tcpTarget("example.org", 80)), newTestLink().link, nil)
	if err == nil {
		t.Fatal("Process on a closed handler succeeded")
	}
}

func TestHandlersOfOneConfigShareAnEngine(t *testing.T) {
	p, f, _ := newTestPool(t)
	f.dial = func(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
		return nil, errors.New("closed")
	}
	a := testHandler(t, testConfig("naive.example.com"), p)
	b := testHandler(t, testConfig("naive.example.com"), p)
	_ = a.Process(processCtx(tcpTarget("example.org", 80)), newTestLink().link, nil)
	_ = b.Process(processCtx(tcpTarget("example.org", 80)), newTestLink().link, nil)
	if f.started() != 1 {
		t.Fatalf("started = %d, want 1", f.started())
	}
}

func TestConcurrentProcessCallsOnOneHandler(t *testing.T) {
	p, f, _ := newTestPool(t)
	var mu sync.Mutex
	opened := 0
	f.dial = func(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
		mu.Lock()
		opened++
		mu.Unlock()
		return nil, errors.New("closed")
	}
	h := testHandler(t, testConfig("naive.example.com"), p)
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = h.Process(processCtx(tcpTarget("example.org", 80)), newTestLink().link, nil)
		}()
	}
	wg.Wait()
	if opened != 32 || f.started() != 1 {
		t.Fatalf("opened = %d, started = %d", opened, f.started())
	}
}

func TestProcessWithoutOutboundsReturnsTheNoTargetError(t *testing.T) {
	p, f, _ := newTestPool(t)
	h := testHandler(t, testConfig("naive.example.com"), p)
	err := h.Process(context.Background(), newTestLink().link, nil)
	if !errors.Is(err, errNoTarget) {
		t.Fatalf("err = %v, want %v", err, errNoTarget)
	}
	if f.started() != 0 {
		t.Fatal("an engine was started without a target")
	}
}

// dataStream is a stream that serves size bytes of a counting pattern, then ends.
type dataStream struct {
	net.Conn
	size, sent int
}

func (s *dataStream) Read(p []byte) (int, error) {
	if s.sent >= s.size {
		return 0, io.EOF
	}
	n := min(len(p), s.size-s.sent)
	for i := range n {
		p[i] = byte((s.sent + i) * 7)
	}
	s.sent += n
	return n, nil
}
func (s *dataStream) Write(p []byte) (int, error) { return len(p), nil }
func (s *dataStream) Close() error                { return nil }

func TestChunkReaderKeepsLargeTransfersIntact(t *testing.T) {
	const size = 5<<20 + 123
	r := newChunkReader(&dataStream{size: size})
	pos, reads := 0, 0
	for {
		mb, err := r.ReadMultiBuffer()
		for _, b := range mb {
			if b.Len() > buf.Size {
				t.Fatalf("buffer of %d bytes, want at most %d", b.Len(), buf.Size)
			}
			for _, c := range b.Bytes() {
				if c != byte(pos*7) {
					t.Fatalf("byte %d = %d, want %d", pos, c, byte(pos*7))
				}
				pos++
			}
		}
		buf.ReleaseMulti(mb)
		reads++
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if pos != size {
		t.Fatalf("got %d bytes, want %d", pos, size)
	}
	// 8 KiB reads would take 641 of them; the reader must have grown to the large chunk.
	if reads > size/chunkMax+10 {
		t.Fatalf("%d reads for %d bytes, the read size did not grow", reads, size)
	}
}

// dataThenError returns its last data together with the error, as io.Reader allows.
type dataThenError struct {
	net.Conn
	done bool
}

func (c *dataThenError) Read(p []byte) (int, error) {
	if c.done {
		return 0, io.ErrUnexpectedEOF
	}
	c.done = true
	return copy(p, "tail"), io.ErrUnexpectedEOF
}

func TestChunkReaderDeliversDataBeforeTheError(t *testing.T) {
	r := newChunkReader(&dataThenError{})
	mb, err := r.ReadMultiBuffer()
	if err != nil || string(readAll(mb)) != "tail" {
		t.Fatalf("first read = %q, %v", readAll(mb), err)
	}
	if _, err := r.ReadMultiBuffer(); err != io.ErrUnexpectedEOF {
		t.Fatalf("second read error = %v", err)
	}
}

func TestProcessDeliversALargeResponseIntact(t *testing.T) {
	p, f, _ := newTestPool(t)
	const size = 3<<20 + 5
	f.dial = func(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
		return &dataStream{size: size}, nil
	}
	h := testHandler(t, testConfig("naive.example.com"), p)
	l := newTestLink()
	done := make(chan error, 1)
	go func() { done <- h.Process(processCtx(tcpTarget("example.org", 80)), l.link, nil) }()

	pos := 0
	for pos < size {
		mb, err := l.down.ReadMultiBuffer()
		if err != nil {
			t.Fatalf("after %d bytes: %v", pos, err)
		}
		for _, b := range mb {
			for _, c := range b.Bytes() {
				if c != byte(pos*7) {
					t.Fatalf("byte %d = %d, want %d", pos, c, byte(pos*7))
				}
				pos++
			}
		}
		buf.ReleaseMulti(mb)
	}
	_ = l.up.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Process = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Process did not end")
	}
}

// BenchmarkDownlink measures the relay of the response side with the 32 KiB reads against xray's 8 KiB ones.
func BenchmarkDownlink(b *testing.B) {
	const size = 8 << 20
	for _, tc := range []struct {
		name string
		new  func(net.Conn) buf.Reader
	}{
		{"chunk", func(c net.Conn) buf.Reader { return newChunkReader(c) }},
		{"xray8k", func(c net.Conn) buf.Reader { return buf.NewReader(c) }},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.SetBytes(size)
			for range b.N {
				r := tc.new(&dataStream{size: size})
				for {
					mb, err := r.ReadMultiBuffer()
					buf.ReleaseMulti(mb)
					if err != nil {
						break
					}
				}
			}
		})
	}
}

// countChunkBuffers counts the large read buffers taken from and given back to the pool.
func countChunkBuffers(t *testing.T) (taken, returned *atomic.Int32) {
	t.Helper()
	taken, returned = new(atomic.Int32), new(atomic.Int32)
	origTake, origReturn := takeChunkBuffer, returnChunkBuffer
	takeChunkBuffer = func() *[]byte { taken.Add(1); return origTake() }
	returnChunkBuffer = func(b *[]byte) { returned.Add(1); origReturn(b) }
	t.Cleanup(func() { takeChunkBuffer, returnChunkBuffer = origTake, origReturn })
	return taken, returned
}

// A download grows the read to chunkMax: that buffer comes from a pool and goes back when the stream ends, instead of
// two fresh allocations (16 and 32 KiB) per stream.
func TestChunkReaderTakesTheLargeBufferFromThePoolAndGivesItBack(t *testing.T) {
	taken, returned := countChunkBuffers(t)
	r := newChunkReader(&dataStream{size: 1 << 20})
	for {
		mb, err := r.ReadMultiBuffer()
		buf.ReleaseMulti(mb)
		if err != nil {
			break
		}
	}
	r.release()
	r.release() // a second release gives nothing back twice
	if taken.Load() != 1 || returned.Load() != 1 {
		t.Fatalf("taken = %d, returned = %d, want one large buffer taken and given back", taken.Load(), returned.Load())
	}
	// A stream of small answers never takes one.
	small := newChunkReader(&dataThenError{})
	small.ReadMultiBuffer()
	small.release()
	if taken.Load() != 1 {
		t.Fatalf("a small stream took a large buffer")
	}
}

func TestProcessGivesTheLargeReadBufferBack(t *testing.T) {
	taken, returned := countChunkBuffers(t)
	p, f, _ := newTestPool(t)
	const size = 1 << 20
	f.dial = func(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
		return &dataStream{size: size}, nil
	}
	h := testHandler(t, testConfig("naive.example.com"), p)
	l := newTestLink()
	done := make(chan error, 1)
	go func() { done <- h.Process(processCtx(tcpTarget("example.org", 80)), l.link, nil) }()
	pos := 0
	for pos < size {
		mb, err := l.down.ReadMultiBuffer()
		if err != nil {
			t.Fatalf("after %d bytes: %v", pos, err)
		}
		pos += int(mb.Len())
		buf.ReleaseMulti(mb)
	}
	_ = l.up.Close()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Process did not end")
	}
	if taken.Load() == 0 || taken.Load() != returned.Load() {
		t.Fatalf("taken = %d, returned = %d", taken.Load(), returned.Load())
	}
}
