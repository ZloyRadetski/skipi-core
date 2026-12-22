// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

package observatory

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	v2net "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport/internet/tagged"
)

// A probe connection runs through the proxied outbound, so one left open keeps a tunnel connection (and its
// keep-alive traffic) alive until the server gives up on it. With a round every few seconds they pile up.
func TestProbeLeavesNoConnectionOpen(t *testing.T) {
	var open, accepted atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		switch state {
		case http.StateNew:
			open.Add(1)
			accepted.Add(1)
		case http.StateClosed, http.StateHijacked:
			open.Add(-1)
		}
	}
	server.Start()
	defer server.Close()

	previous := tagged.Dialer
	defer func() { tagged.Dialer = previous }()
	tagged.Dialer = func(ctx context.Context, _ routing.Dispatcher, dest v2net.Destination, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", dest.NetAddr())
	}

	observer := &Observer{config: &Config{ProbeUrl: server.URL}, ctx: context.Background()}
	for range 5 {
		if result := observer.probe("member"); !result.Alive {
			t.Fatalf("probe failed: %s", result.LastErrorReason)
		}
	}

	deadline := time.Now().Add(3 * time.Second)
	for open.Load() > 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if accepted.Load() != 5 || open.Load() != 0 {
		t.Fatalf("%d connections opened, %d still open; want 5 and 0", accepted.Load(), open.Load())
	}
}

type memberSelector struct{ outbound.Manager }

func (memberSelector) Select([]string) []string { return []string{"member"} }

// The balancer reads the results once per connection it routes. With nobody reading them, another round only wakes
// the radio.
func TestProbingRestsWhileNoConnectionAsksForAMember(t *testing.T) {
	var probes atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		probes.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	previous := tagged.Dialer
	tagged.Dialer = func(ctx context.Context, _ routing.Dispatcher, dest v2net.Destination, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", dest.NetAddr())
	}

	const interval = 20 * time.Millisecond
	observer := newObserver(context.Background(), &Config{
		SubjectSelector:   []string{"member"},
		ProbeUrl:          server.URL,
		ProbeInterval:     int64(interval),
		EnableConcurrency: true,
	}, memberSelector{}, nil)
	if err := observer.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = observer.Close()
		time.Sleep(5 * interval) // the last round must be over before the dialer is put back
		tagged.Dialer = previous
	}()

	time.Sleep(15 * interval)
	if got := probes.Load(); got != 1 {
		t.Fatalf("%d rounds with no connection, want only the first", got)
	}

	if _, err := observer.GetObservation(context.Background()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(15 * interval)
	if got := probes.Load(); got != 2 {
		t.Fatalf("%d rounds after one connection, want 2", got)
	}

	for range 15 {
		_, _ = observer.GetObservation(context.Background())
		time.Sleep(interval)
	}
	if got := probes.Load(); got < 5 {
		t.Fatalf("%d rounds under steady traffic, want one per interval", got)
	}
}
