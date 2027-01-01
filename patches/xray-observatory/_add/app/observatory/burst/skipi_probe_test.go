// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

package burst

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/observatory"
	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/app/routing"
	v2net "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/tagged"
)

type memberSelector struct{ outbound.Manager }

func (memberSelector) Select([]string) []string { return []string{"member"} }

// startObserver runs a burst observer with one probe per interval against a server that counts them. The interval is
// set past the constructor, which allows none under 10 seconds.
func startObserver(t *testing.T, interval time.Duration) (*Observer, *atomic.Int32) {
	t.Helper()
	probes := &atomic.Int32{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		probes.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	previous := tagged.Dialer
	tagged.Dialer = func(ctx context.Context, _ routing.Dispatcher, dest v2net.Destination, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", dest.NetAddr())
	}
	observer := New(context.Background(), &Config{
		SubjectSelector: []string{"member"},
		PingConfig:      &HealthPingConfig{Destination: server.URL, SamplingCount: 1},
	}, memberSelector{}, nil)
	observer.hp.Settings.Interval = interval
	if err := observer.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = observer.Close()
		time.Sleep(3 * interval) // the last round must be over before the dialer is put back
		tagged.Dialer = previous
		server.Close()
	})
	return observer, probes
}

func memberStatus(t *testing.T, observer *Observer) *observatory.OutboundStatus {
	t.Helper()
	result, err := observer.GetObservation(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	status := result.(*observatory.ObservationResult).Status
	if len(status) != 1 {
		t.Fatalf("%d members observed, want 1", len(status))
	}
	return status[0]
}

// A balancer reads the results once per connection it routes. With nobody reading them, another round only wakes the
// radio.
func TestBurstProbingRestsWhileNoConnectionAsksForAMember(t *testing.T) {
	const interval = 50 * time.Millisecond
	observer, probes := startObserver(t, interval)

	time.Sleep(4 * interval)
	rested := probes.Load()
	if rested == 0 {
		t.Fatal("the first round must run without being asked")
	}
	time.Sleep(10 * interval)
	if got := probes.Load(); got != rested {
		t.Fatalf("%d probes during 10 idle intervals, want none", got-rested)
	}

	for range 10 {
		memberStatus(t, observer)
		time.Sleep(interval)
	}
	if got := probes.Load() - rested; got < 5 {
		t.Fatalf("%d probes during 10 intervals of traffic, want about one per interval", got)
	}
}

// Results expire, and a member without results counts as dead. After a pause the first connection must still find the
// members as they were, or it goes to the fallback although every server works.
func TestBurstResultsDoNotExpireWhileProbingRests(t *testing.T) {
	const interval = 50 * time.Millisecond
	observer, _ := startObserver(t, interval)

	time.Sleep(20 * interval) // ten times what a result is valid for
	if status := memberStatus(t, observer); !status.Alive {
		t.Fatal("the member was alive before the pause and is dead for the first connection after it")
	}
}

// The first connection after a pause is routed by old results, so new ones are fetched at once, not somewhere within
// the next period.
func TestBurstProbesAtOnceAfterARest(t *testing.T) {
	const interval = 2 * time.Second
	observer, probes := startObserver(t, interval)

	time.Sleep(2*interval + interval/4)
	rested := probes.Load()
	memberStatus(t, observer)
	time.Sleep(interval / 8)
	if probes.Load() == rested {
		t.Fatal("no probe right after the rest ended")
	}
}
