// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

package naive

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
)

func counterValue(t *testing.T, inst *core.Instance, name string) int64 {
	t.Helper()
	c := inst.Stats.GetCounter(name)
	if c == nil {
		t.Fatalf("counter %s does not exist", name)
	}
	// The counter is updated when the write returns, which can be just after the echo is read.
	deadline := time.Now().Add(2 * time.Second)
	for c.Value() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	return c.Value()
}

// echoFactory gives every stream a server that answers each request with the same number of bytes.
func echoFactory() *fakeFactory {
	f := &fakeFactory{}
	f.dial = func(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
		server, remote := net.Pipe()
		go func() {
			defer server.Close()
			_, _ = io.Copy(server, server)
		}()
		return remote, nil
	}
	return f
}

func transfer(t *testing.T, inst *core.Instance, payload string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := core.Dial(ctx, inst, xnet.TCPDestination(xnet.ParseAddress("198.51.100.1"), 80))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != payload {
		t.Fatalf("echo = %q, %v", got, err)
	}
}

func statsConfig(outbound string, system string) string {
	return `{"stats": {}, "policy": {"system": {` + system + `}}, "outbounds": [` + outbound + `]}`
}

const naiveOutbound = `{"tag": "n1", "protocol": "naive", "settings": {"address": "naive.example.com", "port": 443}}`

func TestOutboundTrafficCountersCountNaiveStreams(t *testing.T) {
	swapFactory(t, echoFactory())
	swapPool(t, newPool())
	inst := newInstance(t, statsConfig(naiveOutbound, `"statsOutboundUplink": true, "statsOutboundDownlink": true`))
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}
	payload := strings.Repeat("x", 10000)
	transfer(t, inst, payload)
	transfer(t, inst, payload)
	time.Sleep(50 * time.Millisecond)

	if up := counterValue(t, inst, "outbound>>>n1>>>traffic>>>uplink"); up != 20000 {
		t.Fatalf("uplink = %d, want 20000", up)
	}
	if down := counterValue(t, inst, "outbound>>>n1>>>traffic>>>downlink"); down != 20000 {
		t.Fatalf("downlink = %d, want 20000", down)
	}
}

func TestOutboundTrafficCountersFollowThePolicy(t *testing.T) {
	swapFactory(t, echoFactory())
	swapPool(t, newPool())
	inst := newInstance(t, statsConfig(naiveOutbound, `"statsOutboundUplink": true`))
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}
	transfer(t, inst, "hello")
	if up := counterValue(t, inst, "outbound>>>n1>>>traffic>>>uplink"); up != 5 {
		t.Fatalf("uplink = %d, want 5", up)
	}
	if c := inst.Stats.GetCounter("outbound>>>n1>>>traffic>>>downlink"); c != nil {
		t.Fatal("a downlink counter was created although the policy does not ask for one")
	}
}

func TestNoCountersWithoutStats(t *testing.T) {
	swapFactory(t, echoFactory())
	swapPool(t, newPool())
	inst := newInstance(t, `{"outbounds": [`+naiveOutbound+`]}`)
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}
	transfer(t, inst, "hello") // no stats feature: must work and count nothing
}

// Through a dialerProxy the bytes to the next hop are what the naive outbound sends, and the stream inside them
// must not be added on top.
func TestTrafficThroughADialerProxyIsCountedOnce(t *testing.T) {
	server, conns := listenTCP(t)
	go func() {
		for conn := range conns {
			go func() { _, _ = io.Copy(conn, conn) }()
		}
	}()
	f := &fakeFactory{}
	f.dial = func(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
		return f.specs[0].Dialer.DialContext(ctx, "tcp", M.SocksaddrFromNet(server.Addr()))
	}
	swapFactory(t, f)
	swapPool(t, newPool())
	inst := newInstance(t, statsConfig(
		`{"tag": "n1", "protocol": "naive", "settings": {"address": "naive.example.com", "port": 443},
		  "streamSettings": {"sockopt": {"dialerProxy": "hop"}}},
		 {"tag": "hop", "protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}`,
		`"statsOutboundUplink": true, "statsOutboundDownlink": true`))
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}
	transfer(t, inst, strings.Repeat("x", 10000))
	time.Sleep(50 * time.Millisecond)

	for _, name := range []string{"n1>>>traffic>>>uplink", "n1>>>traffic>>>downlink", "hop>>>traffic>>>uplink", "hop>>>traffic>>>downlink"} {
		if got := counterValue(t, inst, "outbound>>>"+name); got != 10000 {
			t.Errorf("%s = %d, want 10000", name, got)
		}
	}
}
