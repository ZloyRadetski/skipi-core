// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

package probe

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/xtls/xray-core/core"
	coreserial "github.com/xtls/xray-core/infra/conf/serial"
	"github.com/xtls/xray-core/transport/internet"

	_ "github.com/xtls/xray-core/main/distro/all"

	"github.com/ZloyRadetski/skipi-core/internal/sysdialer"
)

func TestAProbeLeavesTheRunningSessionsDnsBehindDirectDials(t *testing.T) {
	config, err := coreserial.LoadJSONConfig(strings.NewReader(
		`{"dns":{"hosts":{"session.test":"10.1.2.3"}},"outbounds":[{"protocol":"freedom"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	session, err := core.New(config)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	sysdialer.Install(session)
	defer sysdialer.Clear(session)

	probe, err := startOutboundTestInstance(`{"outbounds":[{"protocol":"freedom","tag":"proxy"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	closeProbeInstance(probe)

	ips, err := internet.LookupForIP(context.Background(), "session.test", internet.DomainStrategy_USE_IP4, nil)
	if err != nil || len(ips) == 0 || ips[0].String() != "10.1.2.3" {
		t.Fatalf("after a probe direct dials resolve to %v (%v), want the session DNS answer 10.1.2.3", ips, err)
	}
}

// While a TUN is up the system resolver's queries go into the tunnel, and FakeDNS answers them with a made-up
// address. A probe has no DNS of its own, so it reaches its server by the running session's.
func TestAProbeFindsItsServerByTheRunningSessionsDns(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()
	server, serverPort := startTestProxy(t)
	defer server.Close()

	config, err := coreserial.LoadJSONConfig(strings.NewReader(
		`{"dns":{"hosts":{"server.test":"127.0.0.1"}},"outbounds":[{"protocol":"freedom"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	session, err := core.New(config)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	sysdialer.Install(session)
	defer sysdialer.Clear(session)

	probe := fmt.Sprintf(
		`{"outbounds":[{"protocol":"socks","settings":{"servers":[{"address":"server.test","port":%d}]}}]}`, serverPort)
	if _, err := Delay(probe, target.URL); err != nil {
		t.Fatalf("the probe did not use the session's DNS: %v", err)
	}
}

// startTestProxy runs a SOCKS server on a free loopback port.
func startTestProxy(t *testing.T) (*core.Instance, int) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	config, err := coreserial.LoadJSONConfig(strings.NewReader(fmt.Sprintf(
		`{"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"socks"}],"outbounds":[{"protocol":"freedom"}]}`, port)))
	if err != nil {
		t.Fatal(err)
	}
	server, err := core.New(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	return server, port
}
