// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

package sysdialer

import (
	"context"
	"strings"
	"testing"

	"github.com/xtls/xray-core/core"
	coreserial "github.com/xtls/xray-core/infra/conf/serial"
	"github.com/xtls/xray-core/transport/internet"

	_ "github.com/xtls/xray-core/main/distro/all"
)

const sessionConfig = `{"dns":{"hosts":{"session.test":"10.1.2.3"}},"outbounds":[{"protocol":"freedom"}]}`

// A probe instance has no DNS of its own, so Xray gives it the system resolver.
const probeConfig = `{"outbounds":[{"protocol":"freedom"}]}`

func newInstance(t *testing.T, configJSON string) *core.Instance {
	t.Helper()
	config, err := coreserial.LoadJSONConfig(strings.NewReader(configJSON))
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	server, err := core.New(config)
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	t.Cleanup(func() { _ = server.Close() })
	return server
}

func lookUp(t *testing.T, domain string) string {
	t.Helper()
	ips, err := internet.LookupForIP(context.Background(), domain, internet.DomainStrategy_USE_IP4, nil)
	if err != nil || len(ips) == 0 {
		return ""
	}
	return ips[0].String()
}

func TestAnInstanceBuiltAfterTheSessionDoesNotTakeOverItsDialer(t *testing.T) {
	session := newInstance(t, sessionConfig)
	Install(session)
	t.Cleanup(func() { Clear(session) })

	newInstance(t, probeConfig)
	Restore()

	if got := lookUp(t, "session.test"); got != "10.1.2.3" {
		t.Fatalf("direct dials resolve through %q, want the session DNS answer 10.1.2.3", got)
	}
}

func TestAStoppedSessionIsNotPutBack(t *testing.T) {
	session := newInstance(t, sessionConfig)
	Install(session)
	Clear(session)

	newInstance(t, probeConfig)
	Restore()

	if got := lookUp(t, "session.test"); got == "10.1.2.3" {
		t.Fatal("a stopped session's DNS still answers direct dials")
	}
}

func TestClearingAnotherInstanceKeepsTheSession(t *testing.T) {
	session := newInstance(t, sessionConfig)
	Install(session)
	t.Cleanup(func() { Clear(session) })

	Clear(newInstance(t, probeConfig))
	Restore()

	if got := lookUp(t, "session.test"); got != "10.1.2.3" {
		t.Fatalf("direct dials resolve through %q, want the session DNS answer 10.1.2.3", got)
	}
}
