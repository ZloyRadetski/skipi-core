// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

package probe

import (
	"context"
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
