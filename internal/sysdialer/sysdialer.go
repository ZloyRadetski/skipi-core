// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

// Package sysdialer keeps the running session's DNS and outbounds behind Xray's system dialer.
//
// Xray keeps them in process-global variables that every core.New replaces. A probe instance built
// while a session runs would otherwise leave its own: its DNS has no servers, so the session's direct
// outbound would resolve names through the system resolver, which the session's TUN captures, and the
// lookup loops back into the session until it times out. Its outbounds close with the probe.
package sysdialer

import (
	"sync/atomic"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport/internet"
)

type session struct {
	owner     *core.Instance
	dns       dns.Client
	outbounds outbound.Manager
}

var active atomic.Pointer[session]

// Install records server as the session whose DNS and outbounds direct dials use.
func Install(server *core.Instance) {
	s := &session{owner: server}
	s.dns, _ = server.GetFeature(dns.ClientType()).(dns.Client)
	s.outbounds, _ = server.GetFeature(outbound.ManagerType()).(outbound.Manager)
	active.Store(s)
	Restore()
}

// Restore puts the session's DNS and outbounds back behind the system dialer after another core.New.
func Restore() {
	if s := active.Load(); s != nil && s.dns != nil {
		internet.InitSystemDialer(s.dns, s.outbounds)
	}
}

// Clear forgets server once it has stopped.
func Clear(server *core.Instance) {
	if s := active.Load(); s != nil && s.owner == server {
		active.CompareAndSwap(s, nil)
	}
}
