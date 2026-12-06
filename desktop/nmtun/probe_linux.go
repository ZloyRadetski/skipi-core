// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

//go:build linux

package nmtun

import (
	"context"
	"fmt"
	"time"

	"github.com/godbus/dbus/v5"
)

// Probe reports why a TUN session cannot be opened on this machine, or nil when it can: the system
// bus and NetworkManager must be reachable and grant this user network-control and the right to
// create their own connections.
func Probe() error {
	conn, err := systemBus()
	if err != nil {
		return fmt.Errorf("system bus is unavailable: %w", err)
	}
	defer conn.Close()
	// The host calls this on its own thread: a hung bus or NetworkManager must not keep it. Auth and Hello take no
	// context, so a timer closes the connection to fail a read that hangs (as Open does).
	timer := time.AfterFunc(handshakeTimeout, func() { _ = conn.Close() })
	if err := conn.Auth(nil); err != nil {
		timer.Stop()
		return fmt.Errorf("system bus authentication failed: %w", err)
	}
	if err := conn.Hello(); err != nil {
		timer.Stop()
		return fmt.Errorf("system bus handshake failed: %w", err)
	}
	timer.Stop()
	ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
	defer cancel()
	var permissions map[string]string
	call := conn.Object(nmService, nmPath).CallWithContext(ctx, nmService+".GetPermissions", 0)
	if err := call.Store(&permissions); err != nil {
		return fmt.Errorf("NetworkManager is not running or not reachable: %w", err)
	}
	return checkPermissions(permissions)
}

// systemBus opens a private connection to the system bus; tests replace it.
var systemBus = func() (*dbus.Conn, error) { return dbus.SystemBusPrivate() }
