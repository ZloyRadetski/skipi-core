// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

//go:build linux

package nmtun

import (
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

// A system bus that accepts the connection and never answers (a hung dbus-daemon) must not hold the probe forever:
// the host calls it on a JVM thread.
func TestProbeGivesUpOnASilentSystemBus(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "bus")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			defer c.Close() // held open, never answered
		}
	}()
	original := systemBus
	systemBus = func() (*dbus.Conn, error) { return dbus.Dial("unix:path=" + socket) }
	t.Cleanup(func() { systemBus = original })

	done := make(chan error, 1)
	go func() { done <- Probe() }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a silent bus was reported usable")
		}
	case <-time.After(handshakeTimeout + 5*time.Second):
		t.Fatal("Probe still waits on a silent system bus")
	}
}
