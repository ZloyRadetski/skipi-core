// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

//go:build linux

package netbind

import (
	"log"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// NewSystemBinder returns a Binder driven by the kernel's routing table. exclude is the tunnel's
// own interface, which is never chosen.
func NewSystemBinder(exclude string) *Binder {
	return &Binder{
		Lookup: func() (string, bool) {
			// A missing file (no IPv6 in the kernel) reads as an empty table.
			v4, _ := os.ReadFile("/proc/net/route")
			v6, _ := os.ReadFile("/proc/net/ipv6_route")
			return defaultInterfaceAnyFamily(string(v4), string(v6), exclude)
		},
		Bind: func(fd uintptr, iface string) error {
			return unix.BindToDevice(int(fd), iface)
		},
		TTL: time.Second,
		Now: time.Now,
		// stderr reaches the application's journal, independent of the Xray log level.
		OnChoose: func(iface string, ok bool) {
			if ok {
				log.Printf("SKIPI TUN: binding Core sockets to %s", iface)
			} else {
				log.Printf("SKIPI TUN: no physical default route; Core sockets follow the system routes")
			}
		},
		OnBindError: func(iface string, err error) {
			log.Printf("SKIPI TUN: SO_BINDTODEVICE %s failed: %v", iface, err)
		},
	}
}
