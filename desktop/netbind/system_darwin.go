// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

//go:build darwin

package netbind

import (
	"context"
	"log"
	"net"
	"os/exec"
	"time"

	"github.com/ZloyRadetski/skipi-core/desktop/multilink/nics"
	"golang.org/x/sys/unix"
)

// setBoundIf pins a socket to an interface index. A dual-stack socket needs both options; a
// failure of the family the socket does not have is expected and ignored.
func setBoundIf(fd uintptr, index int) error {
	v4 := unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, index)
	v6 := unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, index)
	if v4 != nil && v6 != nil {
		return v4
	}
	return nil
}

// lookupDefault reads the routing table through the routing socket (no process spawn). Should that
// fail it falls back to parsing `netstat`, IPv4 first and then IPv6.
func lookupDefault(exclude string) (string, bool) {
	if routes, err := nics.DefaultRoutes(); err == nil {
		rib := make([]RIBDefault, 0, len(routes))
		for _, r := range routes {
			rib = append(rib, RIBDefault{Iface: r.Name, Gateway: r.GW != nil, V6: r.V6, Scoped: r.Scoped})
		}
		return PickRIBDefault(rib, exclude)
	}
	for _, family := range []string{"inet", "inet6"} {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		table, err := exec.CommandContext(ctx, "/usr/sbin/netstat", "-rn", "-f", family).Output()
		cancel()
		if err != nil {
			continue
		}
		if iface, ok := DefaultInterfaceFromNetstat(string(table), exclude); ok {
			return iface, true
		}
	}
	return "", false
}

// NewSystemBinder returns a Binder driven by the macOS routing table. exclude is the tunnel's own
// interface, which is never chosen. A socket is pinned with IP_BOUND_IF / IPV6_BOUND_IF, the macOS
// counterpart of SO_BINDTODEVICE.
func NewSystemBinder(exclude string) *Binder {
	indexes := newIfIndexCache(func(name string) (int, error) {
		link, err := net.InterfaceByName(name)
		if err != nil {
			return 0, err
		}
		return link.Index, nil
	}, 30*time.Second, time.Now)
	return &Binder{
		Lookup: func() (string, bool) { return lookupDefault(exclude) },
		Bind: func(fd uintptr, iface string) error {
			index, cached, err := indexes.lookup(iface)
			if err != nil {
				return err
			}
			err = setBoundIf(fd, index)
			if err != nil && cached {
				// A replugged adapter keeps its name but gets a new index: forget the cached one
				// and try once with a fresh answer.
				indexes.forget(iface)
				if index, _, rerr := indexes.lookup(iface); rerr == nil {
					err = setBoundIf(fd, index)
				}
			}
			return err
		},
		// The routing table is read with one sysctl, so a short TTL costs nothing.
		TTL: time.Second,
		Now: time.Now,
		// stderr reaches the application's log, independent of the Xray log level.
		OnChoose: func(iface string, ok bool) {
			if ok {
				log.Printf("SKIPI TUN: binding Core sockets to %s", iface)
			} else {
				log.Printf("SKIPI TUN: no physical default route; Core sockets follow the system routes")
			}
		},
		OnBindError: func(iface string, err error) {
			log.Printf("SKIPI TUN: IP_BOUND_IF %s failed: %v", iface, err)
		},
	}
}
