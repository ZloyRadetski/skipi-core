// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

package netbind

import (
	"strconv"
	"strings"
)

const routeReject = 0x200 // RTF_REJECT: the kernel's unreachable/prohibit entries, not a way out

// DefaultInterfaceV6 returns the interface of the lowest-metric IPv6 default route (::/0) in a
// /proc/net/ipv6_route table. It is the fallback for an IPv6-only uplink, where /proc/net/route has
// no default route. The tunnel named by exclude and the loopback device are never chosen, nor are
// reject routes.
//
// Columns: destination, prefix length, source, source prefix length, next hop, metric, refcount,
// use, flags, device; addresses are 32 hex digits, the rest hexadecimal.
func DefaultInterfaceV6(table string, exclude string) (string, bool) {
	best := ""
	bestMetric := int64(-1)
	for _, line := range strings.Split(table, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		name := fields[9]
		if name == exclude || name == "lo" || fields[1] != "00" || strings.Trim(fields[0], "0") != "" {
			continue
		}
		flags, err := strconv.ParseUint(fields[8], 16, 32)
		if err != nil || flags&routeUp == 0 || flags&routeGateway == 0 || flags&routeReject != 0 {
			continue
		}
		metric, err := strconv.ParseInt(fields[5], 16, 64)
		if err != nil {
			continue
		}
		if bestMetric < 0 || metric < bestMetric {
			best, bestMetric = name, metric
		}
	}
	return best, best != ""
}

// defaultInterfaceAnyFamily prefers the IPv4 default route and falls back to the IPv6 one.
func defaultInterfaceAnyFamily(v4, v6 string, exclude string) (string, bool) {
	if iface, ok := DefaultInterface(v4, exclude); ok {
		return iface, true
	}
	return DefaultInterfaceV6(v6, exclude)
}
