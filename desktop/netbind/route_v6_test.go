// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

package netbind

import "testing"

const (
	z32 = "00000000000000000000000000000000"
	// Lines as /proc/net/ipv6_route prints them: fe80::1 as a next hop, RA default (UG = 0003 plus RTF_DEFAULT/ADDRCONF bits).
	v6Wlan    = z32 + " 00 " + z32 + " 00 fe800000000000000000000000000001 00000400 00000001 00000000 00450003 wlan0\n"
	v6Eth     = z32 + " 00 " + z32 + " 00 fe800000000000000000000000000002 00000064 00000001 00000000 00450003 eth0\n"
	v6Tun     = z32 + " 00 " + z32 + " 00 " + z32 + " 00000001 00000001 00000000 00000001 skipi0\n"
	v6Reject  = z32 + " 00 " + z32 + " 00 " + z32 + " ffffffff 00000001 00000000 00200200 lo\n"
	v6Subnet  = "20010db8000000000000000000000000 40 " + z32 + " 00 " + z32 + " 00000100 00000001 00000000 00000001 eth0\n"
	v6Host    = "fe80000000000000a00027fffe000001 80 " + z32 + " 00 " + z32 + " 00000000 00000001 00000000 80200001 lo\n"
	v4Default = "eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
)

func TestDefaultInterfaceV6PicksTheLowestMetricDefaultRoute(t *testing.T) {
	got, ok := DefaultInterfaceV6(v6Subnet+v6Wlan+v6Eth+v6Reject+v6Host, "skipi0")
	if !ok || got != "eth0" {
		t.Fatalf("got %q, %v; want eth0 (metric 0x64 beats 0x400)", got, ok)
	}
}

func TestDefaultInterfaceV6SkipsTheTunnelRejectRoutesAndNonDefaults(t *testing.T) {
	got, ok := DefaultInterfaceV6(v6Tun+v6Reject+v6Subnet+v6Host+v6Wlan, "skipi0")
	if !ok || got != "wlan0" {
		t.Fatalf("got %q, %v; want wlan0", got, ok)
	}
	if got, ok := DefaultInterfaceV6(v6Tun+v6Reject+v6Subnet+v6Host, "skipi0"); ok {
		t.Fatalf("got %q; want none", got)
	}
}

func TestDefaultInterfaceV6NeedsAnUpGatewayRoute(t *testing.T) {
	down := z32 + " 00 " + z32 + " 00 fe800000000000000000000000000001 00000100 1 0 00000002 eth1\n"
	onlink := z32 + " 00 " + z32 + " 00 " + z32 + " 00000100 1 0 00000001 eth2\n"
	if got, ok := DefaultInterfaceV6(down+onlink+"garbage", "skipi0"); ok {
		t.Fatalf("got %q; want none", got)
	}
}

func TestDefaultInterfaceV6ReportsNothingForAnEmptyTable(t *testing.T) {
	if got, ok := DefaultInterfaceV6("", "skipi0"); ok {
		t.Fatalf("got %q", got)
	}
}

func TestIPv4DefaultRouteWinsOverIPv6(t *testing.T) {
	got, ok := defaultInterfaceAnyFamily(header+v4Default, v6Wlan, "skipi0")
	if !ok || got != "eth0" {
		t.Fatalf("got %q, %v", got, ok)
	}
}

func TestIPv6DefaultRouteIsTheFallbackOnAnIPv6OnlyUplink(t *testing.T) {
	got, ok := defaultInterfaceAnyFamily(header, v6Tun+v6Wlan, "skipi0")
	if !ok || got != "wlan0" {
		t.Fatalf("got %q, %v", got, ok)
	}
	// The IPv4 default belongs to the tunnel only: it is skipped, and IPv6 is consulted.
	tunV4 := "skipi0\t00000000\t0101A8C0\t0003\t0\t0\t1\t00000000\t0\t0\t0\n"
	if got, ok := defaultInterfaceAnyFamily(header+tunV4, v6Wlan, "skipi0"); !ok || got != "wlan0" {
		t.Fatalf("got %q, %v", got, ok)
	}
}

func TestPickRIBDefaultPrefersIPv4ThenUnscopedThenIPv6(t *testing.T) {
	routes := []RIBDefault{
		{Iface: "en1", Gateway: true, V6: true},
		{Iface: "utun4", Gateway: true},
		{Iface: "en2", Gateway: false},
		{Iface: "utun9", Gateway: true},
		{Iface: "en0", Gateway: true, Scoped: true},
		{Iface: "en3", Gateway: true},
	}
	if got, ok := PickRIBDefault(routes, "utun9"); !ok || got != "en3" {
		t.Fatalf("got %q, %v; want en3", got, ok)
	}
	// With the tunnel owning the unscoped default, the scoped IPv4 copy on the physical link wins.
	if got, ok := PickRIBDefault(routes[:5], "utun9"); !ok || got != "en0" {
		t.Fatalf("got %q, %v; want en0", got, ok)
	}
	// IPv6-only uplink.
	if got, ok := PickRIBDefault([]RIBDefault{{Iface: "utun9", Gateway: true}, {Iface: "en1", Gateway: true, V6: true}}, "utun9"); !ok || got != "en1" {
		t.Fatalf("got %q, %v; want en1", got, ok)
	}
	if got, ok := PickRIBDefault(nil, "utun9"); ok {
		t.Fatalf("got %q", got)
	}
}

func TestNetstatParserReadsIPv6DefaultRoutes(t *testing.T) {
	table := "Internet6:\nDestination Gateway Flags Netif Expire\n" +
		"default            fe80::1%utun4      UGcg                utun4       \n" +
		"default            fe80::a1b2:c3ff:fe00:1%en1 UGcg                  en1       \n"
	if got, ok := DefaultInterfaceFromNetstat(table, "utun9"); !ok || got != "en1" {
		t.Fatalf("got %q, %v", got, ok)
	}
}
