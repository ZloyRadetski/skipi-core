// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

//go:build !unix && !windows

package naive

import (
	"errors"
	"net"
	"net/netip"
)

func connectUDPSocket(*net.UDPConn, netip.AddrPort) (netip.AddrPort, error) {
	return netip.AddrPort{}, errors.New("connecting a UDP socket is not supported on this system")
}
