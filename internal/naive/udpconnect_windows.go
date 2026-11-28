// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

package naive

import (
	"errors"
	"net"
	"net/netip"

	"golang.org/x/sys/windows"
)

// connectUDPSocket connects the socket to remote and returns the local address the system chose. Xray's UDP dialer
// binds a wildcard address, which Go turns into a dual-stack IPv6 socket, so the sockaddr follows the socket's
// family (an IPv4 peer is then v4-mapped), not the peer's.
func connectUDPSocket(sock *net.UDPConn, remote netip.AddrPort) (netip.AddrPort, error) {
	raw, err := sock.SyscallConn()
	if err != nil {
		return netip.AddrPort{}, err
	}
	var local netip.AddrPort
	var opErr error
	if err := raw.Control(func(fd uintptr) {
		handle := windows.Handle(fd)
		bound, err := windows.Getsockname(handle)
		if err != nil {
			opErr = err
			return
		}
		var sa windows.Sockaddr
		switch bound.(type) {
		case *windows.SockaddrInet4:
			if !remote.Addr().Is4() {
				opErr = errors.New("an IPv4 socket cannot reach an IPv6 address")
				return
			}
			sa = &windows.SockaddrInet4{Port: int(remote.Port()), Addr: remote.Addr().As4()}
		case *windows.SockaddrInet6:
			sa = &windows.SockaddrInet6{Port: int(remote.Port()), Addr: remote.Addr().As16()}
		default:
			opErr = errors.New("unexpected socket address family")
			return
		}
		if opErr = windows.Connect(handle, sa); opErr != nil {
			return
		}
		if bound, opErr = windows.Getsockname(handle); opErr != nil {
			return
		}
		switch b := bound.(type) {
		case *windows.SockaddrInet4:
			local = netip.AddrPortFrom(netip.AddrFrom4(b.Addr), uint16(b.Port))
		case *windows.SockaddrInet6:
			local = netip.AddrPortFrom(netip.AddrFrom16(b.Addr).Unmap(), uint16(b.Port))
		}
	}); err != nil {
		return netip.AddrPort{}, err
	}
	return local, opErr
}
