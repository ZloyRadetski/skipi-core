// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

//go:build android || with_purego

package naive

import (
	"errors"
	"net/netip"

	cronet "github.com/sagernet/cronet-go"
	M "github.com/sagernet/sing/common/metadata"
)

// trustedRoots, when set, replaces the system's trust store for the engines made here (PEM). Tests set it to
// trust their own CA; the product always uses the system's roots.
var trustedRoots string

// platformFactory makes and starts a cronet client for a spec.
func platformFactory(spec engineSpec) (client, error) {
	if err := loadLibrary(); err != nil {
		return nil, err
	}
	cfg := spec.Config
	server := M.ParseSocksaddrHostPort(cfg.GetAddress(), uint16(cfg.GetPort()))
	if addr, err := netip.ParseAddr(cfg.GetAddress()); err == nil {
		server = M.SocksaddrFrom(addr, uint16(cfg.GetPort()))
	}
	c, err := cronet.NewNaiveClient(cronet.NaiveClientOptions{
		ServerAddress:           server,
		ServerName:              cfg.GetServerName(),
		Username:                cfg.GetUser(),
		Password:                cfg.GetPass(),
		InsecureConcurrency:     int(cfg.GetInsecureConcurrency()),
		ReceiveWindow:           spec.ReceiveWindow,
		ExtraHeaders:            cfg.GetHeaders(),
		TrustedRootCertificates: trustedRoots,
		DNSResolver:             spec.DNS,
		Dialer:                  spec.Dialer,
		QUIC:                    cfg.GetQuic(),
	})
	if err != nil {
		return nil, err
	}
	if err := c.Start(); err != nil {
		_ = c.Close()
		return nil, errors.Join(errors.New("naive: start the engine"), err)
	}
	return c, nil
}
