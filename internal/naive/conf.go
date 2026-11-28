// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

package naive

import (
	"errors"
	"fmt"
	"net"
	"runtime"
	"strings"

	"github.com/xtls/xray-core/infra/conf"
	"google.golang.org/protobuf/proto"
)

// protocolName is the "protocol" of a naive outbound in the Xray JSON config.
const protocolName = "naive"

// maxInsecureConcurrency caps how many connections (each its own Chromium engine, with its threads, socket
// pool and HTTP/2 window) one naive outbound opens: links and subscriptions may ask for more, which on a phone
// ends in an out-of-memory kill rather than more speed. A larger value is lowered to the cap, not rejected, so
// such a server still connects.
func maxInsecureConcurrency(goos string) int {
	if goos == "android" || goos == "ios" {
		return 8
	}
	return 16
}

func init() {
	if err := conf.RegisterOutboundConfig(protocolName, func() interface{} { return new(settings) }); err != nil {
		panic(fmt.Sprintf("naive: register the outbound config: %v", err))
	}
}

// settings is the "settings" object of a naive outbound.
//
//	{"address": "naive.example.com", "port": 443, "user": "u", "pass": "p", "quic": false,
//	 "serverName": "", "headers": {"X-Header": "value"}, "insecureConcurrency": 0}
type settings struct {
	Address             string            `json:"address"`
	Port                int               `json:"port"`
	User                string            `json:"user"`
	Pass                string            `json:"pass"`
	Quic                bool              `json:"quic"`
	ServerName          string            `json:"serverName"`
	Headers             map[string]string `json:"headers"`
	InsecureConcurrency int               `json:"insecureConcurrency"`
}

// Build validates the settings and returns the Config the outbound handler is created from.
func (s *settings) Build() (proto.Message, error) {
	address := strings.TrimSpace(s.Address)
	if address == "" {
		return nil, errors.New("naive: address is required")
	}
	if net.ParseIP(address) == nil && strings.ContainsAny(address, ":/@ \t[]") {
		return nil, fmt.Errorf("naive: address %q must be a host name or an IP address, without a scheme or a port", s.Address)
	}
	if s.Port < 1 || s.Port > 65535 {
		return nil, fmt.Errorf("naive: port %d is out of range 1..65535", s.Port)
	}
	if (s.User == "") != (s.Pass == "") {
		return nil, errors.New("naive: user and pass must both be set or both be empty")
	}
	if s.InsecureConcurrency < 0 {
		return nil, fmt.Errorf("naive: insecureConcurrency %d is negative", s.InsecureConcurrency)
	}
	concurrency := min(s.InsecureConcurrency, maxInsecureConcurrency(runtime.GOOS))
	for name, value := range s.Headers {
		if err := checkHeader(name, value); err != nil {
			return nil, err
		}
	}
	cfg := &Config{
		Address:             address,
		Port:                uint32(s.Port),
		User:                s.User,
		Pass:                s.Pass,
		Quic:                s.Quic,
		ServerName:          strings.TrimSpace(s.ServerName),
		InsecureConcurrency: uint32(concurrency),
	}
	if len(s.Headers) > 0 {
		cfg.Headers = make(map[string]string, len(s.Headers))
		for name, value := range s.Headers {
			cfg.Headers[name] = value
		}
	}
	return cfg, nil
}

// checkHeader refuses a header that could not be sent as written: an empty or malformed name, or a value that would
// start another header line.
func checkHeader(name, value string) error {
	if name == "" {
		return errors.New("naive: header with an empty name")
	}
	for _, c := range name {
		if c <= ' ' || c >= 0x7f || strings.ContainsRune("()<>@,;:\\\"/[]?={}", c) {
			return fmt.Errorf("naive: header name %q is not a valid HTTP header name", name)
		}
	}
	if strings.ContainsAny(value, "\r\n\x00") {
		return fmt.Errorf("naive: header %q value contains a line break", name)
	}
	return nil
}
