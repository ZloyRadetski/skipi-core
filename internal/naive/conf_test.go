// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

package naive

import (
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/xtls/xray-core/infra/conf"
	"google.golang.org/protobuf/proto"
)

// buildOutbound parses an outbound the way Xray's JSON loader does and returns the naive Config it carries.
func buildOutbound(t *testing.T, settings string) (*Config, error) {
	t.Helper()
	raw := json.RawMessage(settings)
	detour := conf.OutboundDetourConfig{Protocol: "naive", Tag: "n", Settings: &raw}
	built, err := detour.Build()
	if err != nil {
		return nil, err
	}
	msg, err := built.ProxySettings.GetInstance()
	if err != nil {
		t.Fatalf("proxy settings of a built naive outbound: %v", err)
	}
	cfg, ok := msg.(*Config)
	if !ok {
		t.Fatalf("proxy settings are %T, want *Config", msg)
	}
	return cfg, nil
}

func TestSettingsBuildAllFields(t *testing.T) {
	cfg, err := buildOutbound(t, `{
		"address": "naive.example.com",
		"port": 8443,
		"user": "u1",
		"pass": "p1",
		"quic": true,
		"serverName": "front.example.com",
		"headers": {"X-One": "1", "X-Two": "2"},
		"insecureConcurrency": 4
	}`)
	if err != nil {
		t.Fatal(err)
	}
	want := &Config{
		Address:             "naive.example.com",
		Port:                8443,
		User:                "u1",
		Pass:                "p1",
		Quic:                true,
		ServerName:          "front.example.com",
		Headers:             map[string]string{"X-One": "1", "X-Two": "2"},
		InsecureConcurrency: 4,
	}
	if !proto.Equal(cfg, want) {
		t.Fatalf("config = %v, want %v", cfg, want)
	}
}

func TestSettingsBuildMinimal(t *testing.T) {
	cfg, err := buildOutbound(t, `{"address": "203.0.113.7", "port": 443}`)
	if err != nil {
		t.Fatal(err)
	}
	want := &Config{Address: "203.0.113.7", Port: 443}
	if !proto.Equal(cfg, want) {
		t.Fatalf("config = %v, want %v", cfg, want)
	}
}

func TestSettingsBuildAcceptsIPv6Address(t *testing.T) {
	cfg, err := buildOutbound(t, `{"address": "2001:db8::1", "port": 443}`)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Address != "2001:db8::1" {
		t.Fatalf("address = %q", cfg.Address)
	}
}

func TestSettingsBuildValidation(t *testing.T) {
	tests := []struct {
		name     string
		settings string
		wantErr  string
	}{
		{"no address", `{"port": 443}`, "address"},
		{"blank address", `{"address": "  ", "port": 443}`, "address"},
		{"address with port", `{"address": "naive.example.com:443", "port": 443}`, "address"},
		{"address with scheme", `{"address": "https://naive.example.com", "port": 443}`, "address"},
		{"no port", `{"address": "naive.example.com"}`, "port"},
		{"port zero", `{"address": "naive.example.com", "port": 0}`, "port"},
		{"port too big", `{"address": "naive.example.com", "port": 65536}`, "port"},
		{"port negative", `{"address": "naive.example.com", "port": -1}`, "port"},
		{"user without pass", `{"address": "naive.example.com", "port": 443, "user": "u"}`, "user"},
		{"pass without user", `{"address": "naive.example.com", "port": 443, "pass": "p"}`, "user"},
		{"concurrency negative", `{"address": "naive.example.com", "port": 443, "insecureConcurrency": -1}`, "insecureConcurrency"},
		{"empty header name", `{"address": "naive.example.com", "port": 443, "headers": {"": "v"}}`, "header"},
		{"header name with colon", `{"address": "naive.example.com", "port": 443, "headers": {"A:B": "v"}}`, "header"},
		{"header value with newline", `{"address": "naive.example.com", "port": 443, "headers": {"X": "a\r\nInjected: 1"}}`, "header"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := buildOutbound(t, tc.settings)
			if err == nil {
				t.Fatalf("settings %s were accepted", tc.settings)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not mention %q", err, tc.wantErr)
			}
		})
	}
}

func TestSettingsBuildAcceptsConcurrencyBounds(t *testing.T) {
	limit := maxInsecureConcurrency(runtime.GOOS)
	for _, tc := range []struct{ in, want int }{{0, 0}, {1, 1}, {limit, limit}, {limit + 1, limit}, {64, limit}, {1000, limit}} {
		cfg, err := buildOutbound(t, fmt.Sprintf(`{"address": "naive.example.com", "port": 443, "insecureConcurrency": %d}`, tc.in))
		if err != nil {
			t.Fatalf("insecureConcurrency %d: %v", tc.in, err)
		}
		if got := int(cfg.GetInsecureConcurrency()); got != tc.want {
			t.Fatalf("insecureConcurrency %d built as %d, want %d", tc.in, got, tc.want)
		}
	}
	if maxInsecureConcurrency("android") > 8 {
		t.Fatal("a phone may start more than 8 Chromium engines per outbound")
	}
}

func TestSettingsRejectUnknownFieldTypes(t *testing.T) {
	if _, err := buildOutbound(t, `{"address": "naive.example.com", "port": "443"}`); err == nil {
		t.Fatal("a string port was accepted")
	}
}

func TestOutboundProtocolNameIsRegisteredOnce(t *testing.T) {
	if err := conf.RegisterOutboundConfig("naive", func() interface{} { return new(settings) }); err == nil {
		t.Fatal("registering the name twice must fail: the init in this package already took it")
	}
}
