// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

// Package xrayconfig loads the JSON configs apps send, including those written for Xray before
// 26.12.
package xrayconfig

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/xtls/xray-core/core"
	xrayjson "github.com/xtls/xray-core/infra/conf/json"
	coreserial "github.com/xtls/xray-core/infra/conf/serial"
)

// Load parses an Xray JSON config of the current or the older format.
func Load(configJSON string) (*core.Config, error) {
	return coreserial.LoadJSONConfig(strings.NewReader(Modernize(configJSON)))
}

type object = map[string]json.RawMessage

// legacyList names the removed server list of each protocol, and the fields that moved out of it
// into the settings themselves.
var legacyList = map[string]struct {
	list   string
	server []string // read from the list's only server
	user   []string // read from that server's only user
	noUser bool     // the server may have no user at all
}{
	"vless":       {"vnext", nil, []string{"level", "email", "id", "flow", "encryption", "testpre", "testseed"}, false},
	"vmess":       {"vnext", nil, []string{"level", "email", "id", "security", "experiments"}, false},
	"trojan":      {"servers", []string{"level", "email", "password"}, nil, true},
	"shadowsocks": {"servers", []string{"level", "email", "method", "password"}, nil, true},
	"socks":       {"servers", nil, []string{"level", "email", "user", "pass"}, true},
	"http":        {"servers", nil, []string{"level", "email", "user", "pass"}, true},
}

// Modernize rewrites what Xray 26.12 removed from outbounds: the "vnext" and "servers" lists of
// one server become flat settings, and the "mux" of a VLESS or VMess outbound becomes
// "settings.multiplex". Everything else keeps its exact text, and a config with nothing to
// rewrite is returned as is. So is an outbound the older Xray refused too (two servers, no user,
// …): Xray reports what is wrong with it.
func Modernize(configJSON string) string {
	if !strings.Contains(configJSON, `"vnext"`) && !strings.Contains(configJSON, `"servers"`) && !strings.Contains(configJSON, `"mux"`) {
		return configJSON
	}
	var root object
	// Xray's own reader: configs may have comments.
	if err := json.NewDecoder(&xrayjson.Reader{Reader: strings.NewReader(configJSON)}).Decode(&root); err != nil {
		return configJSON
	}
	var outbounds []json.RawMessage
	if json.Unmarshal(root["outbounds"], &outbounds) != nil {
		return configJSON
	}
	changed := false
	for i, raw := range outbounds {
		if out, ok := modernizeOutbound(raw); ok {
			outbounds[i], changed = out, true
		}
	}
	if !changed {
		return configJSON
	}
	root["outbounds"] = encode(outbounds)
	return string(encode(root))
}

func modernizeOutbound(raw json.RawMessage) (json.RawMessage, bool) {
	var outbound, settings object
	var protocol string
	if json.Unmarshal(raw, &outbound) != nil || json.Unmarshal(outbound["protocol"], &protocol) != nil ||
		json.Unmarshal(outbound["settings"], &settings) != nil || settings == nil {
		return nil, false
	}
	protocol = strings.ToLower(protocol)
	flattened := flattenServer(protocol, settings)
	converted := convertMux(protocol, outbound, settings)
	if !flattened && !converted {
		return nil, false
	}
	outbound["settings"] = encode(settings)
	return encode(outbound), true
}

func flattenServer(protocol string, settings object) bool {
	format, known := legacyList[protocol]
	list, present := settings[format.list]
	if !known || !present {
		return false
	}
	if isSet(settings["address"]) { // the older Xray did not look at the list then
		delete(settings, format.list)
		return true
	}
	var servers []object
	if json.Unmarshal(list, &servers) != nil || len(servers) != 1 || !isSet(servers[0]["address"]) {
		return false
	}
	server := servers[0]
	var user object
	if format.user != nil {
		var users []object
		if raw := server["users"]; isSet(raw) && json.Unmarshal(raw, &users) != nil {
			return false
		}
		switch {
		case len(users) == 1:
			user = users[0]
		case len(users) > 1 || !format.noUser:
			return false
		}
		if isSet(user["reverse"]) { // refused there by the older Xray as well
			return false
		}
	}
	delete(settings, format.list)
	move(settings, server, []string{"address", "port"})
	move(settings, server, format.server)
	move(settings, user, format.user)
	return true
}

// move replaces the named fields: without a flat address the older Xray ignored the flat ones.
func move(settings, from object, names []string) {
	for _, name := range names {
		delete(settings, name)
		if value, ok := from[name]; ok {
			settings[name] = value
		}
	}
}

// convertMux keeps multiplexing for the two protocols that still have it. A negative number used
// to turn a pool off, and an absent or zero "concurrency" meant 128; zero turns a pool off now.
// Without its own pool UDP shares the TCP one, as it did for a zero "xudpConcurrency".
func convertMux(protocol string, outbound, settings object) bool {
	if protocol != "vless" && protocol != "vmess" || isSet(settings["multiplex"]) || !isSet(outbound["mux"]) {
		return false
	}
	var mux struct {
		Enabled         bool   `json:"enabled"`
		Concurrency     int16  `json:"concurrency"`
		XudpConcurrency int16  `json:"xudpConcurrency"`
		XudpProxyUDP443 string `json:"xudpProxyUDP443"`
	}
	if json.Unmarshal(outbound["mux"], &mux) != nil || !mux.Enabled {
		return false
	}
	delete(outbound, "mux")
	if mux.Concurrency == 0 {
		mux.Concurrency = 128
	}
	if mux.Concurrency < 0 && mux.XudpConcurrency <= 0 {
		return true
	}
	settings["multiplex"] = encode(struct {
		MaxInnerConns     int16  `json:"maxInnerConns"`
		XudpMaxInnerConns int16  `json:"xudpMaxInnerConns"`
		XudpProxyUDP443   string `json:"xudpProxyUDP443,omitempty"`
	}{max(mux.Concurrency, 0), max(mux.XudpConcurrency, 0), mux.XudpProxyUDP443})
	return true
}

func isSet(raw json.RawMessage) bool { return len(raw) != 0 && string(raw) != "null" }

func encode(v any) json.RawMessage {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	_ = e.Encode(v) // maps, slices and structs of valid JSON cannot fail
	return bytes.TrimRight(b.Bytes(), "\n")
}
