// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

package xrayconfig

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	coreserial "github.com/xtls/xray-core/infra/conf/serial"

	_ "github.com/xtls/xray-core/main/distro/all"
)

const id = "b831381d-6324-4d53-ad4f-8cda48b30811"

func TestAnOldServerListBecomesFlatSettings(t *testing.T) {
	for name, c := range map[string]struct{ in, want string }{
		"vless": {
			`{"protocol":"vless","tag":"p","settings":{"vnext":[{"address":"10.0.0.1","port":443,"users":[{"id":"` + id + `","encryption":"none","flow":"xtls-rprx-vision","level":3,"email":"e"}]}]}}`,
			`{"protocol":"vless","tag":"p","settings":{"address":"10.0.0.1","port":443,"id":"` + id + `","encryption":"none","flow":"xtls-rprx-vision","level":3,"email":"e"}}`,
		},
		"vmess": {
			`{"protocol":"vmess","settings":{"vnext":[{"address":"10.0.0.1","port":443,"users":[{"id":"` + id + `","security":"auto","alterId":0}]}]}}`,
			`{"protocol":"vmess","settings":{"address":"10.0.0.1","port":443,"id":"` + id + `","security":"auto"}}`,
		},
		"trojan": {
			`{"protocol":"trojan","settings":{"servers":[{"address":"10.0.0.1","port":443,"password":"x","level":1}]}}`,
			`{"protocol":"trojan","settings":{"address":"10.0.0.1","port":443,"password":"x","level":1}}`,
		},
		"shadowsocks": {
			`{"protocol":"shadowsocks","settings":{"servers":[{"address":"10.0.0.1","port":443,"password":"x","method":"aes-128-gcm"}]}}`,
			`{"protocol":"shadowsocks","settings":{"address":"10.0.0.1","port":443,"password":"x","method":"aes-128-gcm"}}`,
		},
		"socks with a user": {
			`{"protocol":"socks","settings":{"servers":[{"address":"10.0.0.1","port":1080,"users":[{"user":"u","pass":"p","level":2}]}]}}`,
			`{"protocol":"socks","settings":{"address":"10.0.0.1","port":1080,"user":"u","pass":"p","level":2}}`,
		},
		"socks without a user": {
			`{"protocol":"SOCKS","settings":{"servers":[{"address":"10.0.0.1","port":1080}]}}`,
			`{"protocol":"SOCKS","settings":{"address":"10.0.0.1","port":1080}}`,
		},
		"http keeps its headers": {
			`{"protocol":"http","settings":{"headers":{"A":"b"},"servers":[{"address":"10.0.0.1","port":8080,"users":[{"user":"u","pass":"p"}]}]}}`,
			`{"protocol":"http","settings":{"headers":{"A":"b"},"address":"10.0.0.1","port":8080,"user":"u","pass":"p"}}`,
		},
		"flat fields always won over the list": {
			`{"protocol":"trojan","settings":{"address":"10.0.0.2","port":1,"password":"y","servers":[{"address":"10.0.0.1","port":443,"password":"x"}]}}`,
			`{"protocol":"trojan","settings":{"address":"10.0.0.2","port":1,"password":"y"}}`,
		},
		"an empty list beside flat fields": {
			`{"protocol":"vless","settings":{"address":"10.0.0.2","port":1,"id":"` + id + `","encryption":"none","vnext":null}}`,
			`{"protocol":"vless","settings":{"address":"10.0.0.2","port":1,"id":"` + id + `","encryption":"none"}}`,
		},
		"flat fields without an address were not used": {
			`{"protocol":"socks","settings":{"user":"stray","pass":"stray","servers":[{"address":"10.0.0.1","port":1080}]}}`,
			`{"protocol":"socks","settings":{"address":"10.0.0.1","port":1080}}`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			got := Modernize(`{"outbounds":[` + c.in + `]}`)
			sameJSON(t, got, `{"outbounds":[`+c.want+`]}`)
			if _, err := coreserial.LoadJSONConfig(strings.NewReader(got)); err != nil {
				t.Fatalf("Xray refuses the result: %v", err)
			}
		})
	}
}

func TestOldMuxBecomesMultiplexWhereXrayStillHasIt(t *testing.T) {
	flat := `"address":"10.0.0.1","port":443,"id":"` + id + `"`
	for name, c := range map[string]struct{ mux, want string }{
		"both pools":          {`{"enabled":true,"concurrency":8,"xudpConcurrency":16,"xudpProxyUDP443":"reject"}`, `,"multiplex":{"maxInnerConns":8,"xudpMaxInnerConns":16,"xudpProxyUDP443":"reject"}`},
		"the old default":     {`{"enabled":true}`, `,"multiplex":{"maxInnerConns":128,"xudpMaxInnerConns":0}`},
		"udp only":            {`{"enabled":true,"concurrency":-1,"xudpConcurrency":16,"xudpProxyUDP443":"allow"}`, `,"multiplex":{"maxInnerConns":0,"xudpMaxInnerConns":16,"xudpProxyUDP443":"allow"}`},
		"tcp only":            {`{"enabled":true,"concurrency":4,"xudpConcurrency":-1}`, `,"multiplex":{"maxInnerConns":4,"xudpMaxInnerConns":0}`},
		"both pools disabled": {`{"enabled":true,"concurrency":-1,"xudpConcurrency":-1}`, ``},
	} {
		for _, protocol := range []string{"vless", "vmess"} {
			t.Run(name+" "+protocol, func(t *testing.T) {
				extra := ""
				if protocol == "vless" {
					extra = `,"encryption":"none"`
				}
				got := Modernize(`{"outbounds":[{"protocol":"` + protocol + `","settings":{` + flat + extra + `},"mux":` + c.mux + `}]}`)
				sameJSON(t, got, `{"outbounds":[{"protocol":"`+protocol+`","settings":{`+flat+extra+c.want+`}}]}`)
				if _, err := coreserial.LoadJSONConfig(strings.NewReader(got)); err != nil {
					t.Fatalf("Xray refuses the result: %v", err)
				}
			})
		}
	}
}

func TestMuxAndServerListAreConvertedTogether(t *testing.T) {
	got := Modernize(`{"outbounds":[{"protocol":"vmess","mux":{"enabled":true,"concurrency":8},"settings":{"vnext":[{"address":"10.0.0.1","port":443,"users":[{"id":"` + id + `"}]}]}}]}`)
	sameJSON(t, got, `{"outbounds":[{"protocol":"vmess","settings":{"address":"10.0.0.1","port":443,"id":"`+id+`","multiplex":{"maxInnerConns":8,"xudpMaxInnerConns":0}}}]}`)
}

func TestAnythingElseIsReturnedByteForByte(t *testing.T) {
	for name, text := range map[string]string{
		"flat config":            `{ "dns": {"servers": ["1.1.1.1"]}, "outbounds": [ {"protocol":"trojan","settings":{"address":"a.test","port":443,"password":"x"}} ] }`,
		"disabled mux":           `{"outbounds":[{"protocol":"vmess","settings":{"address":"a.test"},"mux":{"enabled":false,"concurrency":8}}]}`,
		"mux nobody carries":     `{"outbounds":[{"protocol":"trojan","settings":{"address":"a.test"},"mux":{"enabled":true}}]}`,
		"own multiplex":          `{"outbounds":[{"protocol":"vmess","settings":{"address":"a.test","multiplex":{"maxInnerConns":2}},"mux":{"enabled":true}}]}`,
		"two servers":            `{"outbounds":[{"protocol":"trojan","settings":{"servers":[{"address":"a"},{"address":"b"}]}}]}`,
		"two users":              `{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"a","users":[{"id":"1"},{"id":"2"}]}]}}]}`,
		"no user":                `{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"a"}]}}]}`,
		"no address":             `{"outbounds":[{"protocol":"trojan","settings":{"servers":[{"port":1}]}}]}`,
		"a protocol without one": `{"outbounds":[{"protocol":"freedom","settings":{"servers":[{"address":"a"}]}}]}`,
		"not JSON":               `{"outbounds":[{"servers"`,
		"no outbounds":           `{"servers":1}`,
		"odd shapes":             `{"outbounds":[null,1,{"protocol":7,"mux":3},{"protocol":"vless","settings":"servers"}]}`,
	} {
		if got := Modernize(text); got != text {
			t.Errorf("%s: changed to %s", name, got)
		}
	}
}

func TestTheRestOfTheConfigKeepsItsText(t *testing.T) {
	got := Modernize(`{
		// a comment, as Xray allows
		"big": 12345678901234567890, "html": "<&>",
		"outbounds": [{"protocol":"freedom","settings":{"n":12345678901234567890}},
			{"protocol":"trojan","settings":{"servers":[{"address":"10.0.0.1","port":443,"password":"<&>"}]}}]}`)
	for _, want := range []string{`"big":12345678901234567890`, `"n":12345678901234567890`, `"password":"<&>"`, `"html":"<&>"`} {
		if !strings.Contains(got, want) {
			t.Errorf("%s is gone: %s", want, got)
		}
	}
	if strings.Contains(got, `"servers"`) {
		t.Errorf("a commented config was not converted: %s", got)
	}
}

func sameJSON(t *testing.T, got, want string) {
	t.Helper()
	var g, w any
	if err := json.Unmarshal([]byte(got), &g); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, got)
	}
	if err := json.Unmarshal([]byte(want), &w); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(g, w) {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}
