// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

package naive

import (
	"strings"
	"testing"

	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	coreserial "github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/main/distro/all"
)

func newInstance(t *testing.T, config string) *core.Instance {
	t.Helper()
	cfg, err := coreserial.LoadJSONConfig(strings.NewReader(config))
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	inst, err := core.New(cfg)
	if err != nil {
		t.Fatalf("create instance: %v", err)
	}
	t.Cleanup(func() { _ = inst.Close() })
	return inst
}

func naiveHandlerOf(t *testing.T, inst *core.Instance, tag string) *Handler {
	t.Helper()
	manager := inst.GetFeature(outbound.ManagerType()).(*proxyman.Manager)
	handler := manager.GetHandler(tag)
	if handler == nil {
		t.Fatalf("no outbound %q", tag)
	}
	h, ok := handler.(*proxyman.Handler).GetOutbound().(*Handler)
	if !ok {
		t.Fatalf("outbound %q is %T, want the naive handler", tag, handler.(*proxyman.Handler).GetOutbound())
	}
	return h
}

func TestJSONConfigCreatesTheNaiveHandler(t *testing.T) {
	f := &fakeFactory{}
	swapFactory(t, f)
	swapPool(t, newPool())

	inst := newInstance(t, `{
		"outbounds": [{
			"tag": "naive-1",
			"protocol": "naive",
			"settings": {
				"address": "naive.example.com", "port": 443, "user": "u", "pass": "p",
				"quic": true, "serverName": "front.example.com",
				"headers": {"X-Test": "1"}, "insecureConcurrency": 2
			}
		}]
	}`)
	h := naiveHandlerOf(t, inst, "naive-1")
	if h.config.Address != "naive.example.com" || h.config.Port != 443 || !h.config.Quic ||
		h.config.ServerName != "front.example.com" || h.config.InsecureConcurrency != 2 || h.config.Headers["X-Test"] != "1" {
		t.Fatalf("handler config = %v", h.config)
	}
	if f.started() != 0 {
		t.Fatal("an engine started when the instance was created: it must wait for the first stream")
	}
	if h.lease == nil {
		t.Fatal("the handler holds no engine lease")
	}
	if h.usesDialerProxy {
		t.Fatal("a handler without dialerProxy reports one")
	}
}

func TestJSONConfigSeesTheDialerProxy(t *testing.T) {
	swapFactory(t, &fakeFactory{})
	swapPool(t, newPool())
	inst := newInstance(t, `{
		"outbounds": [
			{"tag": "hop", "protocol": "freedom"},
			{"tag": "naive-1", "protocol": "naive",
			 "settings": {"address": "naive.example.com", "port": 443},
			 "streamSettings": {"sockopt": {"dialerProxy": "hop"}}}
		]
	}`)
	h := naiveHandlerOf(t, inst, "naive-1")
	if !h.usesDialerProxy || h.sockopt.GetDialerProxy() != "hop" {
		t.Fatalf("usesDialerProxy = %v, sockopt = %v", h.usesDialerProxy, h.sockopt)
	}
}

func TestJSONConfigsWithTheSameServerShareAnEngine(t *testing.T) {
	f := &fakeFactory{}
	swapFactory(t, f)
	p := newPool()
	swapPool(t, p)
	inst := newInstance(t, `{
		"outbounds": [
			{"tag": "a", "protocol": "naive", "settings": {"address": "naive.example.com", "port": 443}},
			{"tag": "b", "protocol": "naive", "settings": {"address": "naive.example.com", "port": 443}},
			{"tag": "c", "protocol": "naive", "settings": {"address": "other.example.com", "port": 443}}
		]
	}`)
	_ = inst
	if p.size() != 2 {
		t.Fatalf("pool entries = %d, want 2 (a and b share one)", p.size())
	}
}

func TestClosingTheInstanceReleasesTheEngines(t *testing.T) {
	swapFactory(t, &fakeFactory{})
	p := newPool()
	swapPool(t, p)
	clock := &fakeClock{}
	p.afterFunc = clock.afterFunc
	cfg, err := coreserial.LoadJSONConfig(strings.NewReader(`{
		"outbounds": [{"tag": "a", "protocol": "naive", "settings": {"address": "naive.example.com", "port": 443}}]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	inst, err := core.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if p.size() != 1 {
		t.Fatalf("pool entries = %d, want 1", p.size())
	}
	if err := inst.Close(); err != nil {
		t.Fatal(err)
	}
	// Never started: nothing to close, nothing kept.
	clock.fire()
	if p.size() != 0 {
		t.Fatalf("pool entries after Close = %d, want 0", p.size())
	}
}

func TestInvalidSettingsFailTheConfig(t *testing.T) {
	_, err := coreserial.LoadJSONConfig(strings.NewReader(`{
		"outbounds": [{"tag": "a", "protocol": "naive", "settings": {"address": "naive.example.com", "port": 0}}]
	}`))
	if err == nil || !strings.Contains(err.Error(), "port") {
		t.Fatalf("err = %v, want the port validation error", err)
	}
}
