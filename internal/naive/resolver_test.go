// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

package naive

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"

	mdns "github.com/miekg/dns"
	xdns "github.com/xtls/xray-core/app/dns/types"
)

func ask(t *testing.T, env *dialEnv, name string, qtype uint16) *mdns.Msg {
	t.Helper()
	var ptr atomic.Pointer[dialEnv]
	if env != nil {
		ptr.Store(env)
	}
	req := new(mdns.Msg)
	req.SetQuestion(mdns.Fqdn(name), qtype)
	return newResolver(&ptr)(context.Background(), req)
}

func TestResolverAnswersA(t *testing.T) {
	fake := &fakeDNS{answers: map[string][]net.IP{"example.com": {net.ParseIP("192.0.2.5"), net.ParseIP("2001:db8::5")}}}
	resp := ask(t, &dialEnv{dns: fake}, "example.com", mdns.TypeA)
	if resp.Rcode != mdns.RcodeSuccess || len(resp.Answer) != 1 {
		t.Fatalf("response = %v", resp)
	}
	a, ok := resp.Answer[0].(*mdns.A)
	if !ok || !a.A.Equal(net.ParseIP("192.0.2.5")) {
		t.Fatalf("answer = %v", resp.Answer[0])
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if o := fake.options[0]; !o.IPv4Enable || o.IPv6Enable {
		t.Fatalf("an A query asked for %+v", o)
	}
}

func TestResolverAnswersAAAA(t *testing.T) {
	fake := &fakeDNS{answers: map[string][]net.IP{"example.com": {net.ParseIP("192.0.2.5"), net.ParseIP("2001:db8::5")}}}
	resp := ask(t, &dialEnv{dns: fake}, "example.com", mdns.TypeAAAA)
	if len(resp.Answer) != 1 {
		t.Fatalf("response = %v", resp)
	}
	aaaa, ok := resp.Answer[0].(*mdns.AAAA)
	if !ok || !aaaa.AAAA.Equal(net.ParseIP("2001:db8::5")) {
		t.Fatalf("answer = %v", resp.Answer[0])
	}
}

func TestResolverEmptyAnswerIsNoError(t *testing.T) {
	fake := &fakeDNS{answers: map[string][]net.IP{"example.com": {net.ParseIP("192.0.2.5")}}}
	resp := ask(t, &dialEnv{dns: fake}, "example.com", mdns.TypeAAAA)
	if resp.Rcode != mdns.RcodeSuccess || len(resp.Answer) != 0 {
		t.Fatalf("an AAAA query for a v4-only name: %v", resp)
	}
}

func TestResolverOtherTypesAreAnsweredEmptyWithoutAQuery(t *testing.T) {
	fake := &fakeDNS{}
	resp := ask(t, &dialEnv{dns: fake}, "example.com", mdns.TypeHTTPS)
	if resp.Rcode != mdns.RcodeSuccess || len(resp.Answer) != 0 {
		t.Fatalf("response = %v", resp)
	}
	if got := fake.lookups(); len(got) != 0 {
		t.Fatalf("an HTTPS query reached Xray's DNS: %v", got)
	}
}

func TestResolverFailureIsServerFailure(t *testing.T) {
	fake := &fakeDNS{err: errors.New("upstream down")}
	resp := ask(t, &dialEnv{dns: fake}, "example.com", mdns.TypeA)
	if resp.Rcode != mdns.RcodeServerFailure {
		t.Fatalf("rcode = %d, want SERVFAIL", resp.Rcode)
	}
}

func TestResolverKeepsTheDNSRcode(t *testing.T) {
	fake := &fakeDNS{err: xdns.RCodeError(mdns.RcodeNameError)}
	resp := ask(t, &dialEnv{dns: fake}, "nope.example.com", mdns.TypeA)
	if resp.Rcode != mdns.RcodeNameError {
		t.Fatalf("rcode = %d, want NXDOMAIN", resp.Rcode)
	}
}

func TestResolverWithoutEnvironmentIsServerFailure(t *testing.T) {
	resp := ask(t, nil, "example.com", mdns.TypeA)
	if resp.Rcode != mdns.RcodeServerFailure {
		t.Fatalf("rcode = %d, want SERVFAIL", resp.Rcode)
	}
}

func TestResolverWithoutQuestion(t *testing.T) {
	var ptr atomic.Pointer[dialEnv]
	ptr.Store(&dialEnv{dns: &fakeDNS{}})
	resp := newResolver(&ptr)(context.Background(), new(mdns.Msg))
	if resp == nil || resp.Rcode != mdns.RcodeFormatError {
		t.Fatalf("response = %v, want FORMERR", resp)
	}
}
