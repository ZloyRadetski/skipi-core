// Copyright 2026, Radetski
// SPDX-License-Identifier: GPL-3.0

package naive

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"

	mdns "github.com/miekg/dns"
	xdns "github.com/xtls/xray-core/app/dns/types"
)

// answerTTL is the TTL of the records handed to cronet, which keeps its own cache for that long.
const answerTTL = 60

// newResolver is the DNS server cronet's engine asks for the names it resolves itself. It answers A and AAAA
// through the DNS feature of the running Xray instance, so a lookup follows the config's DNS servers, hosts and
// strategies like any other of Xray's, and leaves every other record type empty. DNS-over-HTTPS stays off in the
// engine (the library's DnsServerOverride is what routes its lookups here), so nothing bypasses this.
//
// The name of the naive server never arrives here: cronet answers it with a placeholder address and gives the
// dialer the name (see dialer).
func newResolver(env *atomic.Pointer[dialEnv]) func(ctx context.Context, request *mdns.Msg) *mdns.Msg {
	return func(ctx context.Context, request *mdns.Msg) *mdns.Msg {
		reply := new(mdns.Msg)
		reply.SetReply(request)
		if len(request.Question) == 0 {
			reply.Rcode = mdns.RcodeFormatError
			return reply
		}
		question := request.Question[0]
		if question.Qtype != mdns.TypeA && question.Qtype != mdns.TypeAAAA {
			return reply
		}
		e := env.Load()
		if e == nil || e.dns == nil {
			reply.Rcode = mdns.RcodeServerFailure
			return reply
		}
		wantV4 := question.Qtype == mdns.TypeA
		ips, _, err := e.dns.LookupIP(ctx, strings.TrimSuffix(question.Name, "."), xdns.IPOption{IPv4Enable: wantV4, IPv6Enable: !wantV4})
		if err != nil && !errors.Is(err, xdns.ErrEmptyResponse) {
			reply.Rcode = mdns.RcodeServerFailure
			if rcode := xdns.RCodeFromError(err); rcode != 0 {
				reply.Rcode = int(rcode)
			}
			return reply
		}
		header := mdns.RR_Header{Name: question.Name, Rrtype: question.Qtype, Class: mdns.ClassINET, Ttl: answerTTL}
		for _, ip := range ips {
			if ip4 := ip.To4(); ip4 != nil && wantV4 {
				reply.Answer = append(reply.Answer, &mdns.A{Hdr: header, A: net.IP(ip4)})
			} else if ip4 == nil && !wantV4 {
				reply.Answer = append(reply.Answer, &mdns.AAAA{Hdr: header, AAAA: ip})
			}
		}
		return reply
	}
}
