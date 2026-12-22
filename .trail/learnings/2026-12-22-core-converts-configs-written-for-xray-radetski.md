---
title: "Core converts configs written for Xray before 26.12, so the apps keep sending the old form"
author: Radetski
date: 2026-12-22
branch: chore/xray-26.12.22
id: l-ad1f6a5d
scope: repo
status: active
src: agent
touches:
  - amneziawg_bridge_auth.go
  - amneziawg_socks_auth_test.go
  - controller.go
  - go.mod
  - go.sum
  - internal/amneziawg/rewrite.go
  - internal/connlog/connlog.go
  - internal/naive/dialer.go
  - internal/naive/load_test.go
  - internal/naive/outbound.go
---

## Decided
- Xray 26.12 refuses the nested server lists of an outbound and ignores its mux block. Core rewrites both before it parses a config, for a session and for a probe, because users keep raw configs in the old form and the apps are released separately from Core.
- Multiplexing survives only for VLESS and VMess, the two protocols Xray kept it for. Trojan, Shadowsocks, SOCKS and HTTP connect without it.
- A concurrency the user wrote is used as written. The older Xray raised every value up to 128 to 128.
- An outbound the older Xray refused as well (two servers, two users) is left alone, so Xray reports the reason.

In the code: `internal/xrayconfig` (`Load`, `Modernize`); every new place that parses a config must call `xrayconfig.Load`, not `LoadJSONConfig`.

## Tried and ruled out
- Changing only the generators in the app: imported and hand-written configs would stop working.
- Pinning Xray by its tag: Go refuses v26 without a /v26 module path, so go.mod pins the commit of the tag.

## Watch out
- UDP with its own pool turned off (negative xudpConcurrency) while the TCP pool is on used to bypass multiplexing; now it shares the TCP pool. Xray has no way to express the old case.
- The geo start benchmark mostly measures the cache of earlier starts in the same process. Compare versions by the first start of a fresh process.
