---
title: "Every Core build and test must go through the xray overlay, because the naive outbound registers through a hook that only the patched xray has"
author: Radetski
date: 2026-11-28
branch: feat/naive
id: l-04b355eb
scope: repo
status: active
src: agent
touches:
  - patches/xray-naive/_add/infra/conf/skipi_outbounds.go
  - scripts/build-android.sh
---

## Decided
Naive registers its JSON settings through `conf.RegisterOutboundConfig`, a single new file that patches/xray-naive adds to the overlay copy of xray. This is because xray's outbound loader is a closed map and the only way in without editing xray's own code is its existing `ConfigCreatorCache.RegisterCreator`. As a result `internal/naive`, and with it the root package, does not compile against plain xray-core.

## Tried and ruled out
A modify patch on xray's loader map: ruled out because it changes upstream code, so it can break on every xray bump.

## Watch out
- `go test ./...` without `GOFLAGS=-modfile=$(go run ./tools/xrayoverlay)` fails with undefined RegisterOutboundConfig. gopls shows broken imports unless it uses that modfile. The Windows desktop CI job used to test without the overlay.
- Desktop builds and tests also need `-tags with_purego`. Without it, naive streams fail with "not available in this build".

In the code: patches/xray-naive/_add/infra/conf/skipi_outbounds.go, tools/xrayoverlay (applies every set and hashes go.mod/go.sum into its stamp), scripts/build-android.sh (replace to the overlay).
