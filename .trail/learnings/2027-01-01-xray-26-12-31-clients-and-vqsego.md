---
title: Xray 26.12.31 clients and servers work with 26.12.22 ones over every rewritten transport
author: VQSeGo
date: 2027-01-01
branch: main
id: l-00248337
scope: repo
status: active
src: agent
touches:
  - internal/naive/outbound.go
  - internal/naive/dialer.go
  - scripts/check-xray-patches.sh
---

## Decided
Core moves to Xray 26.12.31 before its next release, because the balancer and ping changes need a Core release anyway and one is less work than two.

The old "sudoku" mask is not converted to "tsudoku", because the two take different settings and a different password form, so a converted config could not reach its server.

## Watch out
- This Xray rewrote HTTP/2, gRPC and WebSocket, so old and new were run against each other on one machine: TLS with WebSocket, gRPC and XHTTP over h2 as Chrome, Firefox and Safari, XHTTP over h3, gRPC multi mode, HTTPUpgrade, Vision. Download, upload and six parallel downloads of 12 MB matched in both directions.
- REALITY, CDNs and real networks were not part of that, and no Android library was built, because there is no NDK on that machine.

In the code: internal/naive/outbound.go, internal/naive/dialer.go; scripts/check-xray-patches.sh.
