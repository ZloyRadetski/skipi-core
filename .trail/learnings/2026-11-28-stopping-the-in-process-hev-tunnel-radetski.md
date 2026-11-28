---
title: "Stopping the in-process hev tunnel waits for readiness without a time limit, on purpose"
author: Radetski
date: 2026-11-28
branch: feat/naive
id: l-e3481645
scope: repo
status: active
src: agent
touches:
  - desktop/egress/dialer.go
  - desktop/multilink/identity_test.go
  - desktop/multilink/phone_test.go
  - desktop/multilink/sched.go
  - desktop/multilink/sched_starve_test.go
  - desktop/multilink/sched_test.go
  - desktop/netbind/binder.go
  - desktop/netbind/binder_test.go
  - internal/naive/conf.go
  - internal/naive/conf_test.go
---

## Decided
Stopping the in-process hev tunnel waits without a time limit until hev reports ready (then quits it) or exits. Callers bound the whole stop from outside instead.

## Tried and ruled out
A bounded wait (about 5 s) before sending quit, suggested by a review. If hev becomes ready after the bound, quit is never sent and hev keeps running with the TUN. A thread stuck inside C cannot be killed from the process anyway, so the bound fixes nothing.

## Watch out
skipi_hev_wait_ready returns 1 on ready and -1 on exit, so the long wait does end when hev dies during init.

In the code: internal/hevtun/hevtun_cgo.go Stop, internal/hevtun/hevtun_cgo.c skipi_hev_wait_ready.
