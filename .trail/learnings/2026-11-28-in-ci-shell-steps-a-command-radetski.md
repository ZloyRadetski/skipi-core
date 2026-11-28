---
title: "In CI shell steps, a command substitution inside export or echo hides a failure, so builds went on unpatched"
author: Radetski
date: 2026-11-28
branch: feat/naive
id: l-cdc742a9
scope: repo
status: active
src: agent
touches:
  - ".github/workflows/build-aar.yml"
  - scripts/fetch-cronet.sh
  - scripts/fetch-singbox.sh
---

## Decided
Every value a later command depends on is assigned on its own line (`modfile="$(go run ./tools/xrayoverlay)"`, then `export GOFLAGS="-modfile=$modfile"`), so `bash -e` stops the step when the producer fails. `export X="$(cmd)"` and `echo "X=$(cmd)" >> $GITHUB_ENV` always succeed and pass on an empty value.

## Tried and ruled out
- Trusting a green overlay step: on a runner whose module cache missed, xrayoverlay failed (xray-core not downloaded), GOFLAGS became "-modfile=", and every job compiled unpatched xray and failed later with "undefined: conf.RegisterOutboundConfig". The overlay now downloads the module itself.

## Watch out
- The GitHub Ubuntu image presets ANDROID_NDK_HOME to its own NDK (27.x). setup-ndk does not override it; pass its ndk-path output to the build step, or cronet's arm64 PAuth relocations fail to link.
- Git Bash's sha256sum prints "\<sum>" when the file path contains a backslash (the Windows runner temp dir); hash from stdin.
- Job logs need a signed-in client; failed step annotations are public through the check-runs API.

In the code: .github/workflows/build-aar.yml, build-desktop.yml, tools/xrayoverlay (moduleInfo), scripts/fetch-cronet.sh, scripts/fetch-singbox.sh.
