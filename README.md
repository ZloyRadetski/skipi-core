# SKIPI Core (`skipicore`)

[![Go Reference](https://pkg.go.dev/badge/github.com/ZloyRadetski/skipi-core.svg)](https://pkg.go.dev/github.com/ZloyRadetski/skipi-core)
[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue.svg)](LICENSE)

**`skipicore`** is an ultra-fast, modern Go wrapper library around the official [Xray-core](https://github.com/XTLS/Xray-core) engine, specifically designed for seamless mobile integration ([SKIPI](https://github.com/ZloyRadetski/skipi-box) on Android).

## Layout

The root package is the gomobile-bound facade; implementation lives in `internal/` and the desktop
host code in `desktop/`. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the map, the gomobile
binding rule and how to add an exported function. The exported API is pinned by
`testdata/public_api.golden` (`go test .` fails when it changes).

---

## Build (AAR for Android)

```bash
go install golang.org/x/mobile/cmd/gomobile@latest
gomobile init
git submodule update --init --recursive   # hev-socks5-tunnel (HEV TUN) and its nested submodules
export ANDROID_NDK_HOME=/path/to/ndk       # NDK r28 or newer (cronet, see NaiveProxy)
scripts/build-android.sh                   # -> skipicore.aar
```

`scripts/build-android.sh` first runs `scripts/build-hev-android.sh`, which builds
[hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel) (`third_party/hev-socks5-tunnel`,
pinned to 2.19.3) as static libraries for arm64-v8a, armeabi-v7a, x86 and x86_64 into
`build/hev/android/<abi>/`. The submodule is copied, patched with
`third_party/patches/hev-socks5-tunnel/*.patch` (readiness callback, credential-free logs) and built
with `ndk-build`, so it works in Git Bash on Windows as well as on Linux. It then runs
`gomobile bind` with `-androidapi 24 -javapkg=app.skipi.core -ldflags=-checklinkname=0` and
`CGO_LDFLAGS=-Wl,-z,max-page-size=16384` (16 KB page alignment for Android 15+;
`-checklinkname=0` is required by github.com/wlynxg/anet with Go 1.23+), which links the hev
libraries into `libgojni.so` through cgo. `internal/hevtun` is the Go side: Android and Linux
(cgo) link hev in process, Windows runs the hev executable the library carries as a supervised
process, macOS runs the one it carries under a root supervisor started through the system's
administrator prompt (osascript), and every other build gets a stub that returns "HEV TUN is not
built into this Core on <GOOS>".

In PowerShell, quote `'-javapkg=app.skipi.core'` so the dotted Java package
prefix is passed to `gomobile` as one argument.

### Patched xray-core

The Core is built against xray-core with small patches: one set speeds up geo loading (about 2.5x faster
tunnel start, about 3x lower peak memory with heavy geo rules, `patches/xray-geodata`), one adds the hook
the NaiveProxy outbound registers itself with (`patches/xray-naive`), and one makes balancer probes cheaper on the
battery (`patches/xray-observatory`). Every set under `patches/` is applied at
build time by `go run ./tools/xrayoverlay`, which prints a `go.mod` variant to build with:
`GOFLAGS="-modfile=$(go run ./tools/xrayoverlay)"`. The desktop build in skipi-box does this;
`scripts/build-android.sh` adds the same `replace` to go.mod while it runs (gomobile cannot use
`-modfile`) and restores go.mod afterwards. Any other build must patch too: `internal/naive` does not compile
without `patches/xray-naive`. After every xray-core update run `scripts/check-xray-patches.sh` (see
`patches/xray-geodata/README.md`).

### NaiveProxy

`"protocol": "naive"` is a native outbound (`internal/naive`, see `docs/ARCHITECTURE.md`) on top of cronet, the
Chromium network stack. Android links cronet statically (NDK r28 or newer). The desktop library loads `libcronet`
(`.dll`, `.so`, `.dylib`) from the folder of the Core library, so a desktop build needs `-tags with_purego`
(for `go build` and for `go test`) and ships `libcronet` built from the commit pinned in `go.mod`
(`github.com/sagernet/cronet-go`) beside the library. Without the tag the outbound still parses, and its streams fail
with "naive: not available in this build".

`scripts/fetch-cronet.sh <linux-amd64|windows-amd64|darwin-arm64|darwin-amd64> <dir>` puts that `libcronet` into
`<dir>`, checked against pinned SHA-256 sums. cronet-go publishes no dylib for macOS, so there the script links
`libcronet.dylib` from the pinned `libcronet.a` (macOS host). In an app bundle it may also sit in
`Contents/Frameworks`; sign it with the same identity as the Core library, or library validation of the hardened
runtime refuses it.

The end-to-end test (`internal/naive/integration_test.go`, HTTP/2 and HTTP/3) runs against a local sing-box, which
`scripts/fetch-singbox.sh <platform> <dir>` provides:
`SKIPI_NAIVE_IT=1 SKIPI_CRONET_LIBRARY=<libcronet> SKIPI_NAIVE_SINGBOX=<sing-box> go test -tags with_purego -run Integration ./internal/naive`.
CI runs it on Windows, Linux and both macOS architectures.

## Build (shared library for desktop)

`cmd/skipicore-desktop` packages the same SKIPI Core process as a native shared
 library. It does not launch an external `xray` process. The initial desktop
 targets are Windows x64 and Linux x64.

The build needs a GCC-compatible C compiler. On Windows, use MSYS2 UCRT64 with
`mingw-w64-ucrt-x86_64-gcc`; Visual Studio's `cl.exe` alone is not compatible
with the flags used by Go's CGo toolchain.

On Linux, build HEV TUN first (needs `gcc`, `make`, `patch`; the submodules must be checked out
with `git submodule update --init --recursive`). It links into `libskipicore.so`:

```bash
scripts/build-hev-linux.sh     # -> build/hev/linux-amd64/*.a (patched copy of the submodule, -fPIC)
scripts/fetch-cronet.sh linux-amd64 .   # -> libcronet.so, shipped beside libskipicore.so
GOFLAGS="-modfile=$(go run ./tools/xrayoverlay)" \
CGO_ENABLED=1 go build -tags skipi_hev,with_purego -buildmode=c-shared -trimpath -ldflags='-s -w -buildid= -checklinkname=0' -o libskipicore.so ./cmd/skipicore-desktop
nm -D libskipicore.so | grep hev_socks5_tunnel_main_from_str   # HEV TUN is in the library
```

On macOS and Windows hev runs as a process of its own, and the library carries it: the files go
into `internal/hevpayload/payload/` before `go build` and are embedded (`go:embed`), so the host
application ships no hev and the session plan names no executable. A library built without them
works but reports "does not carry the HEV TUN runtime" when a tunnel is started.

```bash
scripts/stage-hev-payload.sh windows   # any host: official hev 2.20.0 (pinned SHA-256) + Wintun
scripts/stage-hev-payload.sh macos     # macOS host: hev built from the submodule (scripts/build-hev-mac.sh)
scripts/stage-hev-payload.sh clean     # back to the placeholder
```

```powershell
$env:CGO_ENABLED = "1"
$env:CC = "gcc"
$env:CXX = "g++"
$env:GOFLAGS = "-modfile=$(go run ./tools/xrayoverlay)"
go build -tags with_purego -buildmode=c-shared -trimpath -ldflags='-s -w -buildid= -checklinkname=0' -o skipicore.dll ./cmd/skipicore-desktop
bash scripts/fetch-cronet.sh windows-amd64 .   # -> libcronet.dll, shipped beside skipicore.dll
```

The command produces `skipicore.dll` and Go's generated C header. The stable
consumer-facing declaration is
[`desktop/include/skipicore_desktop.h`](desktop/include/skipicore_desktop.h).
Call `SkipiCoreDesktopInitializeAssets` with a directory containing the core
assets before creating a session. Strings returned by the API must be released
with `SkipiCoreDesktopFreeString`.

GitHub Actions builds and tests every platform on each pull request and push to `main`
(`build-aar.yml`, `build-desktop.yml`); those workflows never publish.

### Release

Commit the new version to `VERSION` (for example `v1.5.0`) on `main`, or run `release.yml` by hand. It builds
the AAR, Windows, Linux and both macOS architectures, and only when every one of them succeeded creates the tag at
that commit and the release with all files at once (assembled as a draft, published last). If any platform fails,
no tag and no release appear; what was built stays as artifacts of that run. Do not push `v*` tags by hand.
A version that is already tagged is not built again.

Release files: `skipicore.aar`; `skipicore.dll`, `libcronet.dll`, `skipicore-windows-amd64.zip`;
`libskipicore.so`, `libcronet.so`, `skipicore-linux-amd64.tar.gz`; `libskipicore-macos-<arch>.dylib`,
`libcronet-macos-<arch>.dylib`, `skipicore-macos-<arch>.zip` (arm64, amd64); `sha256sums-desktop.txt`.

---

## 📄 License

This project is licensed under the [GPL-3.0 License](LICENSE).
