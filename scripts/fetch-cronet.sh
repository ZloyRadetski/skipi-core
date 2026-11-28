#!/usr/bin/env bash
# Puts libcronet of a desktop platform into a folder: the library the NaiveProxy outbound loads at run time
# from beside the Core library (internal/naive, purego mode). It comes from the cronet-go commit pinned in go.mod,
# checked against the sha256 below, so it always matches the Go bindings the Core was built with.
#
#   scripts/fetch-cronet.sh linux-amd64   <dir>   # libcronet.so  (any host)
#   scripts/fetch-cronet.sh windows-amd64 <dir>   # libcronet.dll (any host)
#   scripts/fetch-cronet.sh darwin-arm64  <dir>   # libcronet.dylib, linked here from libcronet.a (macOS host)
#   scripts/fetch-cronet.sh darwin-amd64  <dir>
#
# cronet-go publishes no dylib for macOS, only the static archive that sing-box links into its binary, so on
# macOS the dylib is linked from it: only the objects the exported Cronet API needs, with that API exported.
# The archive is pinned; the dylib is not reproducible byte for byte and is checked by its exports instead.
#
# Android needs none of this: cronet is linked into libgojni.so (internal/naive/lib_android_*.go).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Must be the commit of github.com/sagernet/cronet-go in go.mod; checked below.
CRONET_GO_COMMIT=ccefd17767e7b91299e0d54a6b1bb0468cf9173f

platform="${1:-}"
out="${2:-}"
if [ -z "$platform" ] || [ -z "$out" ]; then
  echo "usage: $0 <linux-amd64|windows-amd64|darwin-arm64|darwin-amd64> <dir>" >&2
  exit 2
fi

case "$platform" in
  linux-amd64)   dir=linux_amd64;   file=libcronet.so;  sha=fcc7c263c15e4276a315dc094f584f8737874387d06830fd9c29e3acf7a44aa9 ;;
  windows-amd64) dir=windows_amd64; file=libcronet.dll; sha=605af9efeb8daeab3926f6c3f34e0f075edf31645e2952be2e2a5dca13a97fc2 ;;
  darwin-arm64)  dir=darwin_arm64;  file=libcronet.a;   sha=d25cd5f048901cc16abbf875a9ca79ad542656e34c44d184acf4ef8823733be9; arch=arm64 ;;
  darwin-amd64)  dir=darwin_amd64;  file=libcronet.a;   sha=7959e707e5405c033338e00562348ce0249ce1be26f05bc62d5755ee8bab0931; arch=x86_64 ;;
  *) echo "unknown platform: $platform" >&2; exit 2 ;;
esac

pinned="$(awk '$1 == "github.com/sagernet/cronet-go" { print $2 }' "$ROOT/go.mod")"
if [ "${pinned##*-}" != "${CRONET_GO_COMMIT:0:12}" ]; then
  echo "go.mod pins cronet-go $pinned, but this script fetches $CRONET_GO_COMMIT: update CRONET_GO_COMMIT and the sha256 sums together" >&2
  exit 1
fi

sha256() {
  # From stdin: Git Bash's sha256sum puts a backslash before the sum when the file name holds one.
  if command -v sha256sum >/dev/null 2>&1; then sha256sum < "$1" | cut -d' ' -f1; else shasum -a 256 < "$1" | cut -d' ' -f1; fi
}

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Only the one platform folder of the commit (the repository carries every platform's archive), and the
# purego loader, which names the functions the library must export. MSYS would turn the sparse-checkout
# patterns into Windows paths.
(
  cd "$work"
  git init -q src
  cd src
  git remote add origin https://github.com/sagernet/cronet-go.git
  MSYS_NO_PATHCONV=1 git sparse-checkout set --no-cone "/lib/$dir/" /internal/cronet/loader_unix.go
  git -c core.autocrlf=false fetch -q --depth=1 --filter=blob:none origin "$CRONET_GO_COMMIT"
  git -c core.autocrlf=false checkout -q FETCH_HEAD
)
src="$work/src/lib/$dir"

got="$(sha256 "$src/$file")"
if [ "$got" != "$sha" ]; then
  echo "$dir/$file: sha256 $got, want $sha" >&2
  exit 1
fi

mkdir -p "$out"
if [ "$file" != libcronet.a ]; then
  cp "$src/$file" "$out/$file"
  echo "$out/$file"
  exit 0
fi

if [ "$(uname -s)" != Darwin ]; then
  echo "libcronet.dylib is linked from libcronet.a and needs a macOS host" >&2
  exit 1
fi

# The exported API. -force_load would drag in every object and fail on Apple-only code nothing calls;
# -u pulls in just what these symbols need.
nm -gU "$src/libcronet.a" 2>/dev/null |
  awk '$2 == "T" && ($3 ~ /^_Cronet_/ || $3 ~ /^_bidirectional_stream/) { print $3 }' | sort -u > "$work/exports.txt"
if [ ! -s "$work/exports.txt" ]; then
  echo "no Cronet API symbols in $dir/libcronet.a" >&2
  exit 1
fi
undefined=()
while read -r symbol; do undefined+=("-Wl,-u,$symbol"); done < "$work/exports.txt"

# The system libraries and frameworks are the ones cronet-go links the archive with in cgo mode.
# The line is "// #cgo LDFLAGS: ${SRCDIR}/libcronet.a <libraries and frameworks>": fields 5 and on.
read -r -a system_libs <<< "$(awk '$2 == "#cgo" && $3 == "LDFLAGS:" { for (i = 5; i <= NF; i++) printf "%s ", $i }' "$src/libcronet_cgo.go" | tr -d '\r')"
if [ "${#system_libs[@]}" -eq 0 ]; then
  echo "cannot read the link flags of $dir/libcronet_cgo.go" >&2
  exit 1
fi

# 13.0: the archive's objects are built for it.
clang++ -dynamiclib -arch "$arch" -mmacosx-version-min=13.0 \
  -o "$out/libcronet.dylib" -install_name @rpath/libcronet.dylib \
  "${undefined[@]}" "$src/libcronet.a" \
  -Wl,-exported_symbols_list,"$work/exports.txt" -Wl,-dead_strip \
  "${system_libs[@]}"

# Every function cronet-go's purego loader looks up must be exported; the rest of the header it never calls.
grep -oE 'registerFunc\(&[A-Za-z0-9_]+, "[A-Za-z0-9_]+"\)' "$work/src/internal/cronet/loader_unix.go" |
  sed -E 's/.*"([A-Za-z0-9_]+)".*/_\1/' | sort -u > "$work/required.txt"
if [ ! -s "$work/required.txt" ]; then
  echo "cannot read the functions cronet-go's loader needs (internal/cronet/loader_unix.go)" >&2
  exit 1
fi
missing="$(comm -23 "$work/required.txt" <(nm -gU "$out/libcronet.dylib" | awk '{ print $3 }' | sort -u))"
if [ -n "$missing" ]; then
  echo "libcronet.dylib does not export what cronet-go loads:" >&2
  echo "$missing" >&2
  exit 1
fi
echo "$out/libcronet.dylib"
