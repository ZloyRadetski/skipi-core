#!/usr/bin/env bash
# Puts the sing-box the NaiveProxy integration test runs as its server (internal/naive/integration_test.go,
# SKIPI_NAIVE_SINGBOX) into a folder and prints the path of the binary. Test-only: nothing ships it.
#
#   scripts/fetch-singbox.sh <linux-amd64|windows-amd64|darwin-arm64|darwin-amd64> <dir>
set -euo pipefail

VERSION=1.14.6

platform="${1:-}"
out="${2:-}"
if [ -z "$platform" ] || [ -z "$out" ]; then
  echo "usage: $0 <linux-amd64|windows-amd64|darwin-arm64|darwin-amd64> <dir>" >&2
  exit 2
fi

case "$platform" in
  linux-amd64)   ext=tar.gz; sha=273e16c1c7881bee94d71e2e38f5bbb5e14971995fd8dd4e145394bf6d23311b ;;
  windows-amd64) ext=zip;    sha=c298c9c295d320ac838aa284a36121cd6f1450feb6768b56fa4ed59f0d24517b ;;
  darwin-arm64)  ext=tar.gz; sha=86846438c4e4f1ae15dacf3567fe8cedbc33381162d0a474d921755683aa8174 ;;
  darwin-amd64)  ext=tar.gz; sha=7613bc6d825c402a56fcce8ea00ac3abd31aacfaf85980c071a990e26f6d9c79 ;;
  *) echo "unknown platform: $platform" >&2; exit 2 ;;
esac

sha256() {
  # From stdin: Git Bash's sha256sum puts a backslash before the sum when the file name holds one.
  if command -v sha256sum >/dev/null 2>&1; then sha256sum < "$1" | cut -d' ' -f1; else shasum -a 256 < "$1" | cut -d' ' -f1; fi
}

name="sing-box-$VERSION-$platform"
mkdir -p "$out"
archive="$out/$name.$ext"
curl -fsSL --retry 3 -o "$archive" "https://github.com/SagerNet/sing-box/releases/download/v$VERSION/$name.$ext"
got="$(sha256 "$archive")"
if [ "$got" != "$sha" ]; then
  echo "$name.$ext: sha256 $got, want $sha" >&2
  exit 1
fi
if [ "$ext" = zip ]; then
  # Python, not unzip: Git Bash on GitHub's Windows runner has no unzip.
  # python first: on Windows python3 may be the Microsoft Store stub.
  PYTHON="${PYTHON:-$(command -v python || command -v python3 || echo python3)}"
  "$PYTHON" -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])' "$archive" "$out"
else
  tar -xzf "$archive" -C "$out"
fi
rm -f "$archive"

binary="$out/$name/sing-box"
[ "$platform" = windows-amd64 ] && binary="$binary.exe"
chmod +x "$binary"
echo "$binary"
