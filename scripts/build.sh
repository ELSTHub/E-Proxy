#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

VERSION="${VERSION:-1.0.0}"
OUT_DIR="${OUT_DIR:-$ROOT/dist}"

echo "==> Building web console"
cd "$ROOT/web"
if [ ! -d node_modules ]; then
  npm install
fi
npm run build
cd "$ROOT"

mkdir -p "$OUT_DIR"

build() {
  local goos="$1"
  local goarch="$2"
  local ext=""
  if [ "$goos" = "windows" ]; then
    ext=".exe"
  fi
  local out="$OUT_DIR/eproxy-$goos-$goarch$ext"
  echo "==> Building $out"
  CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" \
    go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o "$out" ./cmd/eproxy
}

build linux amd64
build linux arm64
build darwin amd64
build darwin arm64
build windows amd64
build windows arm64

echo "==> Done"
ls -lh "$OUT_DIR"
