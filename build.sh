#!/bin/sh
set -eu
cd "$(dirname "$0")"
mkdir -p dist
export CGO_ENABLED=0
for arch in amd64 arm64; do
 GOOS=linux GOARCH=$arch go build -trimpath -buildvcs=false -ldflags="-s -w" -o dist/anywan-linux-$arch ./cmd/anywan
done
GOOS=android GOARCH=arm64 go build -trimpath -buildvcs=false -buildmode=pie -ldflags="-s -w" -o dist/libanywan.so ./cmd/anywan
