#!/usr/bin/env sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
cd "$(dirname "$0")"
test -f vendor/modules.txt || go mod vendor
CGO_ENABLED=0 go test -mod=vendor ./...
mkdir -p dist
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -mod=vendor -buildvcs=false -trimpath -ldflags '-s -w -buildid=' -o dist/awg-connect-arm64 .
CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 go build -mod=vendor -buildvcs=false -trimpath -ldflags '-s -w -buildid=' -o dist/awg-connect-armv7 .
python3 package.py
