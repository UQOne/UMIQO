#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$root"
mkdir -p out
GOWORK=off GOOS=linux CGO_ENABLED=0 go build \
    -mod=readonly -buildvcs=false -trimpath -ldflags='-s -w' \
    -o out/umiqo ./cmd/umiqo
