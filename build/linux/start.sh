#!/bin/sh
set -eu
umask 077

root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
if [ ! -x "$root/out/umiqo" ]; then
    echo "Build the node first with sh build/linux/build.sh" >&2
    exit 1
fi

exec "$root/out/umiqo" -full-node \
    -data-dir "${XDG_DATA_HOME:-$HOME/.local/share}/umiqo" \
    -contract "$root/pkg/logix/contracts/counter.logix" "$@"
