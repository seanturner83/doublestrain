#!/bin/sh
# Fetch the pinned osm 2024-11-14 checkout this case was labelled against.
# Read-only use: nothing is installed or executed (no bundle install).
set -eu
cd "$(dirname "$0")"
COMMIT=314713e73dae99302d02315c9f9182e881ad9241
[ -d repo/.git ] || git clone -q --filter=blob:none https://github.com/openstreetmap/openstreetmap-website.git repo
git -C repo fetch -q --depth 1 origin "$COMMIT"
git -C repo checkout -q "$COMMIT"
git -c protocol.allow=never -c protocol.https.allow=always -C repo submodule update -q --init --depth 1 2>/dev/null || true
echo "real-rb-osm at $(git -C repo rev-parse --short HEAD)"
