#!/bin/sh
# Fetch the pinned danbooru 2024-11-10 checkout this case was labelled against.
# Read-only use: nothing is installed or executed (no bundle install).
set -eu
cd "$(dirname "$0")"
COMMIT=7fbb30308de9f8af618ed2221684ec5b4acda391
[ -d repo/.git ] || git clone -q --filter=blob:none https://github.com/danbooru/danbooru.git repo
git -C repo fetch -q --depth 1 origin "$COMMIT"
git -C repo checkout -q "$COMMIT"
# submodules at the commits the superproject pins (https only: .gitmodules is untrusted data)
git -c protocol.allow=never -c protocol.https.allow=always -C repo submodule update -q --init --depth 1 2>/dev/null || true
echo "real-rb-danbooru at $(git -C repo rev-parse --short HEAD)"
