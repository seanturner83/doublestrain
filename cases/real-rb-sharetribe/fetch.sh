#!/bin/sh
# Fetch the pinned sharetribe 2024-10-23 checkout this case was labelled against.
# Read-only use: nothing is installed or executed (no bundle install).
set -eu
cd "$(dirname "$0")"
COMMIT=3b733e410bd7c518d70b2403cc2555c42620d4f7
[ -d repo/.git ] || git clone -q --filter=blob:none https://github.com/sharetribe/sharetribe.git repo
git -C repo fetch -q --depth 1 origin "$COMMIT"
git -C repo checkout -q "$COMMIT"
git -c protocol.allow=never -c protocol.https.allow=always -C repo submodule update -q --init --depth 1 2>/dev/null || true
echo "real-rb-sharetribe at $(git -C repo rev-parse --short HEAD)"
