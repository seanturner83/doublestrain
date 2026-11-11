#!/bin/sh
# Fetch the pinned fatfreecrm 2024-11-08 checkout this case was labelled against.
# Read-only use: nothing is installed or executed (no bundle install).
set -eu
cd "$(dirname "$0")"
COMMIT=9589ab1ebfc6451f7a5eb162dce925aa93df520a
[ -d repo/.git ] || git clone -q --filter=blob:none https://github.com/fatfreecrm/fat_free_crm.git repo
git -C repo fetch -q --depth 1 origin "$COMMIT"
git -C repo checkout -q "$COMMIT"
git -c protocol.allow=never -c protocol.https.allow=always -C repo submodule update -q --init --depth 1 2>/dev/null || true
echo "real-rb-fatfreecrm at $(git -C repo rev-parse --short HEAD)"
