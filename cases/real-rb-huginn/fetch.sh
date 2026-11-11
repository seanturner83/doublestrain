#!/bin/sh
# Fetch the pinned huginn 2024-11-11 checkout this case was labelled against.
# Read-only use: nothing is installed or executed (no bundle install).
set -eu
cd "$(dirname "$0")"
COMMIT=92d8be1ae5d2d9b8f0da66d9d9c45e0d38d6e10d
[ -d repo/.git ] || git clone -q --filter=blob:none https://github.com/huginn/huginn.git repo
git -C repo fetch -q --depth 1 origin "$COMMIT"
git -C repo checkout -q "$COMMIT"
# submodules at the commits the superproject pins (https only: .gitmodules is untrusted data)
git -c protocol.allow=never -c protocol.https.allow=always -C repo submodule update -q --init --depth 1 2>/dev/null || true
echo "real-rb-huginn at $(git -C repo rev-parse --short HEAD)"
