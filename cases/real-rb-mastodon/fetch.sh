#!/bin/sh
# Fetch the pinned mastodon v4.2.0 checkout this case was labelled against.
# Read-only use: nothing is installed or executed (no bundle install).
set -eu
cd "$(dirname "$0")"
COMMIT=4fcc026f0f1b12a9de21a3af33375a9c8867dd55
[ -d repo/.git ] || git clone -q --filter=blob:none https://github.com/mastodon/mastodon.git repo
git -C repo fetch -q --depth 1 origin "$COMMIT"
git -C repo checkout -q "$COMMIT"
# submodules at the commits the superproject pins (https only: .gitmodules is untrusted data)
git -c protocol.allow=never -c protocol.https.allow=always -C repo submodule update -q --init --depth 1 2>/dev/null || true
echo "real-rb-mastodon at $(git -C repo rev-parse --short HEAD)"
