#!/bin/sh
# Fetch the pinned umami checkout (next 16.4.2, no Cache Components, pnpm) this case was labelled against.
# Read-only use: nothing is installed or executed (no npm/pnpm/yarn install).
set -eu
cd "$(dirname "$0")"
COMMIT=559e3c607c23d2c72d9bd4f6481bda428255323c
[ -d repo/.git ] || git clone -q --filter=blob:none https://github.com/umami-software/umami.git repo
git -C repo fetch -q --depth 1 origin "$COMMIT"
git -C repo checkout -q "$COMMIT"
echo "real-next-umami at $(git -C repo rev-parse --short HEAD)"
