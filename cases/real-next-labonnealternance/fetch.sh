#!/bin/sh
# Fetch the pinned labonnealternance checkout (next 16.4.2, Cache Components, yarn berry) this case was labelled against.
# Read-only use: nothing is installed or executed (no npm/pnpm/yarn install).
set -eu
cd "$(dirname "$0")"
COMMIT=dc5f07eec45c0b7318bfe0914f58802e8cf254f8
[ -d repo/.git ] || git clone -q --filter=blob:none https://github.com/mission-apprentissage/labonnealternance.git repo
git -C repo fetch -q --depth 1 origin "$COMMIT"
git -C repo checkout -q "$COMMIT"
echo "real-next-labonnealternance at $(git -C repo rev-parse --short HEAD)"
