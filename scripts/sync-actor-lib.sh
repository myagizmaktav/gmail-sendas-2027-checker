#!/usr/bin/env bash
# Copy the pure detection library into the Apify actor (the actor ships its own copy).
set -euo pipefail
cd "$(dirname "$0")/.."
rm -rf apify-actor/src/lib && cp -r public/lib apify-actor/src/lib
echo "synced $(ls apify-actor/src/lib | wc -l) lib files"
