#!/bin/sh
# Offline validated unpacked extensions and deterministic store-upload ZIPs.
set -eu
cd "$(dirname "$0")"
exec python3 tools/distribution.py build "$@"
