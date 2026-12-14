#!/usr/bin/env bash
set -euo pipefail
archive=${1:?Pass the output archive path}
case "$archive" in
    /*) ;;
    *) archive="$PWD/$archive" ;;
esac
cd "$(dirname "$0")/../.."
tar --exclude=deploy/.local --exclude=node_modules --exclude=__pycache__ --exclude=core/build \
    -czf "$archive" core agent scripts/build-core.sh web deploy
