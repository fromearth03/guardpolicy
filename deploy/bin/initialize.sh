#!/bin/sh
set -eu
exec python3 -m deploy.bin.control initialize "$@"
