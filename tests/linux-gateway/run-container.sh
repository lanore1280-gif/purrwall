#!/bin/sh
set -eu
exec unshare --mount --net python3 /input/tests/linux-gateway/run.py "$1"
