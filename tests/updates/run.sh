#!/usr/bin/env bash
set -euo pipefail
export MSYS_NO_PATHCONV=1
export MSYS2_ARG_CONV_EXCL='*'
ROOT=$(cd "$(dirname "$0")/../.." && pwd -W)
DOCKER=${DOCKER:-"/c/Program Files/Docker/Docker/resources/bin/docker.exe"}
IMAGE=purrwall-linux-gateway-test:local
"$DOCKER" run --rm --cap-add=NET_ADMIN --network none \
  --mount "type=bind,source=$ROOT,target=/input,readonly" \
  "$IMAGE" python3 /input/tests/updates/test_updates.py
