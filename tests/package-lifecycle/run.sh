#!/usr/bin/env bash
set -euo pipefail
export MSYS_NO_PATHCONV=1
export MSYS2_ARG_CONV_EXCL='*'
ROOT=$(cd "$(dirname "$0")/../.." && pwd -W)
DOCKER=${DOCKER:-"/c/Program Files/Docker/Docker/resources/bin/docker.exe"}
IMAGE=purrwall-linux-gateway-test:local
"$DOCKER" build -t "$IMAGE" "$ROOT/tests/linux-gateway"
"$DOCKER" run --rm --privileged --network none \
  --mount "type=bind,source=$ROOT,target=/input,readonly" \
  "$IMAGE" sh /input/tests/package-lifecycle/run-container.sh
