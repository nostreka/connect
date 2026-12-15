#!/bin/bash
set -euo pipefail
docker run --rm --network none --read-only --tmpfs /data:uid=1000,gid=1000,mode=0700 --env CONNECT_ORIGIN=https://connect.example.org \
  --env CLERK_PUBLISHABLE_KEY="pk_test_$(printf 'issuer.example.org$' | base64)" \
  --cap-drop=ALL --security-opt=no-new-privileges "$1" /bin/sh -eu -c '
    test "$(id -u):$(id -g)" = 1000:1000
    nostreka-connect &
    pid=$!
    trap "kill -TERM $pid" EXIT
    for i in $(seq 1 50); do
      kill -0 "$pid"
      if nostreka-connect --healthcheck 2>/dev/null; then
        test -s /data/connect.sqlite
        exit 0
      fi
      sleep 0.1
    done
    exit 1'
