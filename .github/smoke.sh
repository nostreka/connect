#!/bin/bash
set -euo pipefail
docker run --rm --network none --read-only --tmpfs /data:uid=1000,gid=1000,mode=0700 --env CONNECT_ORIGIN=https://connect.example.org \
  --env CLERK_PUBLISHABLE_KEY="pk_test_$(printf 'issuer.example.org$' | base64)" \
  "$1" node --input-type=module -e '
    import { spawn } from "node:child_process";
    import { setTimeout as wait } from "node:timers/promises";
    if (process.getuid() !== 1000) throw Error("Expected node user");
    const server = spawn(process.execPath, ["server.mjs"], { stdio: "inherit" });
    try {
      for (let i = 0; i < 50; i++) {
        await wait(100);
        const res = await fetch("http://127.0.0.1:8765/healthz").catch(() => null);
        if (res?.ok && (await res.json()).ok) break;
        if (i === 49 || server.exitCode !== null) throw Error("Health check failed");
      }
    } finally { server.kill(); }'
