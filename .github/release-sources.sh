#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
set -euo pipefail
umask 022
image=$1
out=${2:-.}
docker build --target sources --output "type=local,dest=$out" .
docker run --rm --network none --read-only --entrypoint /bin/cat "$image" /app/THIRD_PARTY_NOTICES |
  cmp - "$out/THIRD_PARTY_NOTICES"
tar -xOzf "$out/rust-sources.tar.gz" THIRD_PARTY_NOTICES | cmp - "$out/THIRD_PARTY_NOTICES"
bash .github/system-sources.sh "$image" "$out"
