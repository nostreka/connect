#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
set -euo pipefail
umask 022
image=$1
out=${2:-.}
mkdir -p "$out"
if [[ "${CONNECT_SOURCES_READY:-0}" != "1" ]]; then
  docker build --target sources --output "type=local,dest=$out" .
fi
docker run --rm --network none --read-only --entrypoint /bin/cat "$image" /app/THIRD_PARTY_NOTICES |
  cmp - "$out/THIRD_PARTY_NOTICES"
tar -xOzf "$out/rust-sources.tar.gz" THIRD_PARTY_NOTICES | cmp - "$out/THIRD_PARTY_NOTICES"
cache_dir=${CONNECT_SYSTEM_SOURCES_CACHE:-}
if [[ -n "$cache_dir" && -s "$cache_dir/system-packages.tsv" && -s "$cache_dir/system-sources.tar" ]] &&
   docker run --rm --network none --read-only --entrypoint /bin/cat "$image" /usr/share/doc/nostreka-connect/system-packages.tsv |
     cmp -s - "$cache_dir/system-packages.tsv"; then
  cp "$cache_dir/system-packages.tsv" "$cache_dir/system-sources.tar" "$out/"
else
  bash .github/system-sources.sh "$image" "$out"
  if [[ -n "$cache_dir" ]]; then
    mkdir -p "$cache_dir"
    cp "$out/system-packages.tsv" "$out/system-sources.tar" "$cache_dir/"
  fi
fi
