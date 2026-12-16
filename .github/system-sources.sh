#!/bin/bash
# SPDX-License-Identifier: MPL-2.0
# Use the exact source versions shipped by this image, including superseded base packages.
set -euo pipefail
export LC_ALL=C
umask 022
image=$1
out=$(realpath "$2")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
mkdir -p lists/partial sources
read_image() { docker run --rm --network none --read-only --entrypoint /bin/cat "$image" "$1"; }
read_image /usr/share/keyrings/debian-archive-keyring.gpg > archive.gpg
read_image /usr/share/doc/nostreka-connect/system-packages.tsv > sources/system-packages.tsv
cut -f4,5 sources/system-packages.tsv | tr '\t' '=' | sort -u > required
test -s required
mapfile -t packages < required

# Keep this signed snapshot in sync with the pinned bookworm base layer.
cat > sources.list <<EOF
deb-src [signed-by=$work/archive.gpg check-valid-until=no] https://snapshot.debian.org/archive/debian/20261123T000000Z bookworm main
deb-src [signed-by=$work/archive.gpg check-valid-until=no] https://snapshot.debian.org/archive/debian/20261123T000000Z bookworm-updates main
deb-src [signed-by=$work/archive.gpg check-valid-until=no] https://snapshot.debian.org/archive/debian-security/20261123T000000Z bookworm-security main
EOF
apt=(-o Dir::Etc::sourcelist="$work/sources.list" -o Dir::Etc::sourceparts=-
     -o Dir::State::lists="$work/lists" -o Dir::Cache="$work" -o Acquire::ForceHash=sha256
     -o APT::Update::Error-Mode=any -o Acquire::Retries=3)
apt-get "${apt[@]}" update
cd sources
apt-get "${apt[@]}" source --only-source --download-only "${packages[@]}"
awk '/^Source: / {name=$2} /^Version: [0-9]/ {print name "=" $2}' ./*.dsc | sort -u > ../fetched
diff -u ../required ../fetched
sha256sum ./* > SHA256SUMS
cp system-packages.tsv "$out/"
tar --sort=name --mtime=@0 --owner=0 --group=0 -cf "$out/system-sources.tar" -C .. sources
