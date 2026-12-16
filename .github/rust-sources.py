# SPDX-License-Identifier: MPL-2.0
"""Collect notices from the same locked sources used for the Linux build."""

import hashlib
import re
import shutil
import subprocess
import tomllib
from pathlib import Path
from urllib.request import urlopen


def output(*args):
    return subprocess.check_output(args, text=True).strip()


def crates(edges):
    tree = output('cargo', 'tree', '--frozen', '--edges', edges, '--prefix', 'none')
    return set(re.findall(r'^([\w-]+) v(\S+)', tree, re.MULTILINE)) - {root}


package = tomllib.loads(Path('Cargo.toml').read_text())['package']
root = package['name'], package['version']
normal = crates('normal,no-proc-macro')
all_crates = crates('normal,build')
sysroot = Path(output('rustc', '--print', 'sysroot'))
docs = sysroot / 'share/doc/rust'
shutil.copy(docs / 'COPYRIGHT-library.html', '.')
shutil.copytree(docs / 'licenses', 'licenses')

# Fetch the library source matching the installed compiler, not today's stable channel.
manifest = tomllib.loads((sysroot / 'lib/rustlib/multirust-channel-manifest.toml').read_text())
src = manifest['pkg']['rust-src']['target']['*']
with urlopen(src['xz_url'], timeout=90) as response:
    archive = response.read()
if hashlib.sha256(archive).hexdigest() != src['xz_hash']:
    raise SystemExit('Rust library source checksum mismatch')
Path('rust-src.tar.xz').write_bytes(archive)

with Path('THIRD_PARTY_NOTICES').open('w', encoding='utf-8') as out:
    print('Connect for', output('rustc', '-vV').split('host: ')[1].splitlines()[0], file=out)
    print(output('rustc', '-V'), file=out)
    print('For the standard library see COPYRIGHT-library.html and licenses/.', file=out)
    print('The normal dependency graph includes bundled native code such as SQLite.', file=out)
    print('Build-only crates and procedural macros are identified separately.', file=out)
    print('The matching rust-sources.tar.gz also includes locked dependencies for other targets.', file=out)
    for name, version in sorted(all_crates):
        folder = Path('vendor') / f'{name}-{version}'
        info = tomllib.loads((folder / 'Cargo.toml').read_text())['package']
        kind = 'normal' if (name, version) in normal else 'build only'
        print(f'\n=== {name} {version} ({kind}) | {info["license"]} ===', file=out)
        files = sorted(p for p in folder.rglob('*') if p.is_file() and
                       re.match(r'^(copy(right|ing)|licen[cs]e|notice|unlicense)', p.name, re.I))
        if (name, version) == ('alloc-stdlib', '0.2.4'):
            # The crate omits the repository's root LICENSE. Same bytes at this release commit.
            print('https://github.com/dropbox/rust-alloc-no-stdlib/blob/ae42d22078b98549e987d2f03d12df7b984fde47/LICENSE', file=out)
            files = [Path('vendor/alloc-no-stdlib-2.0.4/LICENSE')]
        if not files:
            raise SystemExit(f'No notice for {folder}')
        for path in files:
            print(f'\n--- {path} ---\n{path.read_text().strip()}', file=out)
