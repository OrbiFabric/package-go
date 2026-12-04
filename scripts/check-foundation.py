#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check SDK dependency boundaries and optionally exact upstream git bytes.

This is foundation evidence only, not implementation conformance certification.
Run from anywhere with --spec-dir pointing at a local package-spec clone.
No fetch, network, package installation or repository mutation is performed.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

parser = argparse.ArgumentParser()
parser.add_argument('--spec-dir', type=Path)
args = parser.parse_args()
root = Path(__file__).resolve().parents[1]
authority = 'b5345575d66b5eba116a8ef0733aab9b53d550c5'
areas = {'schemas', 'profiles', 'vocabularies', 'fixtures', 'vectors', 'conformance'}


def check_snapshot(base):
    """Every pinned file is on disk with its digest and, given --spec-dir, the exact upstream bytes."""
    lock = json.loads((base / 'checksums.json').read_text())
    assert lock['authority'] == authority, base
    snapshot = base / 'data'
    assert {p.relative_to(snapshot).as_posix() for p in snapshot.rglob('*.json')} == set(lock['sha256']), base
    for name, digest in lock['sha256'].items():
        data = (snapshot / name).read_bytes()
        assert hashlib.sha256(data).hexdigest() == digest, name
        if args.spec_dir:
            assert data == subprocess.check_output(['git', '-C', str(args.spec_dir), 'show', authority + ':' + name]), name
    return set(lock['sha256'])


# Two verbatim snapshots at one commit: the base suite and the Version Delivery
# (chapter 12) assets. Shared files (manifest, vocabulary, receipt subject
# schema) are byte-identical in both.
base = check_snapshot(root / 'internal/specassets')
vd = check_snapshot(root / 'internal/specassets/vdelivery')
assert not any(n.startswith('fixtures/vd-') for n in base), 'vd-* fixtures belong to the Version Delivery snapshot'
assert all(n.startswith('fixtures/vd-') for n in vd if n.startswith('fixtures/')), 'base fixtures belong to the base snapshot'
if args.spec_dir:
    names = subprocess.check_output(['git', '-C', str(args.spec_dir), 'ls-tree', '-r', '--name-only', authority], text=True).splitlines()
    assert {n for n in names if n.split('/')[0] in areas and n.endswith('.json')} == base | vd
    print(f'Exact git-tree machine assets at {authority[:7]}: base {len(base)} + Version Delivery {len(vd)} = {len(base | vd)} distinct PASS')
else:
    print('Upstream git-tree comparison: NOT_RUN (--spec-dir required)')

raw = subprocess.check_output(['go', 'list', '-deps', '-json', './...'], cwd=root, text=True)
decoder = json.JSONDecoder()
packages = []
while raw.strip():
    item, end = decoder.raw_decode(raw.lstrip())
    packages.append(item)
    raw = raw.lstrip()[end:]
for item in packages:
    assert item.get('Standard') or item['ImportPath'].startswith('github.com/orbifabric/package-go'), item['ImportPath']
    if item['ImportPath'].startswith('github.com/orbifabric/package-go'):
        assert not any(n == 'net' or n.startswith(('net/', 'database/')) for n in item.get('Imports', [])), item['ImportPath']
print(f'Production dependency graph: {len(packages)} packages; no external/network/database runtime imports PASS')
