#!/usr/bin/env python3
"""Self-test for the gateway image tooling.

Stages a synthetic context that mimics `tools/build-gateway-context.py`'s
output byte-for-byte in shape (USTAR, directories first, root-owned entries,
the reviewed Dockerfile) against a fabricated program manifest, then asserts
that `verify_context.py` accepts it and refuses every tampered variant.

The real gateway context cannot be staged on a development host without the
musl release binaries and the pinned tailscaled, so this exercises the
verifier, not those artifacts.

  python3 -I -B tools/image/selftest.py                  # offline, no Docker
  python3 -I -B tools/image/selftest.py --build <nonce>   # also runs build.sh

With --build it runs the real offline build through `tools/image/build.sh`,
tags the result `vprouter-v2-test/<nonce>`, prints the pin record and then
removes that image again. It never pulls, never prunes and creates no
container.
"""
import argparse
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CONTAINERFILE = ROOT / 'images/gateway/Containerfile'
VERIFY = ROOT / 'tools/image/verify_context.py'
BUILD = ROOT / 'tools/image/build.sh'
BASE_INDEX = 'tailscale/tailscale@sha256:' + 'c' * 64
BASE_PLATFORM = 'sha256:' + 'd' * 64
# Synthetic payloads: a context this tool stages itself never contains a real
# program, and nothing here is executed.
PROGRAMS = {
    '/usr/local/bin/vprouter-worker': b'#!synthetic-worker\n',
    '/usr/local/bin/vprouter-worker-observe': b'#!synthetic-observe\n',
    '/usr/local/bin/vprouter-worker-monitor': b'#!synthetic-monitor\n',
    '/usr/local/bin/tailscaled': b'#!synthetic-tailscaled\n',
}
#: How many cases `lab_cases` reports.
LAB_CASES = 8
DIRECTORIES = {'rootfs/tmp', 'rootfs/state', 'rootfs/run', 'rootfs/proc', 'rootfs/dev/net'}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def manifest_bytes():
    manifest = {
        'architecture': 'amd64',
        'base_index': BASE_INDEX,
        'base_platform': BASE_PLATFORM,
        'programs': [{'path': path, 'bytes': len(body), 'sha256': digest(body)}
                     for path, body in PROGRAMS.items()],
    }
    return json.dumps(manifest, indent=2).encode()


def dockerfile(manifest_hash):
    text = CONTAINERFILE.read_text(encoding='utf-8')
    for token, value in (('@SOURCE_INDEX@', BASE_INDEX),
                         ('@SOURCE_PLATFORM@', BASE_PLATFORM),
                         ('@PROGRAM_MANIFEST_SHA256@', manifest_hash)):
        text = text.replace(token, value)
    return '\n'.join(line for line in text.splitlines()
                     if line.strip() and not line.lstrip().startswith('#')) + '\n'


def stage(where, mutate=None):
    """Write a synthetic context into `where`. `mutate` is a callable applied
    to the mutable staging state, so each tampered variant stays internally
    consistent except for the one property under test."""
    manifest = manifest_bytes()
    manifest_hash = digest(manifest)
    state = {
        'files': {f'rootfs{path}': (body, 0o555) for path, body in PROGRAMS.items()},
        'directories': set(DIRECTORIES),
        'links': {},
        'uid': 0,
        'inventory': {},
        'manifest': manifest,
    }
    state['files']['rootfs/usr/share/vprouter/programs.json'] = (manifest, 0o444)
    state['files']['rootfs/etc/ssl/certs/ca-certificates.crt'] = (b'synthetic-ca\n', 0o444)
    state['files']['Dockerfile'] = (dockerfile(manifest_hash).encode(), 0o444)
    if mutate:
        mutate(state)
    for name in state['files']:
        state['directories'].update(str(p) for p in Path(name).parents if str(p) != '.')

    where.mkdir(parents=True, exist_ok=True)
    archive = where / 'context.tar'
    with tarfile.open(archive, 'w', format=tarfile.USTAR_FORMAT) as tar:
        for name in sorted(state['directories']):
            item = tarfile.TarInfo(name)
            item.type = tarfile.DIRTYPE
            item.mode = 0o755
            item.uid = item.gid = state['uid']
            tar.addfile(item)
        for name, (data, mode) in sorted(state['files'].items()):
            item = tarfile.TarInfo(name)
            item.mode = mode
            item.size = len(data)
            item.uid = item.gid = state['uid']
            tar.addfile(item, io.BytesIO(data))
        for name, target in sorted(state['links'].items()):
            item = tarfile.TarInfo(name)
            item.type = tarfile.SYMTYPE
            item.linkname = target
            tar.addfile(item)
    data = archive.read_bytes()
    inventory = {
        'schema': 1,
        'architecture': 'amd64',
        'source_index': BASE_INDEX,
        'source_platform': BASE_PLATFORM,
        'program_manifest_sha256': digest(state['manifest']),
        'inputs': [],
        'context_sha256': digest(data),
        'context_bytes': len(data),
        'context_paths': sorted(state['directories'] | set(state['files'])
                                | set(state['links'])),
        'identity_state_included': False,
        'production_ready': False,
    }
    inventory.update(state['inventory'])
    (where / 'inventory.json').write_text(json.dumps(inventory, indent=2) + '\n')
    (where / 'programs.json').write_bytes(state['manifest'])
    return where


def verify(context):
    return subprocess.run(
        [sys.executable, '-I', '-B', str(VERIFY), '--context', str(context),
         '--containerfile', str(CONTAINERFILE),
         '--manifest', str(context / 'programs.json')],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)


# Each tamper is one property the verifier must refuse.
def truncate_archive(where):
    archive = where / 'context.tar'
    archive.write_bytes(archive.read_bytes()[:-1024])


def rewrite_inventory(where, **fields):
    path = where / 'inventory.json'
    inventory = json.loads(path.read_bytes())
    inventory.update(fields)
    path.write_text(json.dumps(inventory, indent=2) + '\n')


TAMPERS = {
    'archive does not match its digest': lambda w: truncate_archive(w),
    'archive size disagrees': lambda w: rewrite_inventory(w, context_bytes=1),
    'identity state claimed': lambda w: rewrite_inventory(w, identity_state_included=True),
    'unsupported schema': lambda w: rewrite_inventory(w, schema=2),
    'provenance rewritten': lambda w: rewrite_inventory(w, source_index='tailscale/other@sha256:'
                                                        + 'e' * 64),
    'listing hides a member': lambda w: rewrite_inventory(
        w, context_paths=[p for p in json.loads((w / 'inventory.json').read_bytes())
                          ['context_paths'] if p != 'rootfs/usr/local/bin/tailscaled']),
}
STAGE_TAMPERS = {
    'extra instruction in the Dockerfile': lambda s: s['files'].__setitem__(
        'Dockerfile', (s['files']['Dockerfile'][0] + b'USER 65534\n', 0o444)),
    'program bytes replaced': lambda s: s['files'].__setitem__(
        'rootfs/usr/local/bin/tailscaled', (b'#!tampered\n', 0o555)),
    'program is world-writable': lambda s: s['files'].__setitem__(
        'rootfs/usr/local/bin/tailscaled', (PROGRAMS['/usr/local/bin/tailscaled'], 0o777)),
    'program is setuid': lambda s: s['files'].__setitem__(
        'rootfs/usr/local/bin/tailscaled', (PROGRAMS['/usr/local/bin/tailscaled'], 0o4555)),
    'program is missing': lambda s: s['files'].pop('rootfs/usr/local/bin/tailscaled'),
    'context is not root-owned': lambda s: s.__setitem__('uid', 65534),
    'context contains a symlink': lambda s: s['links'].__setitem__(
        'rootfs/usr/local/bin/alias', '/usr/local/bin/vprouter-worker'),
    'manifest hash disagrees with the staged manifest': lambda s: s.__setitem__(
        'inventory', {'program_manifest_sha256': digest(b'other')}),
}


STAGE_LAB = ROOT / 'tools/image/stage_lab_context.py'


def elf(machine=62, kind=2):
    """A minimal valid static ELF: one PT_LOAD, no PT_INTERP, no PT_DYNAMIC.

    `tools/image/stage_lab_context.py` applies the release path's own
    `static_elf`/`role_image` profiles, so the lab cases need real ELF shape
    rather than the synthetic payloads above.
    """
    import struct
    data = bytearray(120)
    data[:7] = b'\x7fELF\x02\x01\x01'
    struct.pack_into('<HHIQQQIHHHHHH', data, 16, kind, machine, 1, 0, 64, 0, 0, 64, 56, 1,
                     0, 0, 0)
    struct.pack_into('<IIQQQQQQ', data, 64, 1, 5, 0, 0, 0, 120, 120, 4096)
    return bytes(data)


def stage_lab(binaries, out):
    return subprocess.run(
        [sys.executable, '-I', '-B', str(STAGE_LAB), '--binaries', str(binaries),
         '--out', str(out)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=300)


def lab_binaries(where, mutate=None):
    """A directory of minimal valid programs under the names the stager wants."""
    where.mkdir(parents=True, exist_ok=True)
    for name in ('vprouter-gateway-init', 'vprouter-worker-observe',
                 'vprouter-worker-monitor'):
        path = where / name
        path.write_bytes(elf())
        path.chmod(0o755)
    if mutate:
        mutate(where)
    return where


def lab_cases(work):
    """The LAB staging path (tools/image/stage_lab_context.py).

    It must go through the unmodified verifier, and it must never produce
    something a report could read as the reviewed bundle.
    """
    failures = []
    good = stage_lab(lab_binaries(work / 'lab-bin'), work / 'lab-context')
    if good.returncode:
        failures.append(('a lab context stages', good.stdout.decode()))
        return failures
    context = work / 'lab-context'
    manifest = next(context.glob('programs-lab-*.json'))
    result = subprocess.run(
        [sys.executable, '-I', '-B', str(VERIFY), '--context', str(context),
         '--containerfile', str(CONTAINERFILE), '--manifest', str(manifest)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
    if result.returncode:
        failures.append(('the unmodified verifier accepts a lab context',
                         result.stdout.decode()))
    else:
        print('accepted: a lab context, through the unmodified verifier')

    inventory = json.loads((context / 'inventory.json').read_bytes())
    claims = {'reviewed': False, 'lab_only': True, 'production_ready': False,
              'identity_state_included': False}
    wrong = {k: inventory.get(k) for k, v in claims.items() if inventory.get(k) is not v}
    if wrong:
        failures.append(('a lab context never claims to be reviewed', repr(wrong)))
    elif sorted(d['id'] for d in inventory['deviations']) != [
            'ca_bundle_absent', 'no_upstream_base', 'reviewed_programs',
            'tailscaled_absent']:
        failures.append(('a lab context names every deviation',
                         repr(inventory['deviations'])))
    else:
        print('accepted: a lab context declares every deviation and no review')

    reviewed = ROOT / 'docs/rust-v2/programs-amd64.json'
    if reviewed.is_file() and inventory['program_manifest_sha256'] == \
            digest(reviewed.read_bytes()):
        failures.append(('a lab bundle hash is not the reviewed one', 'they are equal'))
    elif 'tailscale' in inventory['source_index'] or 'sha256:' in inventory['source_index']:
        failures.append(('lab provenance labels imply no upstream base',
                         inventory['source_index']))
    else:
        print('accepted: a lab bundle hash and labels cannot pass for the reviewed ones')

    # Shape refusals. Each is a program a gateway image must never hold.
    refusals = {
        'a dynamically linked program': lambda w: (w / 'vprouter-worker-observe')
            .write_bytes(elf(kind=3)),
        'a program that is not an ELF': lambda w: (w / 'vprouter-worker-monitor')
            .write_bytes(b'#!/bin/sh\nexit 0\n'),
        'a program for another architecture': lambda w: (w / 'vprouter-gateway-init')
            .write_bytes(elf(machine=183)),
        'a symlinked program': lambda w: (
            (w / 'vprouter-gateway-init').unlink(),
            (w / 'vprouter-gateway-init').symlink_to(w / 'vprouter-worker-observe')),
        'a missing program': lambda w: (w / 'vprouter-worker-monitor').unlink(),
    }
    for i, (reason, mutate) in enumerate(refusals.items()):
        binaries = lab_binaries(work / f'lab-bad-{i}', mutate)
        if stage_lab(binaries, work / f'lab-bad-context-{i}').returncode == 0:
            failures.append((reason, 'the stager accepted it'))
        else:
            print(f'refused:  {reason} in a lab context')
    return failures


def build(nonce, docker):
    with tempfile.TemporaryDirectory(prefix='vprouter-image-build-') as work:
        context = stage(Path(work) / 'context')
        tag = f'vprouter-v2-test/{nonce}'
        out = subprocess.run(
            ['/bin/sh', str(BUILD), '--context', str(context), '--tag', tag,
             '--manifest', str(context / 'programs.json')],
            stdout=subprocess.PIPE, timeout=900,
            env={**os.environ, 'DOCKER': docker})
        print(out.stdout.decode(), end='')
        if out.returncode:
            raise SystemExit(f'build.sh failed with {out.returncode}')
        subprocess.run([docker, 'image', 'rm', tag], check=True,
                       stdout=subprocess.DEVNULL, timeout=120)
        print(f'removed {tag}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', metavar='NONCE',
                        help='also run the real offline build under this nonce')
    parser.add_argument('--docker', default='docker')
    args = parser.parse_args()

    failures = []
    with tempfile.TemporaryDirectory(prefix='vprouter-image-selftest-') as work:
        good = stage(Path(work) / 'good')
        result = verify(good)
        if result.returncode:
            failures.append(('a faithful context is accepted', result.stdout.decode()))
        else:
            print('accepted: a faithful context')
        for i, (reason, tamper) in enumerate(TAMPERS.items()):
            where = stage(Path(work) / f'inventory-{i}')
            tamper(where)
            if verify(where).returncode == 0:
                failures.append((reason, 'verifier accepted it'))
            else:
                print(f'refused:  {reason}')
        for i, (reason, tamper) in enumerate(STAGE_TAMPERS.items()):
            where = stage(Path(work) / f'staged-{i}', tamper)
            if verify(where).returncode == 0:
                failures.append((reason, 'verifier accepted it'))
            else:
                print(f'refused:  {reason}')
        lab = lab_cases(Path(work) / 'lab')
        failures += lab
    for reason, detail in failures:
        print(f'FAIL: {reason}: {detail}', file=sys.stderr)
    if failures:
        raise SystemExit(f'{len(failures)} case(s) failed')
    print(f'{1 + len(TAMPERS) + len(STAGE_TAMPERS) + LAB_CASES} cases passed')
    if args.build:
        build(args.build, args.docker)


if __name__ == '__main__':
    main()
