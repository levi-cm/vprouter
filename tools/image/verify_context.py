#!/usr/bin/env python3
"""Verify a staged gateway context against its inventory and the reviewed
Containerfile. Reads only; never extracts, never invokes Docker, never touches
identity state."""
import argparse
import hashlib
import json
from pathlib import Path
import tarfile

SUBSTITUTIONS = {
    '@SOURCE_INDEX@': 'source_index',
    '@SOURCE_PLATFORM@': 'source_platform',
    '@PROGRAM_MANIFEST_SHA256@': 'program_manifest_sha256',
}


def instructions(text):
    """The build-significant lines: comments and blank lines may differ."""
    return [line for line in text.splitlines()
            if line.strip() and not line.lstrip().startswith('#')]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--context', required=True)
    parser.add_argument('--containerfile', required=True)
    parser.add_argument('--manifest', required=True)
    args = parser.parse_args()

    context = Path(args.context)
    archive = context / 'context.tar'
    inventory = json.loads((context / 'inventory.json').read_bytes())
    data = archive.read_bytes()
    if inventory.get('schema') != 1:
        raise SystemExit('unsupported context inventory schema')
    if digest(data) != inventory['context_sha256'] or len(data) != inventory['context_bytes']:
        raise SystemExit('context archive does not match its own inventory')
    if inventory.get('identity_state_included') is not False:
        raise SystemExit('context claims to carry identity state')

    manifest_bytes = Path(args.manifest).read_bytes()
    manifest = json.loads(manifest_bytes)
    if digest(manifest_bytes) != inventory['program_manifest_sha256']:
        raise SystemExit('context was staged from a different program manifest')
    if manifest['base_index'] != inventory['source_index'] \
            or manifest['base_platform'] != inventory['source_platform']:
        raise SystemExit('context provenance does not match the program manifest')

    expected = Path(args.containerfile).read_text(encoding='utf-8')
    for token, field in SUBSTITUTIONS.items():
        if token not in expected:
            raise SystemExit(f'reviewed Containerfile is missing {token}')
        expected = expected.replace(token, inventory[field])

    with tarfile.open(archive, 'r') as tar:
        members = {m.name: m for m in tar.getmembers()}
        if set(members) != set(inventory['context_paths']):
            raise SystemExit('context archive contents differ from the inventory listing')
        staged = tar.extractfile(members['Dockerfile']).read().decode('utf-8')
        if instructions(staged) != instructions(expected):
            raise SystemExit('staged Dockerfile is not the reviewed Containerfile:\n'
                             f'  staged:   {instructions(staged)}\n'
                             f'  reviewed: {instructions(expected)}')
        # Every program in the archive is the exact reviewed bytes, root-owned,
        # non-writable and with no setuid/setgid bit.
        for entry in manifest['programs']:
            name = 'rootfs' + entry['path']
            member = members.get(name)
            if member is None or not member.isfile():
                raise SystemExit(f'missing staged program {name}')
            if member.uid or member.gid or member.mode & 0o7222:
                raise SystemExit(f'staged program {name} is writable, owned or setuid')
            body = tar.extractfile(member).read()
            if len(body) != entry['bytes'] or digest(body) != entry['sha256']:
                raise SystemExit(f'staged program {name} is not the reviewed bytes')
        for name, member in members.items():
            if member.issym() or member.islnk() or member.isdev():
                raise SystemExit(f'staged context contains a link or device: {name}')

    print(json.dumps({
        'context_sha256': inventory['context_sha256'],
        'program_manifest_sha256': inventory['program_manifest_sha256'],
        'programs': len(manifest['programs']),
        'containerfile': 'matches reviewed template',
    }))


if __name__ == '__main__':
    main()
