#!/usr/bin/env python3
"""Project a freshly built gateway image into the image-pin record fields.

The record is `{schema, image_id, config_digest, repo_digests, bundle_sha256}`.
This prints it; writing the root-owned 0600 file under
/var/lib/vprouter-v2/<digest>/image.json is the runtime's job
(vprouter_launch::image_pin), and re-verifying it is `verify_local_pin`.

Where each field comes from, measured on Docker 29.8 with the containerd
image store (see docs/rust-v2/gateway-image.md):

  image_id       `docker image inspect .Id`. With the containerd store this is
                 the OCI *manifest* digest, not the config digest, and equals
                 `.Descriptor.digest`. With the classic store it is the config
                 digest.
  config_digest  always the image config blob's digest. Under the containerd
                 store it is not reachable through `docker image inspect` at
                 all, so it is read out of the manifest blob of a
                 `docker image save` export and verified against its own name.
  repo_digests   `.RepoDigests`. A locally built, never-pushed image does get
                 one on this host (`<tag>@<manifest digest>`); it may legally
                 be empty on other stores, which is why the pin keeps all
                 three identifiers rather than any single one.
  bundle_sha256  the reviewed program manifest hash from the context inventory,
                 i.e. sha256(docs/rust-v2/programs-<arch>.json), which is what
                 `ReviewedBundle::digest()` returns inside the runtime.

No registry, no network and no image is pulled anywhere in this tool.
"""
import argparse
import hashlib
import json
import subprocess
import tarfile
import tempfile
from pathlib import Path

# An export of this image is a handful of static binaries; anything far larger
# is not the image this tool is meant to describe.
BLOB_LIMIT = 4 * 1024 * 1024
MANIFEST_TYPES = (
    'application/vnd.oci.image.manifest.v1+json',
    'application/vnd.docker.distribution.manifest.v2+json',
)
INDEX_TYPES = (
    'application/vnd.oci.image.index.v1+json',
    'application/vnd.docker.distribution.manifest.list.v2+json',
)


def run(argv, timeout):
    return subprocess.run(argv, check=True, stdout=subprocess.PIPE,
                          timeout=timeout).stdout


def inspect(docker, reference):
    entries = json.loads(run([docker, 'image', 'inspect', reference], 60))
    if len(entries) != 1:
        raise SystemExit('image inspect did not return exactly one image')
    return entries[0]


def digest_hex(digest, what):
    algorithm, _, hex_digits = str(digest).partition(':')
    if algorithm != 'sha256' or len(hex_digits) != 64 \
            or any(c not in '0123456789abcdef' for c in hex_digits):
        raise SystemExit(f'{what} is not a sha256 digest: {digest!r}')
    return hex_digits


def member(tar, name):
    """Read one named member. Nothing is ever extracted to the filesystem and
    no member outside this fixed name set is touched."""
    info = tar.getmember(name)
    if not info.isfile() or info.size > BLOB_LIMIT:
        raise SystemExit(f'{name} is not a bounded regular file in the export')
    handle = tar.extractfile(info)
    if handle is None:
        raise SystemExit(f'{name} is not readable in the export')
    return handle.read(BLOB_LIMIT + 1)[:BLOB_LIMIT + 1]


def blob(tar, digest, what):
    hex_digits = digest_hex(digest, what)
    data = member(tar, f'blobs/sha256/{hex_digits}')
    if hashlib.sha256(data).hexdigest() != hex_digits:
        raise SystemExit(f'{what} blob does not hash to its own name')
    return json.loads(data)


def exported_config_digest(docker, reference, work):
    """The config digest of `reference`, read from the manifest of an export.

    `docker image save` writes an OCI layout: index.json names the manifest
    (possibly through one nested index), and the manifest names the config.
    """
    path = Path(work) / 'image.tar'
    # Written through a descriptor this process opens, not `--output`: the
    # docker CLI may legitimately run through a privilege wrapper (`sudo
    # docker`, a rootful socket helper), and `--output` would then create a
    # root-owned file this process cannot read back. Redirecting its stdout
    # keeps the export owned by whoever runs the tool.
    with open(path, 'wb') as handle:
        subprocess.run([docker, 'image', 'save', reference],
                       check=True, timeout=600, stdout=handle)
    with tarfile.open(path, mode='r:') as tar:
        index = json.loads(member(tar, 'index.json'))
        descriptors = index.get('manifests') or []
        if len(descriptors) != 1:
            raise SystemExit('export does not contain exactly one manifest')
        descriptor = descriptors[0]
        if descriptor.get('mediaType') in INDEX_TYPES:
            nested = blob(tar, descriptor['digest'], 'image index')
            descriptors = nested.get('manifests') or []
            if len(descriptors) != 1:
                raise SystemExit('image index is not single-platform')
            descriptor = descriptors[0]
        if descriptor.get('mediaType') not in MANIFEST_TYPES:
            raise SystemExit(f'unsupported manifest type {descriptor.get("mediaType")!r}')
        manifest_digest = descriptor['digest']
        manifest = blob(tar, manifest_digest, 'image manifest')
        config = (manifest.get('config') or {}).get('digest')
        digest_hex(config, 'config digest')
        # Prove the config blob is present and intact, not just referenced.
        blob(tar, config, 'image config')
        return config, manifest_digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--context', required=True)
    parser.add_argument('--tag', required=True)
    parser.add_argument('--built', required=True, help='--iidfile contents')
    parser.add_argument('--docker', default='docker')
    parser.add_argument('--work', help='directory for the temporary export')
    args = parser.parse_args()

    inventory = json.loads((Path(args.context) / 'inventory.json').read_bytes())
    image = inspect(args.docker, args.built)
    identifier = image['Id']
    descriptor = (image.get('Descriptor') or {}).get('digest')
    if args.built not in (identifier, descriptor):
        raise SystemExit('built image id is neither the inspected id nor its descriptor')
    digest_hex(identifier, 'image id')

    if not descriptor or descriptor != identifier:
        # Classic image store: Id is already the config digest.
        config, source, manifest_digest = identifier, 'Id', descriptor
    else:
        if args.work:
            config, manifest_digest = exported_config_digest(
                args.docker, args.built, args.work)
        else:
            with tempfile.TemporaryDirectory(prefix='vprouter-image-pin-') as work:
                config, manifest_digest = exported_config_digest(
                    args.docker, args.built, work)
        if manifest_digest != identifier:
            raise SystemExit('exported manifest digest is not the image id')
        source = 'exported manifest .config.digest'

    record = {
        'schema': 1,
        'image_id': identifier,
        'config_digest': config,
        'repo_digests': image.get('RepoDigests') or [],
        'bundle_sha256': inventory['program_manifest_sha256'],
    }
    print(json.dumps({
        'record': record,
        'tag': args.tag,
        'descriptor_digest': descriptor,
        'context_sha256': inventory['context_sha256'],
        'os': image.get('Os'),
        'architecture': image.get('Architecture'),
        'config_digest_source': source,
    }, indent=2))


if __name__ == '__main__':
    main()
