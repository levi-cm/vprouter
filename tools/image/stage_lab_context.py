#!/usr/bin/env python3
"""Stage a LAB gateway context from locally built programs.

`tools/build-gateway-context.py` is the production stager: it refuses anything
that is not the reviewed program bundle, byte for byte, including the 42 MB
pinned `tailscaled` from the pinned OCI inventory. On a host that has neither
(see docs/rust-v2/gateway-image.md section 6) no gateway image can be built at
all, and the live-lab deployment has nothing to install.

This tool stages the same context *shape* from the programs this repository can
actually build here, writes its own program manifest beside the context, and
passes both to the unmodified verifier:

    tools/image/build.sh --context <out> --tag <tag> \\
        --manifest <out>/programs-lab-amd64.json

Nothing in the reviewed path is relaxed to make that work. The verifier's
`--manifest` override already exists for exactly this, and every check it
performs still runs: the archive must match its own inventory, the manifest
hash must be the one the inventory was staged from, the Dockerfile inside the
archive must be the reviewed Containerfile with only the inventory's values
substituted, and every program must be the exact staged bytes, root-owned,
non-writable and not setuid.

What this context is NOT:

  * not reviewed - every program is a local build, so `bundle_sha256` in the
    resulting pin record is the hash of THIS manifest, not of
    docs/rust-v2/programs-amd64.json, and therefore will not match
    `ReviewedBundle::digest()` inside the runtime;
  * not complete - `tailscaled` and the pinned CA bundle are absent, because
    both exist only as pinned upstream bytes this host does not have. The
    image can hold the gateway's own programs and nothing else;
  * not an upstream derivative - there is no base image and no pinned platform
    manifest, so the provenance labels say so in words rather than carrying a
    digest that could be mistaken for a reviewed one.

Every one of those is emitted as a `deviations` list in the inventory and in
the printed result, with the same id/expected/actual/consequence shape
`tools/release_engineering/release.py::deviation` uses, so a lab report cannot
describe this image as a release.

Reads only the named binaries; never invokes Docker, never reads identity
state, a Mullvad profile or a Tailscale key.
"""
import argparse
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import tarfile

ROOT = Path(__file__).resolve().parents[2]
#: Shape checks are not re-implemented here: the image programs go through the
#: same `role_image` profile the release path applies to a confined role.
RELEASE = ROOT / 'tools/release_engineering/release.py'
ARCHITECTURES = {'amd64': 62, 'arm64': 183}
#: Reviewed role -> (built binary name, in-image path). The paths are the
#: reviewed manifest's paths: `programs::Role` and `spec::WORKER` admit exactly
#: these, and `/usr/local/bin/vprouter-worker` is the image's PID 1.
PROGRAMS = (
    ('gateway_init', 'vprouter-gateway-init', '/usr/local/bin/vprouter-worker'),
    ('worker_observer', 'vprouter-worker-observe', '/usr/local/bin/vprouter-worker-observe'),
    ('worker_monitor', 'vprouter-worker-monitor', '/usr/local/bin/vprouter-worker-monitor'),
)
#: In-image policy string. Deliberately not one of the reviewed policy names:
#: a reviewed policy is an acceptance claim and this bundle has none.
LAB_POLICY = 'lab-deployment-only-unreviewed-local-build-v1'
#: Provenance labels. There is no base image, so these say that in words. A
#: digest here could be read as a pinned upstream the image does not have.
NO_BASE_INDEX = 'NO-UPSTREAM-BASE-vprouter-lab-deployment-only'
NO_BASE_PLATFORM = 'NO-UPSTREAM-PLATFORM-vprouter-lab-deployment-only'
#: Absolute directories the gateway's own code expects to exist in the image.
#: Same set as the reviewed stager: the image is `FROM scratch`.
IMAGE_DIRECTORIES = ('rootfs/tmp', 'rootfs/state', 'rootfs/run', 'rootfs/proc',
                     'rootfs/dev/net')
MAX_PROGRAM = 64 * 1024 * 1024


def _release():
    spec = importlib.util.spec_from_file_location('vprouter_release', RELEASE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def read_program(path, machine, release):
    """Read one locally built program and apply the release shape checks.

    The file is read through one descriptor opened `O_NOFOLLOW`, and its
    identity is re-checked after the read, so a staged program cannot be a
    symlink or be swapped while it is hashed. This mirrors
    `tools/build-gateway-context.py::checked`; what it cannot do is compare the
    bytes against a reviewed digest, because there is no reviewed digest for a
    local build. The shape profile is still enforced in full.
    """
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise ValueError(f'{path} is not a regular file')
        if not 0 < before.st_size <= MAX_PROGRAM:
            raise ValueError(f'{path} has an implausible size {before.st_size}')
        data = b''
        while len(data) < before.st_size:
            piece = os.read(descriptor, min(65536, before.st_size - len(data)))
            if not piece:
                raise ValueError(f'{path} was truncated while reading')
            data += piece
        after = os.fstat(descriptor)
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns,
                before.st_ctime_ns) != (after.st_dev, after.st_ino, after.st_size,
                                        after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError(f'{path} changed while it was being hashed')
    finally:
        os.close(descriptor)
    # Static ET_EXEC, no PT_INTERP, no PT_DYNAMIC, correct machine: an image
    # program has no interpreter to be handed to.
    release.static_elf(data, machine)
    release.role_image(data, machine)
    return data


def deviations(release):
    """Why this context is not the reviewed one. Same shape as a release
    deviation record, so a report renders both the same way."""
    return [release.deviation(*entry) for entry in (
        ('reviewed_programs',
         'the exact bytes of docs/rust-v2/programs-amd64.json',
         'programs built locally from this worktree',
         'bundle_sha256 is this manifest, so it cannot match ReviewedBundle::digest()'),
        ('tailscaled_absent',
         'the pinned 42902060-byte tailscaled from the pinned OCI inventory',
         'absent: target/program-inventory/ does not exist on this host',
         'the image cannot run a tailnet; it holds the gateway programs only'),
        ('ca_bundle_absent',
         'the pinned 181724-byte ca-certificates.crt from the same inventory',
         'absent for the same reason',
         'no trust store in the image; nothing in it performs TLS today'),
        ('no_upstream_base',
         'base_index/base_platform naming the pinned tailscale platform manifest',
         NO_BASE_INDEX + ' / ' + NO_BASE_PLATFORM,
         'the provenance labels state there is no reviewed base rather than implying one'),
    )]


def dockerfile(containerfile, inventory_values):
    """The reviewed Containerfile with the inventory's own values substituted.

    Generated from the reviewed file rather than retyped, so the staged
    Dockerfile cannot drift from the template the verifier compares it to.
    """
    text = containerfile.read_text(encoding='utf-8')
    tokens = {'@SOURCE_INDEX@': 'source_index', '@SOURCE_PLATFORM@': 'source_platform',
              '@PROGRAM_MANIFEST_SHA256@': 'program_manifest_sha256'}
    for token, field in tokens.items():
        if token not in text:
            raise ValueError(f'reviewed Containerfile is missing {token}')
        text = text.replace(token, inventory_values[field])
    header = ('# LAB CONTEXT. Staged by tools/image/stage_lab_context.py from locally\n'
              '# built programs. Not reviewed, not a release, no upstream base. See the\n'
              '# deviations list in inventory.json.\n')
    return (header + text).encode('utf-8')


def stage(binaries, out, architecture, release=None):
    release = release or _release()
    machine = ARCHITECTURES[architecture]
    binaries, out = Path(binaries), Path(out)
    manifest_name = f'programs-lab-{architecture}.json'

    programs, files = [], {}
    for role, name, image_path in PROGRAMS:
        data = read_program(binaries / name, machine, release)
        programs.append({'role': role, 'path': image_path,
                         'sha256': hashlib.sha256(data).hexdigest(), 'bytes': len(data),
                         'policy': LAB_POLICY, 'built_from': name})
        files['rootfs' + image_path] = (data, 0o555)

    manifest = {'schema': 1, 'architecture': architecture, 'base_index': NO_BASE_INDEX,
                'base_platform': NO_BASE_PLATFORM, 'reviewed': False,
                'claim': 'lab-deployment-only', 'programs': programs}
    # The manifest is hashed exactly as it is written, because the verifier
    # re-hashes the file on disk.
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + '\n').encode('utf-8')
    manifest_hash = hashlib.sha256(manifest_bytes).hexdigest()
    files['rootfs/usr/share/vprouter/programs.json'] = (manifest_bytes, 0o444)

    values = {'source_index': NO_BASE_INDEX, 'source_platform': NO_BASE_PLATFORM,
              'program_manifest_sha256': manifest_hash}
    files['Dockerfile'] = (dockerfile(ROOT / 'images/gateway/Containerfile', values), 0o444)

    directories = set(IMAGE_DIRECTORIES)
    for name in files:
        directories.update(str(p) for p in Path(name).parents if str(p) != '.')

    out.mkdir(parents=True, exist_ok=True)
    (out / manifest_name).write_bytes(manifest_bytes)
    archive = out / 'context.tar'
    # USTAR, uid/gid 0, fixed modes, no links or devices: the archive is fed to
    # `docker build` on stdin, so these are the only ownership and permissions
    # the image can have.
    with tarfile.open(archive, 'w', format=tarfile.USTAR_FORMAT) as tar:
        for name in sorted(directories):
            item = tarfile.TarInfo(name)
            item.type = tarfile.DIRTYPE
            item.mode = 0o755
            tar.addfile(item)
        for name, (data, mode) in sorted(files.items()):
            item = tarfile.TarInfo(name)
            item.mode = mode
            item.size = len(data)
            tar.addfile(item, io.BytesIO(data))

    body = archive.read_bytes()
    inventory = {
        'schema': 1, 'architecture': architecture,
        'source_index': NO_BASE_INDEX, 'source_platform': NO_BASE_PLATFORM,
        'program_manifest': manifest_name, 'program_manifest_sha256': manifest_hash,
        'inputs': [{'path': str((binaries / name).relative_to(ROOT))
                    if (binaries / name).is_relative_to(ROOT) else str(binaries / name),
                    'sha256': entry['sha256'], 'bytes': entry['bytes']}
                   for entry, (_, name, _) in zip(programs, PROGRAMS)],
        'context_sha256': hashlib.sha256(body).hexdigest(), 'context_bytes': len(body),
        'context_paths': sorted(set(directories) | set(files)),
        'identity_state_included': False, 'production_ready': False,
        'reviewed': False, 'lab_only': True,
        'deviations': deviations(release),
    }
    (out / 'inventory.json').write_text(json.dumps(inventory, indent=2) + '\n')
    return inventory


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--binaries', required=True,
                        help='directory holding the locally built programs')
    parser.add_argument('--out', required=True, help='context directory to write')
    parser.add_argument('--architecture', default='amd64', choices=sorted(ARCHITECTURES))
    args = parser.parse_args()
    inventory = stage(args.binaries, args.out, args.architecture)
    print(json.dumps({'context': str(Path(args.out) / 'context.tar'),
                      'manifest': str(Path(args.out) / inventory['program_manifest']),
                      'sha256': inventory['context_sha256'],
                      'bytes': inventory['context_bytes'],
                      'programs': len(json.loads(
                          (Path(args.out) / inventory['program_manifest']).read_bytes()
                      )['programs']),
                      'reviewed': False, 'lab_only': True,
                      'deviations': [d['id'] for d in inventory['deviations']]}, indent=2))


if __name__ == '__main__':
    main()
