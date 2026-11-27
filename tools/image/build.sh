#!/bin/sh
# Offline gateway image build. Verifies the staged context against its own
# inventory and against the reviewed Containerfile, then feeds the archive to
# Docker on stdin so nothing is extracted, re-owned or re-permissioned on the
# way in. It never pulls, never writes outside the context directory, and
# never reads identity state or a lab profile.
#
#   tools/image/build.sh --context target/gateway-context/amd64 --tag <tag>
#
# tools/image/selftest.py exercises this script and the verifier end to end.
#
# On success it prints the one JSON object the image-pin record is written
# from. No registry is involved anywhere: the image has no base to pull.
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
context=
tag=
# Only the self-test overrides this; a production build verifies the context
# against the manifest the runtime itself embeds.
manifest=$root/docs/rust-v2/programs-amd64.json
docker=${DOCKER:-docker}
while [ $# -gt 0 ]; do
    case $1 in
        --context) context=${2:?--context needs a directory}; shift 2 ;;
        --tag) tag=${2:?--tag needs an image tag}; shift 2 ;;
        --manifest) manifest=${2:?--manifest needs a file}; shift 2 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done
[ -n "$context" ] || { echo "--context is required" >&2; exit 2; }
[ -n "$tag" ] || { echo "--tag is required" >&2; exit 2; }
[ -f "$context/context.tar" ] || { echo "no context.tar in $context" >&2; exit 2; }
[ -f "$context/inventory.json" ] || { echo "no inventory.json in $context" >&2; exit 2; }

# Fail closed before Docker sees a byte: the archive must match the digest and
# size its own inventory recorded, the inventory's program manifest must be the
# one the runtime embeds, and the Dockerfile inside the archive must be the
# reviewed template with only the inventory's own values substituted.
python3 -I -B "$root/tools/image/verify_context.py" \
    --context "$context" \
    --containerfile "$root/images/gateway/Containerfile" \
    --manifest "$manifest" >&2

iid=$(mktemp)
# `|| true`: with a privilege wrapper the iidfile is written by root, so the
# cleanup may be refused. It is a mktemp file in a sticky directory either way.
trap 'rm -f "$iid" 2>/dev/null || true' EXIT
# --network=none: no build step may reach the network. --pull=false: no base
# is ever fetched. --no-cache: never reuse a layer built from other bytes.
"$docker" build \
    --network=none \
    --pull=false \
    --no-cache \
    --iidfile "$iid" \
    --tag "$tag" \
    - < "$context/context.tar" >&2

python3 -I -B "$root/tools/image/pin_record.py" \
    --context "$context" \
    --tag "$tag" \
    --built "$(cat "$iid")" \
    --docker "$docker"
