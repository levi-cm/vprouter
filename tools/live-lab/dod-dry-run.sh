#!/bin/sh
# WP-J DoD dry run with a dummy (non-secret) file.  Run from the repo root:
#   RUN=run-dod-3 SECRET=/path/to/0600-dummy-file sh tools/live-lab/dod-dry-run.sh
set -u
: "${SECRET:?set SECRET to a 0600 dummy file (never a real key)}"
L="python3 -I -B tools/live-lab/lab.py --run ${RUN:-run-dod-$(date -u +%Y%m%dT%H%M%SZ)}"
step() { echo "== $*"; start=$(date +%s); "$@"; rc=$?; echo "== rc=$rc $(( $(date +%s) - start ))s"; }
step $L snapshot
step $L build c1
step $L up r1
step $L up c1
step $L control r1 deliver --file "$SECRET" --name dummy.key
step $L control r1 positive
step $L control c1 positive
step $L capture r1
step $L capture c1
step $L control r1 remove-secret --name dummy.key
step $L down all
step $L report --forbid-file "$SECRET"
