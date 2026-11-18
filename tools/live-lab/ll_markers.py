"""Per-run nonce markers ``MKR-<128-bit hex>`` (P55 §6.3).

Markers are recorded in the run directory before they are sent, so a marker
that shows up in a capture can always be attributed.  A marker is never
reused: ``issue`` refuses a value already in the run's ledger.
"""

from __future__ import annotations

import pathlib
import re
import secrets

from ll_common import LabError, read_json, utc_now, write_json

MARKER = re.compile(r"^MKR-[0-9a-f]{32}$")


def new_marker() -> str:
    return "MKR-" + secrets.token_hex(16)


def dns_name(marker: str) -> str:
    check(marker)
    return f"{marker}.example.invalid"


def check(marker: str) -> str:
    if not isinstance(marker, str) or not MARKER.match(marker):
        raise LabError("invalid marker")
    return marker


def ledger_path(run_dir: pathlib.Path) -> pathlib.Path:
    return run_dir / "markers.json"


def load(run_dir: pathlib.Path) -> list:
    path = ledger_path(run_dir)
    if not path.exists():
        return []
    data = read_json(path)
    if not isinstance(data, list):
        raise LabError("marker ledger is not a list")
    return data


def issue(run_dir: pathlib.Path, purpose: str, guest: str, *, sent: bool = True) -> str:
    """Create and record a fresh marker.  ``sent=False`` records a canary that
    must never appear in any capture (classifier false-positive check)."""
    entries = load(run_dir)
    used = {e["marker"] for e in entries}
    marker = new_marker()
    if marker in used:  # 2**-128; still refuse rather than reuse
        raise LabError("marker collision")
    entries.append({"marker": marker, "purpose": purpose, "guest": guest, "sent": sent,
                    "issued_at": utc_now()})
    write_json(ledger_path(run_dir), entries)
    return marker


def all_markers(run_dir: pathlib.Path) -> list:
    return [e["marker"] for e in load(run_dir)]
