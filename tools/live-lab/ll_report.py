"""Redacted run report (JSON + Markdown).

Redaction is applied to the *serialized* report, so nothing a section adds can
bypass it:
- public IPv4/IPv6 addresses -> ``<ipv4:N>``/``<ipv6:N>`` (stable per report);
  lab-internal ranges (slirp 10.0.2.0/24, loopback, TEST-NET, link-local,
  documentation) stay readable;
- WireGuard-style base64 keys, Tailscale auth keys, PEM blocks and
  ``PrivateKey =`` lines -> ``<redacted>``;
- any caller-supplied forbidden string (e.g. a secret file's bytes, read only
  to check for it) aborts the report instead of being written.
"""

from __future__ import annotations

import ipaddress
import json
import os
import pathlib
import re

from ll_common import LabError, read_json, utc_now, write_json

_KEEP_V4 = [ipaddress.ip_network(n) for n in (
    "10.0.2.0/24", "127.0.0.0/8", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
    "169.254.0.0/16", "0.0.0.0/32", "255.255.255.255/32", "224.0.0.0/4")]
_KEEP_V6 = [ipaddress.ip_network(n) for n in ("fe80::/10", "fec0::/10", "::1/128", "::/128",
                                               "2001:db8::/32", "ff00::/8")]
_V4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
_V6 = re.compile(r"(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])")
_SECRETS = [
    re.compile(r"tskey-[A-Za-z0-9_-]+"),
    re.compile(r"-----BEGIN [A-Z ]+-----.*?-----END [A-Z ]+-----", re.S),
    re.compile(r"(?i)(private_?key|preshared_?key)\s*[=:]\s*\S+"),
    re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=(?![A-Za-z0-9+/=])"),
]


def redact(text: str) -> str:
    for pattern in _SECRETS:
        text = pattern.sub("<redacted>", text)
    mapping: dict = {}

    def sub(match: re.Match, family: str) -> str:
        raw = match.group(0)
        try:
            addr = ipaddress.ip_address(raw)
        except ValueError:
            return raw
        keep = _KEEP_V4 if addr.version == 4 else _KEEP_V6
        if any(addr in net for net in keep):
            return raw
        if addr.version == 4 and addr.is_private:
            label = "private"
        else:
            label = "public"
        key = (family, raw)
        if key not in mapping:
            mapping[key] = f"<{family}-{label}:{sum(1 for k in mapping if k[0] == family) + 1}>"
        return mapping[key]

    text = _V4.sub(lambda m: sub(m, "ipv4"), text)
    text = _V6.sub(lambda m: sub(m, "ipv6") if m.group(0).count(":") >= 2 else m.group(0), text)
    return text


def collect(run_dir: pathlib.Path) -> dict:
    report: dict = {"run": run_dir.name, "generated_at": utc_now()}
    for name, key in (("run.json", "run_meta"), ("markers.json", "markers")):
        path = run_dir / name
        if path.exists():
            report[key] = read_json(path)
    events = []
    path = run_dir / "events.jsonl"
    if path.exists():
        events = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    report["events"] = events
    report["guard"] = [e for e in events if e.get("kind") == "guard"]
    report["controls"] = [e for e in events if e.get("kind") == "control"]
    report["captures"] = {}
    for path in sorted(run_dir.glob("*-classification.json")):
        report["captures"][path.name.split("-classification")[0]] = read_json(path)
    report["guard_all_clean"] = bool(report["guard"]) and all(e.get("clean") for e in report["guard"])
    return report


def _markdown(report: dict) -> str:
    out = [f"# vprlab live run `{report['run']}`", "", f"Generated {report['generated_at']}.", ""]
    out.append(f"Host guard: {'CLEAN' if report['guard_all_clean'] else 'NOT CLEAN'} "
               f"({len(report['guard'])} checks)")
    out.append("")
    out.append("## Boots")
    for e in report["events"]:
        if e.get("kind") == "up":
            out.append(f"- {e.get('guest')}: ssh ready after {e.get('ssh_ready_s')} s, "
                       f"KVM {e.get('kvm')}, disk {e.get('disk')}")
    out.append("")
    out.append("## Controls and faults")
    for e in report["events"]:
        if e.get("kind") in ("control", "fault", "secret"):
            detail = {k: v for k, v in e.items() if k not in ("at", "kind")}
            out.append(f"- {e['kind']}: `{json.dumps(detail, sort_keys=True)}`")
    out.append("")
    out.append("## Captures")
    for guest, c in report["captures"].items():
        out.append(f"- {guest}: {c['frames']} frames, outside-tunnel egress {c['outside_tunnel_egress']}, "
                   f"marker hits outside tunnel {sorted(c['marker_hits_outside_tunnel'])}")
    out.append("")
    return "\n".join(out) + "\n"


def generate(run_dir: pathlib.Path, forbidden: list | None = None) -> dict:
    report = collect(run_dir)
    text = redact(json.dumps(report, indent=2, sort_keys=True))
    md = redact(_markdown(report))
    for needle in forbidden or []:
        if needle and (needle in text or needle in md):
            raise LabError("report would contain a forbidden string; not written")
    for name, body in (("report.json", text + "\n"), ("report.md", md)):
        path = run_dir / name
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o640)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(body)
    return {"json": str(run_dir / "report.json"), "md": str(run_dir / "report.md"),
            "guard_all_clean": report["guard_all_clean"]}


__all__ = ["redact", "collect", "generate", "write_json"]
