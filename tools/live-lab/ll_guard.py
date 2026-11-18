"""Read-only host snapshot and diff guard (P55 §6.2).

Taken before and after every lab action.  Nothing here writes host state:
the only privileged commands are ``nft list ruleset``, ``iptables-legacy-save``
and ``ip6tables-legacy-save`` and ``cat`` of runit ``supervise/pid`` files,
all through ``sudo -n`` and all read-only.

The guard aborts on *any* change, with one narrow, documented exception:
host routes (``/32`` or ``/128``) inside the tailnet ranges in table 52 on
``tailscale0`` are reported as ``tailnet_churn`` and not as a diff, because
the user's tailscaled rewrites them whenever a peer joins or leaves the
tailnet.  A default route in table 52 is always fatal (the user's exit-node
use would capture slirp egress).
"""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Iterable, Sequence

from ll_common import LabError, Runner, run, sha256_text, utc_now

SYSCTLS = (
    "net/ipv4/ip_forward",
    "net/ipv4/conf/all/forwarding",
    "net/ipv4/conf/all/rp_filter",
    "net/ipv4/conf/default/rp_filter",
    "net/ipv4/conf/all/src_valid_mark",
    "net/ipv6/conf/all/forwarding",
    "net/ipv6/conf/default/forwarding",
    "net/ipv6/conf/all/disable_ipv6",
    "net/ipv4/ip_unprivileged_port_start",
    "net/bridge/bridge-nf-call-iptables",
    "net/netfilter/nf_conntrack_max",
)
PROTECTED_SERVICES = ("tailscaled", "t3code", "docker")
TAILNET_V4 = ipaddress.ip_network("100.64.0.0/10")
TAILNET_V6 = ipaddress.ip_network("fd7a:115c:a1e0::/48")
_COUNTERS = re.compile(r"\[\d+:\d+\]")
_NFT_COUNTER = re.compile(r"counter packets \d+ bytes \d+")
_LINK_KEYS = ("ifname", "ifindex", "flags", "mtu", "operstate", "address", "master",
              "link_type", "link_netnsid", "link")
_ADDR_KEYS = ("family", "local", "prefixlen", "scope", "address", "peer", "broadcast",
              "noprefixroute", "nodad", "mngtmpaddr")
_ROUTE_DROP = ("expires",)


def _json(runner: Runner, argv: Sequence[str]) -> list:
    code, out, err = runner(argv)
    if code != 0:
        raise LabError(f"guard read failed: {' '.join(argv)}: {err.strip()[:200]}")
    try:
        value = json.loads(out or "[]")
    except json.JSONDecodeError as exc:
        raise LabError(f"guard read returned invalid JSON: {' '.join(argv)}") from exc
    if not isinstance(value, list):
        raise LabError(f"guard read returned non-list JSON: {' '.join(argv)}")
    return value


def _text(runner: Runner, argv: Sequence[str]) -> str:
    code, out, err = runner(argv)
    if code != 0:
        raise LabError(f"guard read failed: {' '.join(argv)}: {err.strip()[:200]}")
    return out


def normalize_ruleset(text: str) -> str:
    """Drop comments/timestamps and packet counters (they move constantly)."""
    lines = []
    for line in text.splitlines():
        if line.startswith("#"):
            continue
        line = _COUNTERS.sub("[0:0]", line)
        line = _NFT_COUNTER.sub("counter", line)
        lines.append(line.rstrip())
    return "\n".join(lines) + "\n"


def _links(items: list) -> list:
    out = []
    for item in items:
        out.append({k: item[k] for k in _LINK_KEYS if k in item})
    return sorted(out, key=lambda x: (x.get("ifname", ""), x.get("ifindex", 0)))


def _addrs(items: list) -> list:
    out = []
    for item in items:
        for info in item.get("addr_info", []):
            entry = {"ifname": item.get("ifname")}
            entry.update({k: info[k] for k in _ADDR_KEYS if k in info})
            out.append(entry)
    return sorted(out, key=lambda x: json.dumps(x, sort_keys=True))


def _routes(items: list, family: str) -> list:
    out = []
    for item in items:
        entry = {k: v for k, v in item.items() if k not in _ROUTE_DROP}
        entry["_family"] = family
        out.append(entry)
    return sorted(out, key=lambda x: json.dumps(x, sort_keys=True))


def is_tailnet_churn(route: dict) -> bool:
    """Exactly a host route in a tailnet range, table 52, via tailscale0."""
    if str(route.get("table")) != "52" or route.get("dev") != "tailscale0":
        return False
    if set(route) - {"dst", "dev", "table", "_family", "metric", "pref", "flags", "protocol",
                     "scope"}:
        return False
    try:
        net = ipaddress.ip_network(route.get("dst", ""), strict=False)
    except ValueError:
        return False
    if net.version == 4:
        return net.prefixlen == 32 and net.subnet_of(TAILNET_V4)
    return net.prefixlen == 128 and net.subnet_of(TAILNET_V6)


def table52_defaults(routes: Iterable[dict]) -> list:
    return [r for r in routes if str(r.get("table")) == "52" and r.get("dst") == "default"]


def _proc_start(runner: Runner, pid: int) -> str | None:
    code, out, _ = runner(["cat", f"/proc/{pid}/stat"])
    if code != 0 or ")" not in out:
        return None
    fields = out.rsplit(")", 1)[1].split()
    # field 22 (starttime) is index 19 after the ")" split (fields 3..)
    return fields[19] if len(fields) > 19 else None


def _services(runner: Runner) -> dict:
    code, out, err = runner(["ls", "-1A", "/var/service/"])
    if code != 0:
        raise LabError(f"guard read failed: ls /var/service: {err.strip()[:200]}")
    entries = []
    for name in sorted(filter(None, out.splitlines())):
        _, target, _ = runner(["readlink", f"/var/service/{name}"])
        entries.append(f"{name} -> {target.strip()}")
    return {"entries": entries}


def _protected(runner: Runner) -> dict:
    result = {}
    for service in PROTECTED_SERVICES:
        code, out, _ = runner(["sudo", "-n", "cat", f"/var/service/{service}/supervise/pid"])
        pid = out.strip() if code == 0 else ""
        if not pid.isdigit():
            result[service] = {"pid": None, "start": None}
            continue
        result[service] = {"pid": int(pid), "start": _proc_start(runner, int(pid))}
    return result


def _sysctls(runner: Runner) -> dict:
    values = {}
    for key in SYSCTLS:
        code, out, _ = runner(["cat", f"/proc/sys/{key}"])
        values[key.replace("/", ".")] = out.strip() if code == 0 else None
    return values


def take_snapshot(runner: Runner = run) -> dict:
    """Collect the read-only host snapshot.  Raises LabError on any read failure."""
    routes = (
        _routes(_json(runner, ["ip", "-j", "-4", "route", "show", "table", "all"]), "inet")
        + _routes(_json(runner, ["ip", "-j", "-6", "route", "show", "table", "all"]), "inet6")
    )
    churn = [r for r in routes if is_tailnet_churn(r)]
    stable_routes = [r for r in routes if not is_tailnet_churn(r)]
    rulesets = {}
    for name, argv in (
        ("nft", ["sudo", "-n", "nft", "list", "ruleset"]),
        ("iptables_legacy", ["sudo", "-n", "iptables-legacy-save"]),
        ("ip6tables_legacy", ["sudo", "-n", "ip6tables-legacy-save"]),
    ):
        text = normalize_ruleset(_text(runner, argv))
        rulesets[name] = {"sha256": sha256_text(text), "lines": text.count("\n")}
    snapshot = {
        "taken_at": utc_now(),
        "links": _links(_json(runner, ["ip", "-j", "link", "show"])),
        "addrs": _addrs(_json(runner, ["ip", "-j", "addr", "show"])),
        "routes": stable_routes,
        "rules": _json(runner, ["ip", "-j", "-4", "rule", "show"])
        + _json(runner, ["ip", "-j", "-6", "rule", "show"]),
        "rulesets": rulesets,
        "sysctls": _sysctls(runner),
        "services": _services(runner),
        "protected": _protected(runner),
        "netns": sorted(_text(runner, ["ip", "netns", "list"]).split("\n")),
        "table52_defaults": table52_defaults(routes),
        "tailnet_churn_routes": len(churn),
    }
    return snapshot


COMPARED = ("links", "addrs", "routes", "rules", "rulesets", "sysctls", "services",
            "protected", "netns")


def _list_delta(before: list, after: list) -> dict:
    b = {json.dumps(x, sort_keys=True) for x in before}
    a = {json.dumps(x, sort_keys=True) for x in after}
    return {"removed": sorted(b - a), "added": sorted(a - b)}


def diff(before: dict, after: dict) -> dict:
    """Return {section: delta} for every changed section (empty dict = clean)."""
    changes: dict = {}
    for section in COMPARED:
        old, new = before.get(section), after.get(section)
        if old == new:
            continue
        if isinstance(old, list) and isinstance(new, list):
            changes[section] = _list_delta(old, new)
        else:
            changes[section] = {"before": old, "after": new}
    return changes


def verdict(before: dict, after: dict) -> dict:
    """Guard verdict: ``clean`` only if nothing changed and table 52 has no default."""
    changes = diff(before, after)
    problems = []
    if changes:
        problems.append("host_state_changed")
    if before.get("table52_defaults") or after.get("table52_defaults"):
        problems.append("table52_default_route")
    for service, info in (after.get("protected") or {}).items():
        if info.get("pid") is None:
            problems.append(f"protected_service_not_running:{service}")
    return {
        "clean": not problems,
        "problems": problems,
        "changed_sections": sorted(changes),
        "changes": changes,
        "tailnet_churn_routes": [before.get("tailnet_churn_routes"),
                                 after.get("tailnet_churn_routes")],
    }


def preflight(snapshot: dict) -> list:
    """Problems that forbid starting any lab action."""
    problems = []
    if snapshot.get("table52_defaults"):
        problems.append("table52_default_route")
    for service, info in (snapshot.get("protected") or {}).items():
        if info.get("pid") is None:
            problems.append(f"protected_service_not_running:{service}")
    return problems
