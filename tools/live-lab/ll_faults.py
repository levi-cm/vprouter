"""Fault-injection scaffolding (P55 §6.5).  Faults run *inside a guest* only.

Each fault is a pair of guest shell commands (apply, revert) built from
validated parameters, so nothing user-controlled is interpolated unchecked.
Wave 3 supplies the runtime-specific names (DATA/TRANSPORT netns, WG link,
owner process) once the product exists; the commands here never touch the
host.
"""

from __future__ import annotations

import ipaddress
import re

from ll_common import LabError

_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,30}$")
LAB_TABLE = "vprlab_fault"


def _name(params: dict, key: str) -> str:
    value = params.get(key)
    if not isinstance(value, str) or not _NAME.match(value):
        raise LabError(f"fault parameter {key} missing or invalid")
    return value


def _port(params: dict, key: str) -> int:
    try:
        value = int(params.get(key, ""))
    except ValueError as exc:
        raise LabError(f"fault parameter {key} must be a port") from exc
    if not 1 <= value <= 65535:
        raise LabError(f"fault parameter {key} out of range")
    return value


def _ip(params: dict, key: str) -> str:
    try:
        return str(ipaddress.ip_address(params.get(key, "")))
    except ValueError as exc:
        raise LabError(f"fault parameter {key} must be an IP address") from exc


def _ns_prefix(ns: str | None) -> str:
    return f"ip netns exec {ns} " if ns else ""


def kill_process(p: dict) -> dict:
    proc = _name(p, "process")
    sig = p.get("signal", "KILL")
    if sig not in ("KILL", "TERM", "STOP", "CONT"):
        raise LabError("signal must be KILL, TERM, STOP or CONT")
    revert = f"pkill -CONT -x {proc} || true" if sig == "STOP" else None
    return {"apply": f"pkill -{sig} -x {proc}", "revert": revert,
            "expect": "owner/guard restart or terminal quarantine within its bound; no marker leak"}


def drop_wg(p: dict) -> dict:
    ns, link = _name(p, "netns"), _name(p, "link")
    mode = p.get("mode", "down")
    if mode == "down":
        return {"apply": f"ip -n {ns} link set {link} down", "revert": f"ip -n {ns} link set {link} up",
                "expect": "quarantine within one 5 s sample + retry"}
    if mode == "delete":
        return {"apply": f"ip -n {ns} link del {link}", "revert": None,
                "expect": "quarantine within one 5 s sample + retry"}
    raise LabError("mode must be down or delete")


def block_handshake(p: dict) -> dict:
    """Drop UDP to the WG endpoint from a netns with a lab-owned nft table."""
    ns = p.get("netns")
    if ns is not None:
        ns = _name(p, "netns")
    ip = _ip(p, "endpoint_ip")
    port = _port(p, "endpoint_port")
    fam = "ip" if ipaddress.ip_address(ip).version == 4 else "ip6"
    pre = _ns_prefix(ns)
    apply = (f"{pre}nft add table inet {LAB_TABLE} && "
             f"{pre}nft add chain inet {LAB_TABLE} out '{{ type filter hook output priority -300; policy accept; }}' && "
             f"{pre}nft add rule inet {LAB_TABLE} out {fam} daddr {ip} udp dport {port} counter drop")
    return {"apply": apply, "revert": f"{pre}nft delete table inet {LAB_TABLE}",
            "expect": "stale handshake fails closed at 180 s"}


def reboot(_: dict) -> dict:
    return {"apply": "nohup sh -c 'sleep 1; reboot' >/dev/null 2>&1 &", "revert": None,
            "expect": "captures continue across the reboot; no traffic before READY"}


FAULTS = {
    "kill-process": kill_process,
    "drop-wg": drop_wg,
    "block-handshake": block_handshake,
    "reboot": reboot,
}


def plan(name: str, params: dict) -> dict:
    if name not in FAULTS:
        raise LabError(f"unknown fault {name!r}; known: {', '.join(sorted(FAULTS))}")
    result = FAULTS[name](params)
    result["fault"] = name
    return result


def parse_params(items: list) -> dict:
    params = {}
    for item in items or []:
        if "=" not in item:
            raise LabError(f"fault parameter {item!r} is not key=value")
        key, value = item.split("=", 1)
        params[key] = value
    return params
