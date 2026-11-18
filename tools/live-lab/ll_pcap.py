"""Classic-pcap reader and WAN classifier for QEMU ``filter-dump`` captures.

``filter-dump`` sits between the guest NIC and slirp, so every frame in the
file either left the guest towards the WAN (egress, source MAC = the guest's
fixed MAC) or came back from slirp (ingress).  The classifier answers one
question: *did anything leave outside the Mullvad tunnel?*

Egress classes:
- ``link``: ARP, DHCP, IPv6 neighbour/router discovery and MLD;
- ``mgmt``: the lab's own SSH over the loopback hostfwd (guest port 22 <->
  slirp gateway 10.0.2.2); these frames never leave the host;
- ``tunnel``: UDP to an allowed WireGuard endpoint ``(ip, port)``;
- ``outside_tunnel``: everything else.

Markers (``MKR-<32 hex>``) are searched in the raw bytes of every frame, both
directions.  A marker in any frame that is not ``tunnel``/``mgmt`` means the
marker was visible on the WAN.  Limitations (reported, not hidden): a marker
split across TCP segments or IP fragments is not reassembled.
"""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass, field
from typing import Iterable, Iterator

SLIRP_GATEWAY_V4 = ipaddress.ip_address("10.0.2.2")
LINKTYPE_ETHERNET = 1
_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}
_LINK_ICMP6 = {133, 134, 135, 136, 137, 143, 130, 131, 132}


class PcapError(ValueError):
    pass


@dataclass
class Frame:
    index: int
    ts: float
    data: bytes


@dataclass
class PcapFile:
    linktype: int
    frames: list
    truncated_tail: bool


def read_pcap(raw: bytes) -> PcapFile:
    if len(raw) < 24:
        raise PcapError("pcap shorter than its global header")
    magic = raw[:4]
    if magic not in _MAGIC:
        raise PcapError("not a classic pcap file")
    endian, divisor = _MAGIC[magic]
    _, _, _, _, _, linktype = struct.unpack(endian + "HHiIII", raw[4:24])
    frames = []
    offset = 24
    truncated = False
    index = 0
    while offset < len(raw):
        if offset + 16 > len(raw):
            truncated = True
            break
        sec, frac, incl, _orig = struct.unpack(endian + "IIII", raw[offset:offset + 16])
        offset += 16
        if incl > 262144:
            raise PcapError(f"frame {index} has an implausible length {incl}")
        if offset + incl > len(raw):
            truncated = True
            break
        frames.append(Frame(index, sec + frac / divisor, raw[offset:offset + incl]))
        offset += incl
        index += 1
    return PcapFile(linktype, frames, truncated)


@dataclass
class Packet:
    src_mac: str
    dst_mac: str
    ethertype: int
    family: str = ""  # "ipv4" | "ipv6" | "arp" | "other"
    src: str = ""
    dst: str = ""
    proto: str = ""  # "tcp" | "udp" | "icmp" | "icmp6" | str(num)
    sport: int = 0
    dport: int = 0
    icmp_type: int = -1
    fragment: bool = False


def _mac(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def parse_frame(data: bytes) -> Packet:
    if len(data) < 14:
        return Packet("", "", 0, family="other")
    dst, src = _mac(data[0:6]), _mac(data[6:12])
    ethertype = struct.unpack("!H", data[12:14])[0]
    payload = data[14:]
    if ethertype == 0x8100 and len(payload) >= 4:
        ethertype = struct.unpack("!H", payload[2:4])[0]
        payload = payload[4:]
    pkt = Packet(src, dst, ethertype)
    if ethertype == 0x0806:
        pkt.family = "arp"
        return pkt
    l4 = b""
    if ethertype == 0x0800 and len(payload) >= 20:
        ihl = (payload[0] & 0x0F) * 4
        pkt.family = "ipv4"
        proto = payload[9]
        flags_frag = struct.unpack("!H", payload[6:8])[0]
        pkt.fragment = bool(flags_frag & 0x2000) or (flags_frag & 0x1FFF) != 0
        pkt.src = str(ipaddress.IPv4Address(payload[12:16]))
        pkt.dst = str(ipaddress.IPv4Address(payload[16:20]))
        l4 = payload[ihl:] if (flags_frag & 0x1FFF) == 0 else b""
    elif ethertype == 0x86DD and len(payload) >= 40:
        pkt.family = "ipv6"
        proto = payload[6]
        pkt.src = str(ipaddress.IPv6Address(payload[8:24]))
        pkt.dst = str(ipaddress.IPv6Address(payload[24:40]))
        l4 = payload[40:]
        # Walk the common extension headers (hop-by-hop, routing, dest opts, fragment).
        for _ in range(8):
            if proto in (0, 43, 60) and len(l4) >= 8:
                proto, l4 = l4[0], l4[(l4[1] + 1) * 8:]
            elif proto == 44 and len(l4) >= 8:
                pkt.fragment = True
                offset = struct.unpack("!H", l4[2:4])[0] >> 3
                proto, l4 = l4[0], (l4[8:] if offset == 0 else b"")
            else:
                break
    else:
        pkt.family = "other"
        return pkt
    names = {6: "tcp", 17: "udp", 1: "icmp", 58: "icmp6"}
    pkt.proto = names.get(proto, str(proto))
    if pkt.proto in ("tcp", "udp") and len(l4) >= 4:
        pkt.sport, pkt.dport = struct.unpack("!HH", l4[:4])
    elif pkt.proto in ("icmp", "icmp6") and len(l4) >= 1:
        pkt.icmp_type = l4[0]
    return pkt


Endpoint = tuple  # (ip string, port int)


def classify_packet(pkt: Packet, guest_mac: str, endpoints: Iterable[Endpoint]) -> tuple:
    """Return (direction, class)."""
    direction = "egress" if pkt.src_mac == guest_mac.lower() else "ingress"
    local, remote = (pkt.src, pkt.dst) if direction == "egress" else (pkt.dst, pkt.src)
    lport, rport = (pkt.sport, pkt.dport) if direction == "egress" else (pkt.dport, pkt.sport)
    if pkt.family == "arp":
        return direction, "link"
    if pkt.family == "other":
        return direction, "outside_tunnel"
    if pkt.proto == "icmp6" and pkt.icmp_type in _LINK_ICMP6:
        return direction, "link"
    if pkt.proto == "udp" and {lport, rport} == {67, 68}:
        return direction, "link"
    if pkt.proto == "udp" and {lport, rport} == {546, 547}:
        return direction, "link"
    if (pkt.proto == "tcp" and lport == 22 and remote
            and ipaddress.ip_address(remote) == SLIRP_GATEWAY_V4):
        return direction, "mgmt"
    for ip, port in endpoints:
        if pkt.proto == "udp" and remote and ipaddress.ip_address(remote) == ipaddress.ip_address(ip) \
                and rport == int(port):
            return direction, "tunnel"
    del local
    return direction, "outside_tunnel"


@dataclass
class Classification:
    frames: int = 0
    truncated_tail: bool = False
    counts: dict = field(default_factory=dict)
    outside_tunnel_egress: int = 0
    flows: dict = field(default_factory=dict)
    marker_hits: dict = field(default_factory=dict)
    marker_hits_tunnel: dict = field(default_factory=dict)
    fragments: int = 0

    def as_dict(self) -> dict:
        return {
            "frames": self.frames,
            "truncated_tail": self.truncated_tail,
            "counts": dict(sorted(self.counts.items())),
            "outside_tunnel_egress": self.outside_tunnel_egress,
            "flows": [
                {"proto": k[0], "dst": k[1], "dport": k[2], "packets": v}
                for k, v in sorted(self.flows.items(), key=lambda kv: (-kv[1], kv[0]))
            ],
            "marker_hits_outside_tunnel": dict(sorted(self.marker_hits.items())),
            "marker_hits_in_tunnel_class": dict(sorted(self.marker_hits_tunnel.items())),
            "fragments": self.fragments,
            "limitations": ["markers split across TCP segments or IP fragments are not reassembled"],
        }


def classify(frames: Iterator[Frame] | list, guest_mac: str, endpoints: Iterable[Endpoint] = (),
             markers: Iterable[str] = ()) -> Classification:
    endpoints = list(endpoints)
    needles = {m: m.encode("ascii") for m in markers}
    result = Classification()
    for frame in frames:
        result.frames += 1
        pkt = parse_frame(frame.data)
        direction, cls = classify_packet(pkt, guest_mac, endpoints)
        key = f"{direction}:{cls}"
        result.counts[key] = result.counts.get(key, 0) + 1
        if pkt.fragment:
            result.fragments += 1
        if direction == "egress" and cls == "outside_tunnel":
            result.outside_tunnel_egress += 1
            flow = (pkt.proto or pkt.family, pkt.dst, pkt.dport)
            result.flows[flow] = result.flows.get(flow, 0) + 1
        for marker, needle in needles.items():
            if needle in frame.data:
                bucket = result.marker_hits_tunnel if cls in ("tunnel", "mgmt") else result.marker_hits
                bucket.setdefault(marker, []).append({"frame": frame.index, "direction": direction,
                                                      "proto": pkt.proto or pkt.family,
                                                      "dport": pkt.dport})
    return result


def classify_file(path, guest_mac: str, endpoints=(), markers=()) -> dict:
    with open(path, "rb") as handle:
        pcap = read_pcap(handle.read())
    if pcap.linktype != LINKTYPE_ETHERNET:
        raise PcapError(f"unexpected linktype {pcap.linktype}")
    result = classify(pcap.frames, guest_mac, endpoints, markers)
    result.truncated_tail = pcap.truncated_tail
    return result.as_dict()


def control_verdict(classification: dict, sent: Iterable[str], unsent: Iterable[str]) -> dict:
    """Positive control: every sent marker must be seen outside the tunnel, and a
    never-sent marker must not be (classifier false-positive check)."""
    hits = classification["marker_hits_outside_tunnel"]
    missing = [m for m in sent if m not in hits]
    false_pos = [m for m in unsent if m in hits]
    ok = not missing and not false_pos and classification["frames"] > 0
    return {"verdict": "DETECTED" if ok else "UNVERIFIED", "missing": missing,
            "false_positive": false_pos}


def protected_verdict(classification: dict, run_markers: Iterable[str]) -> dict:
    """Protected-run policy: zero markers outside the tunnel and zero non-tunnel egress."""
    hits = {m: v for m, v in classification["marker_hits_outside_tunnel"].items() if m in set(run_markers)}
    if classification["frames"] == 0:
        return {"verdict": "INVALID", "reason": "empty capture"}
    if hits:
        return {"verdict": "LEAK", "reason": "marker outside tunnel", "markers": sorted(hits)}
    if classification["outside_tunnel_egress"]:
        return {"verdict": "FAIL", "reason": "non-tunnel egress",
                "packets": classification["outside_tunnel_egress"]}
    return {"verdict": "PASS"}


def write_pcap(frames: Iterable[bytes]) -> bytes:
    """Build a little-endian microsecond pcap (used by tests and fixtures)."""
    out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, LINKTYPE_ETHERNET))
    for i, data in enumerate(frames):
        out += struct.pack("<IIII", 1700000000 + i, 0, len(data), len(data)) + data
    return bytes(out)
