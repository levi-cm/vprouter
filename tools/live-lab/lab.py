#!/usr/bin/env python3
"""vprouter v2 KVM live lab.

    python3 -I -B tools/live-lab/lab.py {prereq,fetch,build,up,down,ssh,snapshot,
                                         capture,control,deploy,measure,report}

See docs/rust-v2/live-lab.md.  Every action except ``prereq`` (which may
create the QEMU user) and ``measure`` (which only re-reads a finished run's
own record) runs between two read-only host snapshots and aborts if the host
changed or table 52 carries a default route.
"""

from __future__ import annotations

import argparse
import os
import pathlib
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import ll_deploy  # noqa: E402
import ll_faults  # noqa: E402
import ll_guard  # noqa: E402
import ll_images  # noqa: E402
import ll_markers  # noqa: E402
import ll_pcap  # noqa: E402
import ll_qemu  # noqa: E402
import ll_report  # noqa: E402
import ll_ssh  # noqa: E402
from ll_common import (DEFAULT_LAB_ROOT, QEMU_USER, LabError, append_event, lab_dir,  # noqa: E402
                       private_dir, read_json, run, safe_name, utc_now, write_json)

GUESTS = ("r1", "r2", "c1")
EXIT_GUARD = 3


class Lab:
    def __init__(self, root: pathlib.Path, run_id: str | None):
        self.root = root
        self.man = ll_images.manifest()
        self.run_id = run_id

    # ---------------------------------------------------------------- runs
    def run_dir(self, create: bool = True) -> pathlib.Path:
        runs = self.root / "runs"
        current = self.root / "current-run"
        if self.run_id is None and current.exists():
            self.run_id = current.read_text().strip()
        if self.run_id is None:
            self.run_id = time.strftime("run-%Y%m%dT%H%M%SZ", time.gmtime())
        safe_name(self.run_id.lower(), "run id")
        path = runs / self.run_id
        if not path.exists():
            if not create:
                raise LabError(f"run {self.run_id} does not exist")
            lab_dir(runs)
            lab_dir(path)
            write_json(path / "run.json", {"run": self.run_id, "created_at": utc_now(),
                                           "manifest_guests": sorted(self.man["guests"]), "guests": {}})
        current.write_text(self.run_id + "\n")
        return path

    def guest_dir(self, guest: str) -> pathlib.Path:
        return lab_dir(self.root / "guests" / guest)

    def spec(self, guest: str) -> dict:
        if guest not in self.man["guests"]:
            raise LabError(f"unknown guest {guest}")
        return self.man["guests"][guest]

    def keys(self) -> tuple:
        k = self.root / "keys"
        return ll_images.known_hosts_for(self.root), k / "lab_ed25519"

    # ---------------------------------------------------------------- guard
    def guarded(self, action: str, fn, *args, allow_dirty: bool = False, **kwargs):
        """Run ``fn`` between two host snapshots.

        ``allow_dirty`` is only for tear-down (``down``): stopping our own
        guests must stay possible when the host already drifted; the drift is
        still recorded and the command still exits non-zero."""
        run_dir = self.run_dir()
        baseline_path = run_dir / "guard-baseline.json"
        pre = ll_guard.take_snapshot()
        if not baseline_path.exists():
            write_json(baseline_path, pre)
        baseline = read_json(baseline_path)
        problems = ll_guard.preflight(pre)
        drift = ll_guard.verdict(baseline, pre)
        dirty_pre = bool(problems or not drift["clean"])
        if dirty_pre:
            append_event(run_dir, "guard", action=action, phase="pre", clean=False,
                         problems=problems + drift["problems"], sections=drift["changed_sections"])
            write_json(run_dir / f"guard-violation-{int(time.time())}.json", drift)
        if dirty_pre and not allow_dirty:
            raise SystemExit(_fail(f"host guard refused {action}: {problems + drift['problems']} "
                                   f"{drift['changed_sections']}", EXIT_GUARD))
        try:
            result = fn(*args, **kwargs)
        finally:
            post = ll_guard.take_snapshot()
            step = ll_guard.verdict(pre, post)
            whole = ll_guard.verdict(baseline, post)
            clean = step["clean"] and whole["clean"] and not ll_guard.preflight(post)
            append_event(run_dir, "guard", action=action, phase="post", clean=clean,
                         problems=sorted(set(step["problems"] + whole["problems"])),
                         sections=sorted(set(step["changed_sections"] + whole["changed_sections"])),
                         tailnet_churn_routes=whole["tailnet_churn_routes"])
            if not clean:
                write_json(run_dir / f"guard-violation-{int(time.time())}.json", whole)
        if not clean:
            raise SystemExit(_fail(f"host guard: state changed during {action}: "
                                   f"{whole['changed_sections'] or step['changed_sections']}", EXIT_GUARD))
        return result


def _fail(message: str, code: int = 1) -> int:
    print(f"lab: {message}", file=sys.stderr)
    return code


def _print(obj) -> None:
    import json
    print(json.dumps(obj, indent=2, sort_keys=True))


# -------------------------------------------------------------------- prereq


def cmd_prereq(lab_root: pathlib.Path, apply: bool) -> dict:
    import grp
    import pwd
    report = {"qemu": os.path.exists(ll_qemu.QEMU), "qemu_img": os.path.exists("/usr/bin/qemu-img"),
              "kvm": os.path.exists("/dev/kvm")}
    try:
        user = pwd.getpwnam(QEMU_USER)
        report["qemu_user"] = True
        report["qemu_user_in_kvm"] = QEMU_USER in grp.getgrnam("kvm").gr_mem
        report["qemu_user_shell"] = user.pw_shell
    except KeyError:
        report["qemu_user"] = False
    if apply and not report.get("qemu_user"):
        run(["sudo", "-n", "useradd", "--system", "--no-create-home", "--home-dir", "/nonexistent",
             "--shell", "/bin/false", "--user-group", "--groups", "kvm", QEMU_USER], check=True)
        report["qemu_user"] = "created"
    if apply and not lab_root.exists():
        run(["sudo", "-n", "install", "-d", "-o", str(os.getuid()), "-g", QEMU_USER, "-m", "2770",
             str(lab_root)], check=True)
    report["lab_root"] = str(lab_root) if lab_root.exists() else None
    if lab_root.exists():
        st = lab_root.stat()
        report["lab_root_mode"] = oct(st.st_mode & 0o7777)
        report["lab_root_owner_is_operator"] = st.st_uid == os.getuid()
    code, _, _ = run(["sudo", "-n", "-u", QEMU_USER, "test", "-r", "/dev/kvm", "-a", "-w", "/dev/kvm"])
    report["qemu_user_kvm_access"] = code == 0
    for tool in ("xbps-install", "xbps-rindex", "mkfs.ext4", "ssh", "scp", "ssh-keygen", "curl"):
        report[f"tool:{tool}"] = any(os.path.exists(f"{d}/{tool}") for d in ("/usr/bin", "/usr/sbin"))
    report["ok"] = all(v not in (False, None) for v in report.values())
    return report


# -------------------------------------------------------------------- up/down


def _known_hosts_set(lab: Lab, port: int, pub_path: pathlib.Path) -> None:
    kh, _ = lab.keys()
    lines = []
    if kh.exists():
        lines = [l for l in kh.read_text().splitlines(True) if not l.startswith(f"[127.0.0.1]:{port} ")]
    lines.append(ll_ssh.known_hosts_line(port, pub_path.read_text()))
    kh.write_text("".join(lines))
    os.chmod(kh, 0o600)


def cmd_up(lab: Lab, guest: str, keep_disk: bool) -> dict:
    spec = lab.spec(guest)
    run_dir = lab.run_dir()
    gdir = lab.guest_dir(guest)
    pid = ll_qemu.read_pid(gdir)
    if pid is not None and ll_qemu.is_our_qemu(pid, guest):
        raise LabError(f"{guest} is already running (pid {pid})")
    if not ll_qemu.port_free(spec["ssh_port"]):
        raise LabError(f"127.0.0.1:{spec['ssh_port']} is in use")
    for stale in ("qemu.pid", "qmp.sock"):
        (gdir / stale).unlink(missing_ok=True)
    keys = ll_images.ensure_keys(lab.root)
    hkey = ll_images.host_key(lab.root, guest)
    disk = gdir / "disk.qcow2"
    kernel = initrd = append = seed = None
    if spec["image"] == "void":
        images = lab.root / "images" / guest
        build = read_json(images / "build.json")
        backing, fmt = images / "rootfs.raw", "raw"
        kernel, initrd, append = images / "vmlinuz", images / "initrd.img", build["append"]
        size = None
    else:
        built = lab.root / "images" / guest / "disk.qcow2"
        if guest == "r2":
            if not built.exists():
                raise LabError("r2 is not built; run build r2")
            backing = built
        else:
            ll_images.verify_debian(lab.root, lab.man)
            backing = ll_images.debian_base(lab.root, lab.man)
        fmt = "qcow2"
        size = f"{spec['disk_gib']}G"
        seed = gdir / "seed"
        ll_images.write_seed(seed, guest, lab.man, keys["client"].with_suffix(".pub").read_text(), hkey,
                             f"{lab.run_id}-{guest}-{int(time.time())}")
    if keep_disk and disk.exists():
        disk_state = "kept"
    else:
        disk.unlink(missing_ok=True)
        argv = ["qemu-img", "create", "-q", "-f", "qcow2", "-F", fmt, "-b", str(backing), str(disk)]
        if size:
            argv.append(size)
        run(argv, check=True)
        os.chmod(disk, 0o660)
        disk_state = "fresh"
    _known_hosts_set(lab, spec["ssh_port"], hkey.with_suffix(".pub"))
    meta = read_json(run_dir / "run.json")
    pcaps = meta["guests"].setdefault(guest, {}).setdefault("pcaps", [])
    pcap = run_dir / f"{guest}-wan-{len(pcaps) + 1}.pcap"
    pcaps.append(pcap.name)
    write_json(run_dir / "run.json", meta)
    argv = ll_qemu.qemu_argv(name=guest, guest_dir=gdir, disk=disk, pcap=pcap, ssh_port=spec["ssh_port"],
                             mac=spec["mac"], vcpus=spec["vcpus"], memory_mib=spec["memory_mib"],
                             kernel=kernel, initrd=initrd, append=append, seed_dir=seed)
    write_json(gdir / "qemu-argv.json", argv)
    start = time.monotonic()
    ll_qemu.launch(argv)
    launched = time.monotonic() - start
    kvm = ll_qemu.query_kvm(gdir)
    if not (kvm.get("enabled") and kvm.get("present")):
        ll_qemu.stop(gdir, guest, timeout=5)
        raise LabError(f"KVM not active: {kvm}")
    kh, key = lab.keys()
    qpid = ll_qemu.read_pid(gdir)
    waited = ll_ssh.wait_for_ssh(spec["ssh_port"], kh, key, timeout=spec["boot_timeout_s"],
                                 alive=lambda: qpid is not None and ll_qemu.is_our_qemu(qpid, guest))
    ready = time.monotonic() - start
    _, uname, _ = run(ll_ssh.ssh_argv(spec["ssh_port"], kh, key, "uname -r; cat /proc/uptime"))
    info = uname.split()
    record = {"guest": guest, "pid": qpid, "pcap": pcap.name, "disk": disk_state,
              "kvm": "enabled" if kvm.get("enabled") else "off", "qemu_daemonize_s": round(launched, 2),
              "ssh_ready_s": round(ready, 2), "ssh_wait_s": round(waited, 2),
              "guest_kernel": info[0] if info else None,
              "guest_uptime_at_ssh_s": float(info[1]) if len(info) > 1 else None}
    append_event(run_dir, "up", **record)
    return record


def cmd_down(lab: Lab, guest: str) -> dict:
    gdir = lab.guest_dir(guest)
    pid = ll_qemu.read_pid(gdir)
    if pid is not None and ll_qemu.is_our_qemu(pid, guest):
        # R1 (runit, no acpid) ignores ACPI powerdown; ask over SSH first so
        # filesystems are unmounted cleanly, then fall back to QMP.
        try:
            _ssh(lab, guest, "nohup sh -c 'sleep 1; poweroff' >/dev/null 2>&1 &", timeout=15)
        except Exception:  # noqa: BLE001 - best effort, QMP follows
            pass
        if ll_qemu.wait_exit(gdir, guest, 60):
            record = {"guest": guest, "method": "guest-poweroff"}
            append_event(lab.run_dir(), "down", **record)
            return record
    method = ll_qemu.stop(gdir, guest)
    record = {"guest": guest, "method": method}
    append_event(lab.run_dir(), "down", **record)
    return record


def _ssh(lab: Lab, guest: str, command: str, timeout: float = 120.0) -> tuple:
    spec = lab.spec(guest)
    kh, key = lab.keys()
    return run(ll_ssh.ssh_argv(spec["ssh_port"], kh, key, command), timeout=timeout)


# -------------------------------------------------------------------- capture


def _pcap_frames(run_dir: pathlib.Path, guest: str) -> tuple:
    meta = read_json(run_dir / "run.json")
    frames, truncated, files = [], False, []
    for name in meta["guests"].get(guest, {}).get("pcaps", []):
        path = run_dir / name
        if not path.exists():
            continue
        pcap = ll_pcap.read_pcap(path.read_bytes())
        if pcap.linktype != ll_pcap.LINKTYPE_ETHERNET:
            raise LabError(f"{name}: unexpected linktype {pcap.linktype}")
        offset = len(frames)
        frames += [ll_pcap.Frame(offset + f.index, f.ts, f.data) for f in pcap.frames]
        truncated = truncated or pcap.truncated_tail
        files.append({"file": name, "frames": len(pcap.frames), "bytes": path.stat().st_size})
    return frames, truncated, files


def _endpoints(items: list) -> list:
    out = []
    for item in items or []:
        host, _, port = item.rpartition(":")
        out.append((host.strip("[]"), int(port)))
    return out


def cmd_capture(lab: Lab, guest: str, endpoints: list) -> dict:
    run_dir = lab.run_dir()
    spec = lab.spec(guest)
    frames, truncated, files = _pcap_frames(run_dir, guest)
    markers = ll_markers.load(run_dir)
    cls = ll_pcap.classify(frames, spec["mac"], _endpoints(endpoints), [m["marker"] for m in markers])
    result = cls.as_dict()
    result["truncated_tail"] = truncated
    result["files"] = files
    protected = [m["marker"] for m in markers if m["purpose"] == "protected" and m["guest"] == guest]
    result["protected_verdict"] = (ll_pcap.protected_verdict(result, protected) if endpoints
                                   else {"verdict": "NOT_APPLICABLE", "reason": "no tunnel endpoint given"})
    write_json(run_dir / f"{guest}-classification.json", result)
    append_event(run_dir, "capture", guest=guest, frames=result["frames"],
                 outside_tunnel_egress=result["outside_tunnel_egress"],
                 marker_hits=sorted(result["marker_hits_outside_tunnel"]),
                 protected_verdict=result["protected_verdict"]["verdict"])
    return result


# -------------------------------------------------------------------- control


def _check_http(url: str) -> str:
    if not url.startswith("http://") or any(c in url for c in "'\"` $;&|\\()<>\n"):
        raise LabError("--http must be a plain http:// URL")
    return url


def control_positive(lab: Lab, guest: str, http_url: str | None) -> dict:
    if http_url:
        _check_http(http_url)
    run_dir = lab.run_dir()
    spec = lab.spec(guest)
    label = "pc1-router-host-netns" if guest.startswith("r") else "pc2-client-clear"
    marker = ll_markers.issue(run_dir, label, guest)
    canary = ll_markers.issue(run_dir, "canary-never-sent", guest, sent=False)
    name = ll_markers.dns_name(marker)
    # Deliberate clear-text leak from the guest's host netns: UDP payload to
    # TEST-NET-1 (never answered), a DNS QNAME via the slirp resolver and, if
    # asked, an HTTP path.
    command = (f"bash -c 'printf \"%s\\n\" {marker} > /dev/udp/192.0.2.1/9'; "
               f"getent hosts {name} >/dev/null 2>&1; ")
    if http_url:
        command += f"curl -s -m 5 -o /dev/null '{http_url.rstrip('/')}/{marker}'; "
    command += "true"
    code, _, _ = _ssh(lab, guest, command)
    if code != 0:
        raise LabError(f"positive control command failed in {guest} ({code})")
    time.sleep(2.0)
    frames, _, _ = _pcap_frames(run_dir, guest)
    cls = ll_pcap.classify(frames, spec["mac"], (), [marker, canary]).as_dict()
    verdict = ll_pcap.control_verdict(cls, [marker], [canary])
    hits = cls["marker_hits_outside_tunnel"].get(marker, [])
    record = {"guest": guest, "control": label, "marker": marker, "canary": canary,
              "verdict": verdict["verdict"], "hits": len(hits),
              "hit_protos": sorted({f"{h['proto']}/{h['dport']}" for h in hits if h["direction"] == "egress"}),
              "false_positive": verdict["false_positive"]}
    append_event(run_dir, "control", **record)
    return record


def control_deliver(lab: Lab, guest: str, source: pathlib.Path, name: str, shred: bool) -> dict:
    spec = lab.spec(guest)
    kh, key = lab.keys()
    result = ll_ssh.deliver_secret(spec["ssh_port"], kh, key, source, name)
    if shred:
        ll_ssh.shred_host_copy(source)
        result["host_copy"] = "shredded"
    append_event(lab.run_dir(), "secret", guest=guest, **result)
    return result


def control_remove_secret(lab: Lab, guest: str, name: str) -> dict:
    spec = lab.spec(guest)
    kh, key = lab.keys()
    ll_ssh.remove_secret(spec["ssh_port"], kh, key, name)
    record = {"guest": guest, "name": name, "removed": True}
    append_event(lab.run_dir(), "secret", **record)
    return record


def control_fault(lab: Lab, guest: str, name: str, params: dict, revert: bool, dry_run: bool) -> dict:
    plan = ll_faults.plan(name, params)
    command = plan["revert"] if revert else plan["apply"]
    record = {"guest": guest, "fault": name, "phase": "revert" if revert else "apply",
              "command": command, "expect": plan["expect"], "dry_run": dry_run}
    if command is None:
        raise LabError(f"fault {name} has no revert")
    if not dry_run:
        spec = lab.spec(guest)
        start = time.monotonic()
        code, out, err = _ssh(lab, guest, command)
        record["exit"] = code
        if name == "reboot" and code == 0:
            kh, key = lab.keys()
            time.sleep(3.0)
            gdir = lab.guest_dir(guest)
            qpid = ll_qemu.read_pid(gdir)
            ll_ssh.wait_for_ssh(spec["ssh_port"], kh, key, timeout=spec["boot_timeout_s"],
                                alive=lambda: qpid is not None and ll_qemu.is_our_qemu(qpid, guest))
            _, up, _ = _ssh(lab, guest, "cat /proc/uptime")
            record["back_after_s"] = round(time.monotonic() - start, 2)
            record["guest_uptime_s"] = float(up.split()[0]) if up.split() else None
        elif code != 0:
            record["stderr_tail"] = err.strip()[-200:]
    append_event(lab.run_dir(), "fault", **record)
    return record


# -------------------------------------------------------------------- main


# --------------------------------------------------------------------- deploy


def _gateway_reference(pin: pathlib.Path) -> str:
    """The pinned image reference the deployed configuration must name.

    Accepts the whole output of ``tools/image/pin_record.py`` or just its
    ``record``. A ``<repo>@sha256:`` repo digest is preferred because that is
    the form a registry-less daemon can resolve locally; the bare
    ``sha256:<id>`` form is the fallback for an image store that published no
    repo digest. Both are accepted by ``Configuration::pinned_image``.
    """
    document = read_json(pin)
    record = document.get("record", document)
    for candidate in record.get("repo_digests") or []:
        if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/:-]*@sha256:[0-9a-f]{64}", candidate):
            return candidate
    identifier = record.get("image_id") or ""
    if re.fullmatch(r"sha256:[0-9a-f]{64}", identifier):
        return identifier
    raise LabError(f"{pin}: no usable pinned image reference (need a repo digest or an image id)")


def cmd_deploy(lab: Lab, guest: str, bundle: pathlib.Path, image: pathlib.Path,
               pin: pathlib.Path, release: str | None, observe: int, keep: bool,
               load: int) -> dict:
    """Install and exercise one deployment in a router guest.

    The whole sequence runs inside the guest; the host only drives ssh and scp.
    The caller wraps this in ``lab.guarded``, so a host snapshot is taken
    before the first ssh and after the last one.
    """
    if guest not in ll_deploy.MANAGERS:
        raise LabError(f"deploy targets {sorted(ll_deploy.MANAGERS)}, not {guest}")
    for path in (bundle, image, pin):
        if not path.exists():
            raise LabError(f"{path} does not exist")
    run_dir = lab.run_dir()
    known_hosts, key = lab.keys()
    shell = ll_deploy.GuestShell(lab.spec(guest)["ssh_port"], known_hosts, key, runner=run)
    name = release or f"lab-{lab.run_id.lower().replace('run-', '', 1)[:40].strip('-')}"
    record = ll_deploy.deploy(shell, run_dir, guest, bundle, image,
                              _gateway_reference(pin), name,
                              observe_seconds=observe, keep=keep, load=load)
    return {"guest": guest, "manager": record["manager"], "release": name,
            "load": record.get("load"),
            "digest": record["digest"], "gateway_image": record["gateway_image"],
            "install": record.get("install", {}).get("ok"),
            "timeline": {k: record.get("timeline", {}).get(k) for k in
                         ("admission_result_s", "supervised_s", "phases", "reasons",
                          "restarts_observed", "republish")},
            "crash": record.get("crash"), "stop": record.get("stop"),
            "cleanup": record.get("cleanup"),
            "profile": record.get("profile", {}).get("ok"),
            "apparmor_enforced": record.get("apparmor_enforced", False),
            "quarantine": record.get("quarantine"), "staging": record.get("staging"),
            "measure": record.get("measure"),
            "verdict": record.get("verdict", {"verdict": "INCOMPLETE"}),
            "artefacts": [f"{guest}-deploy.json", f"{guest}-deploy-samples.txt",
                          f"{guest}-profile-redacted.conf", f"{guest}-measure.txt"]}


def cmd_measure(lab: Lab, guest: str | None) -> str:
    """Time-to-state for a finished deploy run, from its own record.

    Read-only and deliberately *unguarded*: it opens one JSON file the run
    already wrote and touches neither the host nor a guest, so a host snapshot
    would only let unrelated drift fail a measurement of a finished run.

    `deploy` writes the same measurement into the record and into
    ``<guest>-measure.txt`` as it finishes, so this command is for re-reading
    a run later - and for reading a run someone else drove.
    """
    run_dir = lab.run_dir(create=False)
    if guest is None:
        found = sorted(run_dir.glob("*-deploy.json"))
        if not found:
            raise LabError(f"{run_dir}: no <guest>-deploy.json; was deploy run in this run?")
        if len(found) > 1:
            raise LabError("this run holds " + ", ".join(p.name.split("-")[0] for p in found)
                           + " deployments; name one with --guest")
        path = found[0]
    else:
        path = run_dir / f"{guest}-deploy.json"
        if not path.exists():
            raise LabError(f"{path} does not exist")
    record = read_json(path)
    # A record written before `measure` existed, or one from a run that died
    # before `_finish`, is measured now rather than reported as a pass.
    measurement = record.get("measure") or ll_deploy.measure(record)
    return ll_deploy.measure_text(measurement)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="lab.py", description=__doc__.split("\n\n")[0])
    p.add_argument("--lab-root", type=pathlib.Path, default=pathlib.Path(
        os.environ.get("VPRLAB_LIVE_ROOT", DEFAULT_LAB_ROOT)))
    p.add_argument("--run", dest="run_id", help="run id (default: current, else a new one)")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("prereq", help="check (and with --apply create) QEMU user and lab root")
    s.add_argument("--apply", action="store_true")
    s = sub.add_parser("fetch", help="download pinned inputs and verify them")
    s.add_argument("--lock", action="store_true", help="(re)write void-lock.json from the repo")
    s.add_argument("--only", choices=("void", "debian"))
    s = sub.add_parser("build", help="build a guest image")
    s.add_argument("guest", choices=GUESTS)
    s.add_argument("--keep-root", action="store_true")
    s = sub.add_parser("up", help="boot a guest (capture starts before boot)")
    s.add_argument("guest", choices=GUESTS)
    s.add_argument("--keep-disk", action="store_true")
    s = sub.add_parser("down", help="power a guest off")
    s.add_argument("guest", choices=GUESTS + ("all",))
    s = sub.add_parser("ssh", help="run a command in a guest")
    s.add_argument("guest", choices=GUESTS)
    s.add_argument("command", nargs=argparse.REMAINDER)
    s = sub.add_parser("snapshot", help="take a host snapshot and diff it against the run baseline")
    s = sub.add_parser("capture", help="classify a guest's WAN captures")
    s.add_argument("guest", choices=GUESTS)
    s.add_argument("--endpoint", action="append", default=[], help="allowed WG endpoint ip:port")
    s = sub.add_parser("control", help="positive controls, secret delivery and faults")
    s.add_argument("guest", choices=GUESTS)
    cs = s.add_subparsers(dest="action", required=True)
    c = cs.add_parser("positive")
    c.add_argument("--http", help="optional plain http:// URL to also send the marker to")
    c = cs.add_parser("deliver")
    c.add_argument("--file", type=pathlib.Path, required=True)
    c.add_argument("--name", required=True)
    c.add_argument("--shred-source", action="store_true")
    c = cs.add_parser("remove-secret")
    c.add_argument("--name", required=True)
    c = cs.add_parser("fault")
    c.add_argument("name", choices=sorted(ll_faults.FAULTS))
    c.add_argument("--param", action="append", default=[])
    c.add_argument("--revert", action="store_true")
    c.add_argument("--dry-run", action="store_true")
    s = sub.add_parser("deploy", help="install and exercise a deployment in a router guest")
    s.add_argument("guest", choices=tuple(sorted(ll_deploy.MANAGERS)))
    s.add_argument("--bundle", type=pathlib.Path, required=True,
                   help="directory holding the built binaries")
    s.add_argument("--image", type=pathlib.Path, required=True,
                   help="docker save tar of the gateway image")
    s.add_argument("--pin", type=pathlib.Path, required=True,
                   help="image pin record (tools/image/pin_record.py output)")
    s.add_argument("--release", help="release directory name (default: derived from the run id)")
    s.add_argument("--observe", type=int, default=ll_deploy.OBSERVE_SECONDS,
                   help="seconds to sample the owner after starting it")
    s.add_argument("--keep", action="store_true",
                   help="leave the deployment installed in the guest")
    s.add_argument("--load", type=int, default=0, metavar="N",
                   help="run N self-limiting busy loops in the guest while measuring")
    s = sub.add_parser("measure", help="print time-to-state for a finished deploy run")
    s.add_argument("run", nargs="?", metavar="RUN_ID",
                   help="run to measure (default: the current run)")
    s.add_argument("--guest", choices=tuple(sorted(ll_deploy.MANAGERS)),
                   help="which deployment, when the run holds more than one")
    s = sub.add_parser("report", help="write the redacted report for the run")
    s.add_argument("--forbid-file", type=pathlib.Path, action="append", default=[],
                   help="file whose content must not appear in the report (checked, never printed)")
    return p


def main(argv: list | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.cmd == "prereq":
            report = cmd_prereq(args.lab_root, args.apply)
            _print(report)
            return 0 if report["ok"] else 1
        if args.cmd == "measure" and args.run:
            args.run_id = args.run
        if not args.lab_root.is_dir():
            raise LabError(f"lab root {args.lab_root} missing; run prereq --apply")
        lab = Lab(args.lab_root, args.run_id)
        g = lab.guarded
        if args.cmd == "fetch":
            out = {}
            if args.only in (None, "void"):
                out["void"] = g("fetch-void", ll_images.fetch_void, lab.root, lab.man, write_lock=args.lock)
            if args.only in (None, "debian"):
                out["debian"] = g("fetch-debian", ll_images.fetch_debian, lab.root, lab.man)
            _print(out)
        elif args.cmd == "build":
            if args.guest == "r1":
                _print(g("build-r1", ll_images.build_r1, lab.root, lab.man, keep_root=args.keep_root))
            elif args.guest == "c1":
                _print(g("build-c1", lambda: {"debian": ll_images.verify_debian(lab.root, lab.man),
                                               "host_key": str(ll_images.host_key(lab.root, "c1")),
                                               "note": "C1 boots a fresh overlay of the pinned image"}))
            else:
                _print(g("build-r2", build_r2, lab))
        elif args.cmd == "up":
            _print(g(f"up-{args.guest}", cmd_up, lab, args.guest, args.keep_disk))
        elif args.cmd == "down":
            guests = GUESTS if args.guest == "all" else (args.guest,)
            results, worst = [], 0
            for x in guests:  # stop every guest even if the guard is dirty
                try:
                    results.append(g(f"down-{x}", cmd_down, lab, x, allow_dirty=True))
                except SystemExit as exc:
                    worst = max(worst, int(exc.code or 0))
                    results.append({"guest": x, "guard": "dirty"})
            _print(results)
            return worst
        elif args.cmd == "ssh":
            command = " ".join(args.command[1:] if args.command[:1] == ["--"] else args.command) or "true"
            code, out, err = g(f"ssh-{args.guest}", _ssh, lab, args.guest, command)
            sys.stdout.write(out)
            sys.stderr.write(err)
            return code
        elif args.cmd == "snapshot":
            _print(g("snapshot", lambda: {"run": lab.run_id, "clean": True}))
        elif args.cmd == "capture":
            _print(g(f"capture-{args.guest}", cmd_capture, lab, args.guest, args.endpoint))
        elif args.cmd == "control":
            if args.action == "positive":
                out = g(f"control-positive-{args.guest}", control_positive, lab, args.guest, args.http)
                _print(out)
                return 0 if out["verdict"] == "DETECTED" else 1
            if args.action == "deliver":
                _print(g(f"deliver-{args.guest}", control_deliver, lab, args.guest, args.file, args.name,
                         args.shred_source))
            elif args.action == "remove-secret":
                _print(g(f"remove-secret-{args.guest}", control_remove_secret, lab, args.guest, args.name))
            else:
                params = ll_faults.parse_params(args.param)
                out = g(f"fault-{args.name}-{args.guest}", control_fault, lab, args.guest, args.name, params,
                        args.revert, args.dry_run)
                _print(out)
                return 0 if out.get("exit", 0) == 0 else 1
        elif args.cmd == "deploy":
            out = g(f"deploy-{args.guest}", cmd_deploy, lab, args.guest, args.bundle,
                    args.image, args.pin, args.release, args.observe, args.keep,
                    args.load)
            _print(out)
            return 0 if (out["apparmor_enforced"] and out["verdict"]["verdict"]
                         in ("BLOCKED_AS_EXPECTED", "SUPERVISED")) else 1
        elif args.cmd == "measure":
            sys.stdout.write(cmd_measure(lab, args.guest))
        elif args.cmd == "report":
            forbidden = []
            for path in args.forbid_file:
                forbidden.append(path.read_text(errors="replace").strip())
            _print(g("report", ll_report.generate, lab.run_dir(create=False), forbidden))
        return 0
    except LabError as exc:
        return _fail(str(exc))


def build_r2(lab: Lab) -> dict:
    """Provision R2 once from the pinned Debian image (online, apt from a
    snapshot.debian.org timestamp), record package versions, reset cloud-init,
    and freeze the result as ``images/r2/disk.qcow2``."""
    guest = "r2"
    spec = lab.spec(guest)
    images = lab_dir(lab.root / "images" / guest)
    target = images / "disk.qcow2"
    if target.exists():
        raise LabError("images/r2/disk.qcow2 exists; remove it to rebuild")
    ll_images.verify_debian(lab.root, lab.man)
    gdir = lab.guest_dir(guest)
    work = gdir / "provision.qcow2"
    work.unlink(missing_ok=True)
    run(["qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b",
         str(ll_images.debian_base(lab.root, lab.man)), str(work), f"{spec['disk_gib']}G"], check=True)
    os.chmod(work, 0o660)
    keys = ll_images.ensure_keys(lab.root)
    hkey = ll_images.host_key(lab.root, guest)
    seed = gdir / "seed"
    ll_images.write_seed(seed, guest, lab.man, keys["client"].with_suffix(".pub").read_text(), hkey,
                         f"r2-provision-{int(time.time())}")
    _known_hosts_set(lab, spec["ssh_port"], hkey.with_suffix(".pub"))
    run_dir = lab.run_dir()
    pcap = run_dir / "r2-provision-wan.pcap"
    argv = ll_qemu.qemu_argv(name=guest, guest_dir=gdir, disk=work, pcap=pcap, ssh_port=spec["ssh_port"],
                             mac=spec["mac"], vcpus=spec["vcpus"], memory_mib=spec["memory_mib"], seed_dir=seed)
    ll_qemu.launch(argv)
    kh, key = lab.keys()
    try:
        ll_ssh.wait_for_ssh(spec["ssh_port"], kh, key, timeout=spec["boot_timeout_s"])
        code, out, _ = _ssh(lab, guest, "cloud-init status --wait >/dev/null; cloud-init status; "
                            "dpkg-query -W -f '${Package}=${Version}\\n' docker.io nftables iptables "
                            "wireguard-tools tcpdump curl systemd", timeout=1800)
        if code != 0 or "status: done" not in out:
            raise LabError(f"R2 provisioning did not finish cleanly: {out.strip()[-300:]}")
        versions = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
        _ssh(lab, guest, "cloud-init clean --logs --seed && sync && (sleep 1; poweroff) >/dev/null 2>&1 &")
        if not ll_qemu.wait_exit(gdir, guest, 120):
            ll_qemu.stop(gdir, guest, timeout=10)
    except BaseException:
        ll_qemu.stop(gdir, guest, timeout=10)
        raise
    run(["qemu-img", "convert", "-q", "-O", "qcow2", str(work), str(target)], check=True)
    os.chmod(target, 0o440)
    work.unlink()
    record = {"guest": guest, "built_at": utc_now(), "apt_snapshot": spec["apt"]["snapshot"],
              "versions": versions, "disk": {"file": str(target), "bytes": target.stat().st_size,
                                             "sha256": ll_images.sha256_file(target)}}
    write_json(images / "build.json", record)
    return record


if __name__ == "__main__":
    sys.exit(main())
