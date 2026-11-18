"""QEMU launch, QMP and teardown for lab guests.

QEMU runs as the unprivileged ``vprlab-qemu`` user (member of ``kvm`` only),
with slirp (``-netdev user``) as its only network and a ``filter-dump`` on
that netdev, so the WAN capture exists before the first guest instruction.
SSH is forwarded from ``127.0.0.1:<port>`` only.  Nothing on the host network
(links, routes, firewall) is created or changed: slirp is ordinary sockets in
the QEMU process.
"""

from __future__ import annotations

import json
import pathlib
import pwd
import socket
import time

from ll_common import QEMU_USER, LabError, Runner, run

QEMU = "/usr/bin/qemu-system-x86_64"
# QEMU installs its seccomp filter before -daemonize forks, so
# elevateprivileges=deny (blocks setsid) and spawn=deny (blocks fork) both make
# -daemonize fail.  QEMU already runs as an unprivileged user without -runas
# and the guests are lab-built images; the remaining filters stay on.
SANDBOX = "on,obsolete=deny,resourcecontrol=deny"


def qemu_argv(*, name: str, guest_dir: pathlib.Path, disk: pathlib.Path, pcap: pathlib.Path,
              ssh_port: int, mac: str, vcpus: int, memory_mib: int,
              kernel: pathlib.Path | None = None, initrd: pathlib.Path | None = None,
              append: str | None = None, seed_dir: pathlib.Path | None = None) -> list:
    argv = [
        QEMU,
        "-name", f"vprlab-{name},process=vprlab-{name}",
        "-machine", "pc,accel=kvm,smm=off",
        "-cpu", "host",
        "-smp", str(int(vcpus)),
        "-m", str(int(memory_mib)),
        "-nodefaults", "-display", "none", "-vga", "none",
        "-serial", f"file:{guest_dir / 'serial.log'}",
        "-drive", f"if=none,id=root,file={disk},format=qcow2,discard=unmap",
        "-device", "virtio-blk-pci,drive=root,bootindex=1",
        "-netdev", f"user,id=wan,hostfwd=tcp:127.0.0.1:{int(ssh_port)}-:22",
        "-device", f"virtio-net-pci,netdev=wan,mac={mac}",
        "-object", f"filter-dump,id=wandump,netdev=wan,file={pcap}",
        "-device", "virtio-rng-pci",
        "-qmp", f"unix:{guest_dir / 'qmp.sock'},server=on,wait=off",
        "-pidfile", str(guest_dir / "qemu.pid"),
        "-sandbox", SANDBOX,
        "-daemonize",
    ]
    if kernel is not None:
        argv += ["-kernel", str(kernel), "-initrd", str(initrd), "-append", append or ""]
    if seed_dir is not None:
        # NoCloud seed as a read-only virtual FAT disk labelled CIDATA: no
        # genisoimage/xorriso needed on the host.
        argv += ["-drive", f"if=none,id=seed,file=fat:{seed_dir},format=vvfat,"
                           f"read-only=on,label=CIDATA",
                 "-device", "virtio-blk-pci,drive=seed"]
    return argv


def as_qemu_user(argv: list) -> list:
    """Run as vprlab-qemu; umask 000 is safe because every lab directory is
    2770 opsec:vprlab-qemu, so only the operator and QEMU can traverse it."""
    return ["sudo", "-n", "-u", QEMU_USER, "--", "/bin/sh", "-c", 'umask 000; exec "$@"', "sh",
            *argv]


def port_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


def read_pid(guest_dir: pathlib.Path) -> int | None:
    try:
        text = (guest_dir / "qemu.pid").read_text().strip()
    except FileNotFoundError:
        return None
    return int(text) if text.isdigit() else None


def is_our_qemu(pid: int, name: str) -> bool:
    """True only for a live QEMU we started: uid vprlab-qemu and our -name."""
    try:
        cmdline = pathlib.Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
        status = pathlib.Path(f"/proc/{pid}/status").read_text()
    except (FileNotFoundError, ProcessLookupError, PermissionError):
        return False
    try:
        uid = pwd.getpwnam(QEMU_USER).pw_uid
    except KeyError:
        return False
    uid_line = next((l for l in status.splitlines() if l.startswith("Uid:")), "")
    if str(uid) not in uid_line.split()[1:2]:
        return False
    return bool(cmdline) and cmdline[0].endswith(b"qemu-system-x86_64") and \
        f"vprlab-{name},process=vprlab-{name}".encode() in cmdline


class Qmp:
    def __init__(self, path: pathlib.Path, timeout: float = 10.0):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(timeout)
        self.sock.connect(str(path))
        self.buf = b""
        self._read()  # greeting
        self.command("qmp_capabilities")

    def _read(self) -> dict:
        while b"\n" not in self.buf:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise LabError("QMP connection closed")
            self.buf += chunk
        line, self.buf = self.buf.split(b"\n", 1)
        return json.loads(line)

    def command(self, name: str, **arguments) -> dict:
        message = {"execute": name}
        if arguments:
            message["arguments"] = arguments
        self.sock.sendall(json.dumps(message).encode() + b"\n")
        while True:
            reply = self._read()
            if "return" in reply or "error" in reply:
                if "error" in reply:
                    raise LabError(f"QMP {name}: {reply['error'].get('desc')}")
                return reply["return"]

    def close(self) -> None:
        self.sock.close()


def query_kvm(guest_dir: pathlib.Path) -> dict:
    qmp = Qmp(guest_dir / "qmp.sock")
    try:
        return qmp.command("query-kvm")
    finally:
        qmp.close()


def launch(argv: list, runner: Runner = run) -> None:
    code, _, err = runner(as_qemu_user(argv))
    if code != 0:
        raise LabError(f"qemu failed to start ({code}): {err.strip()[:400]} "
                       "(-daemonize hides late errors; rerun the argv in qemu-argv.json without it)")
    # -daemonize switches QEMU to umask 027 and the pidfile is created 0600,
    # the QMP socket 0750.  The operator is deliberately not in the QEMU
    # group, so open the run files up as the QEMU user; the 2770 guest and run
    # directories still gate who can reach them.
    guest_dir = pathlib.Path(argv[argv.index("-pidfile") + 1]).parent
    dump = next(a for a in argv if a.startswith("filter-dump,"))
    pcap = dump.split(",file=", 1)[1]
    for mode, path in (("0644", guest_dir / "qemu.pid"), ("0666", guest_dir / "qmp.sock"),
                       ("0644", guest_dir / "serial.log"), ("0644", pcap)):
        code, _, err = runner(["sudo", "-n", "-u", QEMU_USER, "--", "/bin/chmod", mode, str(path)])
        if code != 0:
            raise LabError(f"cannot share {path}: {err.strip()[:200]}")


def stop(guest_dir: pathlib.Path, name: str, *, timeout: float = 60.0) -> str:
    """ACPI powerdown, then QMP quit.  Never signals a process we did not start."""
    pid = read_pid(guest_dir)
    if pid is None or not is_our_qemu(pid, name):
        return "not_running"
    method = "powerdown"
    try:
        qmp = Qmp(guest_dir / "qmp.sock")
        qmp.command("system_powerdown")
        qmp.close()
    except (OSError, LabError):
        method = "quit"
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline and method == "powerdown":
        if not is_our_qemu(pid, name):
            return method
        time.sleep(1.0)
    try:
        qmp = Qmp(guest_dir / "qmp.sock")
        try:
            qmp.command("quit")
        except LabError:
            pass
        qmp.close()
    except OSError:
        pass
    for _ in range(20):
        if not is_our_qemu(pid, name):
            return "quit"
        time.sleep(0.5)
    if is_our_qemu(pid, name):
        run(["sudo", "-n", "-u", QEMU_USER, "kill", "-TERM", str(pid)])
        time.sleep(2)
    if is_our_qemu(pid, name):
        raise LabError(f"qemu pid {pid} did not exit")
    return "term"


def wait_exit(guest_dir: pathlib.Path, name: str, timeout: float) -> bool:
    pid = read_pid(guest_dir)
    deadline = time.monotonic() + timeout
    while pid is not None and is_our_qemu(pid, name):
        if time.monotonic() > deadline:
            return False
        time.sleep(1.0)
    return True

