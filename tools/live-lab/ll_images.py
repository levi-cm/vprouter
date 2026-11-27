"""Pinned guest inputs and image builds.

R1 (Void glibc + runit + Docker cgroupfs + iptables-nft) is built without an
installer: ``xbps-install -r <root>`` from a local repository made only of the
packages pinned (by sha256) in ``void-lock.json``, then ``mkfs.ext4 -d`` and
direct kernel boot.  C1/R2 use the Debian 13 genericcloud qcow2 pinned in
``docs/rust-v2/lab-image.json`` (sha512) and in ``manifest.json`` (sha256),
with a cloud-init NoCloud seed served as a QEMU virtual FAT disk.

The only privileged steps are the R1 rootfs assembly (root-owned files, a
chroot for dracut inside a private mount namespace) and they touch nothing
outside ``<lab>/build/``.
"""

from __future__ import annotations

import json
import os
import pathlib
import re
import shutil
import tarfile
import tempfile

from ll_common import (HERE, REPO, LabError, Runner, lab_dir, private_dir, read_json, run,
                       sha256_file, sha512_file, utc_now, write_json)

MANIFEST = HERE / "manifest.json"
VOID_LOCK = HERE / "void-lock.json"
_PKGFILE = re.compile(r"^(?P<pkgver>[A-Za-z0-9+._-]+-[^-]+_\d+)\.(?P<arch>x86_64|noarch)\.xbps$")


def manifest() -> dict:
    data = read_json(MANIFEST)
    pin = read_json(REPO / data["debian"]["pin_source"])
    if pin["sha512"] != data["debian"]["sha512"] or pin["source_url"] != data["debian"]["url"]:
        raise LabError("manifest Debian pin disagrees with docs/rust-v2/lab-image.json")
    return data


# --------------------------------------------------------------------------- void


def void_paths(lab: pathlib.Path) -> dict:
    base = lab / "void"
    return {"base": base, "conf": base / "conf", "fetchroot": base / "fetchroot",
            "cache": base / "cache", "repo": base / "repo"}


def fetch_void(lab: pathlib.Path, man: dict, *, write_lock: bool, runner: Runner = run) -> dict:
    """Download the package closure (xbps verifies the RSA signatures), then
    either write ``void-lock.json`` or verify the cache against it."""
    paths = void_paths(lab)
    for key in ("base", "conf", "cache"):
        lab_dir(paths[key])
    keys = paths["fetchroot"] / "var/db/xbps/keys"
    keys.mkdir(parents=True, exist_ok=True)
    for plist in pathlib.Path("/var/db/xbps/keys").glob("*.plist"):
        shutil.copyfile(plist, keys / plist.name)
    (paths["conf"] / "00-repo.conf").write_text(f"repository={man['void']['repository']}\n")
    code, out, err = runner([
        "xbps-install", "-S", "-y", "-D", "-r", str(paths["fetchroot"]), "-C", str(paths["conf"]),
        "-c", str(paths["cache"]), *man["void"]["packages"],
    ])
    if code != 0:
        raise LabError(f"xbps download failed: {(out + err).strip()[-400:]}")
    found = {}
    for item in sorted(paths["cache"].glob("*.xbps")):
        if _PKGFILE.match(item.name):
            found[item.name] = sha256_file(item)
    if write_lock:
        kernel = [n for n in found if n.startswith(man["void"]["kernel_package"] + "-")]
        if len(kernel) != 1:
            raise LabError("kernel package not uniquely present in the cache")
        kver = _PKGFILE.match(kernel[0]).group("pkgver")[len(man["void"]["kernel_package"]) + 1:]
        lock = {"schema": "vprlab-void-lock/1", "repository": man["void"]["repository"],
                "requested": man["void"]["packages"], "kernel_version": kver,
                "locked_at": utc_now(), "packages": found}
        write_json(VOID_LOCK, lock, mode=0o644)
        return {"locked": len(found), "kernel_version": kver}
    return verify_void_cache(lab)


def verify_void_cache(lab: pathlib.Path) -> dict:
    lock = read_json(VOID_LOCK)
    cache = void_paths(lab)["cache"]
    bad = []
    for name, digest in sorted(lock["packages"].items()):
        path = cache / name
        if not path.is_file() or sha256_file(path) != digest:
            bad.append(name)
    if bad:
        raise LabError(f"{len(bad)} pinned packages missing or with a wrong sha256: {bad[:5]}")
    return {"verified": len(lock["packages"]), "kernel_version": lock["kernel_version"]}


def make_local_repo(lab: pathlib.Path, runner: Runner = run) -> pathlib.Path:
    """Local unsigned repo containing exactly the pinned packages (hardlinks)."""
    lock = read_json(VOID_LOCK)
    paths = void_paths(lab)
    repo = paths["repo"]
    if repo.exists():
        shutil.rmtree(repo)
    lab_dir(repo)
    for name in lock["packages"]:
        os.link(paths["cache"] / name, repo / name)
    code, out, err = runner(["xbps-rindex", "-a", *[str(repo / n) for n in sorted(lock["packages"])]])
    if code != 0:
        raise LabError(f"xbps-rindex failed: {err.strip()[-300:]}")
    return repo


R1_NET = """\
# vprlab: static slirp addressing (no DHCP noise in the WAN capture)
ip link set lo up
ip link set eth0 up
ip addr add 10.0.2.15/24 dev eth0 2>/dev/null
ip route replace default via 10.0.2.2 dev eth0
"""

R1_RC_CONF = """\
CGROUP_MODE=unified
HARDWARECLOCK=UTC
TIMEZONE=UTC
KEYMAP=us
"""

SSHD_CONF = """\
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
HostKey /etc/ssh/ssh_host_ed25519_key
"""

DOCKER_DAEMON = {"exec-opts": ["native.cgroupdriver=cgroupfs"], "log-driver": "json-file",
                 "iptables": True, "ip6tables": True}

R1_SERVICES = ("sshd", "docker")
# runit-void-apparmor loads /etc/apparmor.d in stage 1, before dockerd.
R1_APPEND = ("console=ttyS0 root=/dev/vda rw rootfstype=ext4 net.ifnames=0 panic=10 quiet "
             "apparmor=1 security=apparmor")


def ensure_keys(lab: pathlib.Path, runner: Runner = run) -> dict:
    """Lab client key + one pinned ed25519 host key per guest image."""
    keys = private_dir(lab / "keys")
    out = {"client": keys / "lab_ed25519"}
    if not out["client"].exists():
        runner(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "vprlab-live",
                "-f", str(out["client"])])
    return out


def host_key(lab: pathlib.Path, guest: str, runner: Runner = run) -> pathlib.Path:
    keys = private_dir(lab / "keys")
    path = keys / f"{guest}_host_ed25519"
    if not path.exists():
        code, _, err = runner(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", f"vprlab-{guest}",
                               "-f", str(path)])
        if code != 0:
            raise LabError(f"ssh-keygen failed: {err.strip()}")
    return path


def _overlay_tar(lab: pathlib.Path, guest: str, client_pub: str, host_priv: pathlib.Path) -> pathlib.Path:
    """Build the R1 config overlay as a tar with uid/gid 0 (made unprivileged)."""
    build = lab_dir(lab / "build")
    tar_path = build / f"{guest}-overlay.tar"

    def add(tar: tarfile.TarFile, name: str, data: bytes, mode: int) -> None:
        info = tarfile.TarInfo(name)
        info.size, info.mode, info.uid, info.gid, info.mtime = len(data), mode, 0, 0, 0
        import io
        tar.addfile(info, io.BytesIO(data))

    def add_dir(tar: tarfile.TarFile, name: str, mode: int) -> None:
        info = tarfile.TarInfo(name)
        info.type, info.mode, info.uid, info.gid, info.mtime = tarfile.DIRTYPE, mode, 0, 0, 0
        tar.addfile(info)

    def add_link(tar: tarfile.TarFile, name: str, target: str) -> None:
        info = tarfile.TarInfo(name)
        info.type, info.linkname, info.uid, info.gid, info.mode = tarfile.SYMTYPE, target, 0, 0, 0o777
        tar.addfile(info)

    with tarfile.open(tar_path, "w", format=tarfile.GNU_FORMAT) as tar:
        add(tar, "etc/hostname", f"vprlab-{guest}\n".encode(), 0o644)
        add(tar, "etc/rc.conf", R1_RC_CONF.encode(), 0o644)
        add(tar, "etc/resolv.conf", b"nameserver 10.0.2.3\n", 0o644)
        add(tar, "etc/fstab", b"/dev/vda / ext4 rw,relatime 0 1\ntmpfs /tmp tmpfs defaults,nosuid,nodev 0 0\n", 0o644)
        add(tar, "etc/runit/core-services/90-vprlab-net.sh", R1_NET.encode(), 0o644)
        add_dir(tar, "etc/docker", 0o755)
        add(tar, "etc/docker/daemon.json", (json.dumps(DOCKER_DAEMON, indent=2) + "\n").encode(), 0o644)
        add_dir(tar, "etc/ssh/sshd_config.d", 0o755)
        add(tar, "etc/ssh/sshd_config.d/10-vprlab.conf", SSHD_CONF.encode(), 0o644)
        add(tar, "etc/ssh/ssh_host_ed25519_key", host_priv.read_bytes(), 0o600)
        add(tar, "etc/ssh/ssh_host_ed25519_key.pub", host_priv.with_suffix(".pub").read_bytes(), 0o644)
        add_dir(tar, "root/.ssh", 0o700)
        add(tar, "root/.ssh/authorized_keys", client_pub.encode(), 0o600)
        for service in R1_SERVICES:
            add_link(tar, f"etc/runit/runsvdir/default/{service}", f"/etc/sv/{service}")
    os.chmod(tar_path, 0o600)
    return tar_path


def _sudo(runner: Runner, argv: list, what: str, timeout_ok: bool = False) -> str:
    code, out, err = runner(["sudo", "-n", *argv])
    if code != 0:
        raise LabError(f"{what} failed ({code}): {(out + err).strip()[-600:]}")
    return out


def _safe_build_root(lab: pathlib.Path, guest: str) -> pathlib.Path:
    root = lab / "build" / f"{guest}-root"
    if root.parent != lab / "build" or root.name != f"{guest}-root":
        raise LabError("refusing an unexpected build root path")
    return root


def remove_build_root(lab: pathlib.Path, guest: str, runner: Runner = run) -> None:
    root = _safe_build_root(lab, guest)
    if root.exists() or root.is_symlink():
        _sudo(runner, ["rm", "-rf", "--one-file-system", "--", str(root)], "remove build root")


def build_r1(lab: pathlib.Path, man: dict, *, runner: Runner = run, keep_root: bool = False) -> dict:
    guest = "r1"
    started = utc_now()
    lock_info = verify_void_cache(lab)
    kver = lock_info["kernel_version"]
    repo = make_local_repo(lab, runner)
    keys = ensure_keys(lab, runner)
    hkey = host_key(lab, guest, runner)
    client_pub = keys["client"].with_suffix(".pub").read_text()
    tar_path = _overlay_tar(lab, guest, client_pub, hkey)
    empty_conf = lab_dir(lab / "build" / "empty-xbps-conf")
    remove_build_root(lab, guest, runner)
    root = _safe_build_root(lab, guest)
    _sudo(runner, ["install", "-d", "-m", "0755", "-o", "root", "-g", "root", str(root)], "mkdir root")
    _sudo(runner, ["install", "-d", "-m", "0755", str(root / "var/db/xbps/keys")], "mkdir keys")
    _sudo(runner, ["env", "XBPS_ARCH=x86_64", "xbps-install", "-y", "-r", str(root),
                   "-C", str(empty_conf), "-i", "-R", str(repo), *man["void"]["packages"]],
          "xbps-install into the R1 root")
    _sudo(runner, ["xbps-alternatives", "-r", str(root), "-s", "iptables-nft"], "iptables-nft alternative")
    _sudo(runner, ["tar", "-C", str(root), "--no-overwrite-dir", "--numeric-owner", "-xpf",
                   str(tar_path)], "apply overlay")
    _sudo(runner, ["chroot", str(root), "/usr/bin/passwd", "-l", "root"], "lock root password")
    # dracut needs /proc, /sys and /dev; the bind mounts live only in a private
    # mount namespace and disappear with it.
    script = (
        'set -e; R="$1"; K="$2"; '
        'mount -t proc proc "$R/proc"; mount --rbind /sys "$R/sys"; mount --rbind /dev "$R/dev"; '
        'chroot "$R" /usr/bin/dracut --quiet --force --no-hostonly --no-hostonly-cmdline '
        '--reproducible --add-drivers "virtio_blk virtio_pci virtio_net ext4" '
        '--omit "plymouth" --kver "$K" "/boot/initramfs-$K.img"'
    )
    _sudo(runner, ["unshare", "--mount", "--propagation", "private", "--", "/bin/sh", "-c", script,
                   "sh", str(root), kver], "dracut in a private mount namespace", )
    check = _sudo(runner, ["/bin/sh", "-c",
                           'readlink "$1/usr/bin/iptables"; test -e "$1/boot/vmlinuz-$2" && echo kernel-ok; '
                           'readlink "$1/etc/runit/runsvdir/default/docker"', "sh", str(root), kver],
                  "verify root")
    if "xtables-nft-multi" not in check or "kernel-ok" not in check:
        raise LabError(f"R1 root verification failed: {check!r}")
    images = lab_dir(lab / "images" / guest)
    raw = images / "rootfs.raw"
    for path in (raw, images / "vmlinuz", images / "initrd.img"):
        if path.exists():
            os.chmod(path, 0o660)
            path.unlink()
    with open(raw, "wb") as handle:
        handle.truncate(int(man["guests"][guest]["rootfs_gib"]) << 30)
    os.chmod(raw, 0o660)
    _sudo(runner, ["env", "E2FSPROGS_FAKE_TIME=1700000000", "mkfs.ext4", "-q", "-F", "-L", f"vprlab-{guest}",
                   "-U", man["guests"][guest]["fs_uuid"], "-E",
                   f"root_owner=0:0,hash_seed={man['guests'][guest]['fs_uuid']}",
                   "-d", str(root), str(raw)], "mkfs.ext4 -d")
    me = f"{os.getuid()}:{os.getgid()}"
    for src, dst in ((root / f"boot/vmlinuz-{kver}", images / "vmlinuz"),
                     (root / f"boot/initramfs-{kver}.img", images / "initrd.img")):
        _sudo(runner, ["install", "-m", "0440", "-o", me.split(":")[0], "-g", "vprlab-qemu", str(src), str(dst)],
              f"copy {dst.name}")
    if not keep_root:
        remove_build_root(lab, guest, runner)
    os.chmod(raw, 0o440)
    record = {
        "guest": guest, "built_at": utc_now(), "started_at": started, "kernel_version": kver,
        "lock_sha256": sha256_file(VOID_LOCK), "packages": len(read_json(VOID_LOCK)["packages"]),
        "rootfs": {"file": str(raw), "sha256": sha256_file(raw), "apparent_bytes": raw.stat().st_size,
                   "allocated_bytes": raw.stat().st_blocks * 512},
        "vmlinuz": {"sha256": sha256_file(images / "vmlinuz"), "bytes": (images / "vmlinuz").stat().st_size},
        "initrd": {"sha256": sha256_file(images / "initrd.img"),
                   "bytes": (images / "initrd.img").stat().st_size},
        "append": R1_APPEND,
        "host_key_pub": hkey.with_suffix(".pub").read_text().strip(),
        "reproducibility": "inputs pinned by sha256; output digest recorded, not claimed bit-reproducible",
    }
    write_json(images / "build.json", record)
    return record


# --------------------------------------------------------------------------- debian


def debian_base(lab: pathlib.Path, man: dict) -> pathlib.Path:
    return lab / "debian" / man["debian"]["file"]


def fetch_debian(lab: pathlib.Path, man: dict, runner: Runner = run) -> dict:
    deb = man["debian"]
    target = debian_base(lab, man)
    lab_dir(target.parent)
    if not target.exists():
        part = target.with_name(target.name + ".part")
        code, _, err = runner(["curl", "--proto", "=https", "--proto-redir", "=https", "--tlsv1.2", "-L",
                               "--max-redirs", "3", "-fsS", "-o", str(part), deb["url"]])
        if code != 0:
            raise LabError(f"download failed: {err.strip()[:300]}")
        part.rename(target)
    return verify_debian(lab, man)


def verify_debian(lab: pathlib.Path, man: dict) -> dict:
    deb = man["debian"]
    target = debian_base(lab, man)
    if not target.is_file():
        raise LabError("pinned Debian image missing; run fetch")
    size = target.stat().st_size
    s256 = sha256_file(target)
    if size != deb["bytes"] or s256 != deb["sha256"] or sha512_file(target) != deb["sha512"]:
        raise LabError("pinned Debian image digest/size mismatch")
    os.chmod(target, 0o440)
    return {"file": str(target), "bytes": size, "sha256": s256, "sha512_verified": True}


def cloud_config(guest: str, man: dict, client_pub: str, host_priv: pathlib.Path) -> str:
    priv = host_priv.read_text()
    pub = host_priv.with_suffix(".pub").read_text().strip()
    indent = "".join(f"    {line}\n" for line in priv.strip().splitlines())
    lines = [
        "#cloud-config",
        f"hostname: vprlab-{guest}",
        "disable_root: false",
        "ssh_pwauth: false",
        "ssh_deletekeys: true",
        "ssh_genkeytypes: []",
        "ssh_keys:",
        "  ed25519_private: |",
        indent.rstrip("\n"),
        f"  ed25519_public: {pub}",
        "ssh_authorized_keys:",
        f"  - {client_pub.strip()}",
        "package_update: false",
        "package_upgrade: false",
        "bootcmd:",
        # Keep the WAN capture deterministic: no background apt fetches.
        "  - [systemctl, mask, --now, apt-daily.timer, apt-daily-upgrade.timer]",
    ]
    extra = man["guests"][guest].get("apt")
    if extra:
        snap = extra["snapshot"]
        lines += [
            "apt:",
            "  preserve_sources_list: false",
            "  sources_list: |",
            f"    deb [check-valid-until=no] https://snapshot.debian.org/archive/debian/{snap} trixie main",
            f"    deb [check-valid-until=no] https://snapshot.debian.org/archive/debian/{snap} trixie-updates main",
            f"    deb [check-valid-until=no] https://snapshot.debian.org/archive/debian-security/{snap} trixie-security main",
            "packages:",
            *[f"  - {p}" for p in extra["packages"]],
            "write_files:",
            "  - path: /etc/docker/daemon.json",
            "    permissions: '0644'",
            f"    content: '{json.dumps(extra['docker_daemon'])}'",
        ]
    return "\n".join(lines) + "\n"


def write_seed(seed_dir: pathlib.Path, guest: str, man: dict, client_pub: str,
               host_priv: pathlib.Path, instance_id: str) -> None:
    lab_dir(seed_dir)
    (seed_dir / "meta-data").write_text(f"instance-id: {instance_id}\nlocal-hostname: vprlab-{guest}\n")
    (seed_dir / "user-data").write_text(cloud_config(guest, man, client_pub, host_priv))
    for name in ("meta-data", "user-data"):
        os.chmod(seed_dir / name, 0o640)


def known_hosts_for(lab: pathlib.Path) -> pathlib.Path:
    return lab / "keys" / "known_hosts"


def tempdir(lab: pathlib.Path) -> str:
    return tempfile.mkdtemp(prefix="tmp-", dir=lab_dir(lab / "build"))
