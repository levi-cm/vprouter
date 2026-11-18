"""Shared helpers for the KVM live lab (stdlib only).

Every module in this directory is prefixed ``ll_`` so that nothing shadows a
stdlib module (``secrets``, ``report``...) when the lab runs as
``python3 -I -B tools/live-lab/lab.py``.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import stat
import pathlib
import re
import subprocess
from typing import Callable, Sequence

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent.parent
DEFAULT_LAB_ROOT = pathlib.Path("/var/lib/vprlab-live")
QEMU_USER = "vprlab-qemu"

# A runner takes an argv and returns (returncode, stdout, stderr).  Tests
# inject fakes; production uses ``run``.
Runner = Callable[[Sequence[str]], "tuple[int, str, str]"]

_SAFE_NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")


class LabError(RuntimeError):
    """A lab precondition or action failed; the message is safe to print."""


def safe_name(value: str, what: str = "name") -> str:
    if not isinstance(value, str) or not _SAFE_NAME.match(value):
        raise LabError(f"invalid {what} {value!r}")
    return value


def utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def run(argv: Sequence[str], *, timeout: float = 120.0, input_bytes: bytes | None = None,
        check: bool = False) -> tuple[int, str, str]:
    """Run argv without a shell and with a scrubbed environment."""
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "LANG": "C"}
    proc = subprocess.run(
        list(argv), input=input_bytes, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        timeout=timeout, env=env, check=False,
    )
    out = proc.stdout.decode("utf-8", "replace")
    err = proc.stderr.decode("utf-8", "replace")
    if check and proc.returncode != 0:
        raise LabError(f"{argv[0]} exited {proc.returncode}: {err.strip()[:400]}")
    return proc.returncode, out, err


def sha256_file(path: pathlib.Path, chunk: int = 1 << 20) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            block = handle.read(chunk)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


def sha512_file(path: pathlib.Path, chunk: int = 1 << 20) -> str:
    digest = hashlib.sha512()
    with open(path, "rb") as handle:
        while True:
            block = handle.read(chunk)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def write_json(path: pathlib.Path, document: object, mode: int = 0o640) -> None:
    """Atomically write JSON (tmp + rename, fsync)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(document, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def read_json(path: pathlib.Path) -> object:
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def append_event(run_dir: pathlib.Path, kind: str, **fields: object) -> None:
    """Append one line to the run's event log.  Callers never pass secrets."""
    record = {"at": utc_now(), "kind": kind, **fields}
    path = run_dir / "events.jsonl"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o640)
    with os.fdopen(fd, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, sort_keys=True) + "\n")


def lab_dir(path: pathlib.Path, mode: int = 0o2770) -> pathlib.Path:
    """Create a lab directory shared with the QEMU group.

    The operator is deliberately *not* a member of the QEMU group, so a
    ``chmod`` by the operator would silently clear the setgid bit.  Missing
    components are therefore created with ``mkdir`` under umask 007 and inherit
    group + setgid from the setgid lab root; nothing is chmod-ed afterwards.
    """
    missing = []
    probe = path
    while not probe.exists():
        missing.append(probe)
        probe = probe.parent
    old = os.umask(0o007)
    try:
        for item in reversed(missing):
            os.mkdir(item, mode & 0o777)
    finally:
        os.umask(old)
    if path.is_symlink() or not path.is_dir():
        raise LabError(f"{path} is not a plain directory")
    st = path.stat()
    if mode & stat.S_ISGID and not st.st_mode & stat.S_ISGID:
        raise LabError(f"{path} lost its setgid bit; repair with: sudo chmod 2770 {path}")
    return path


def private_dir(path: pathlib.Path) -> pathlib.Path:
    """A directory only the operator can read (keys, secrets staging)."""
    path.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise LabError(f"{path} is a symlink")
    os.chmod(path, 0o700)
    return path
