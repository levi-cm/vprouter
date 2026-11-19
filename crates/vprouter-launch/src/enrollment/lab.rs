#![forbid(unsafe_code)]
//! Privileged enrollment lab: one real confined role fork, a synthetic LocalAPI,
//! a written `Document`, and a restart that preserves the identity with no key.
//!
//! This cannot be a `#[test]`: under Rust 1.99 libtest runs every test body on a
//! spawned thread, and `linux::preflight` (Threads == 1) refuses a confined-role
//! fork there. Hence a `harness = false` target with its own `fn main`.
//!
//! Host safety: the only things touched are a throwaway root-owned directory
//! under `/var/lib/vprouter-v2-lab/`, deleted at the end, and a network
//! namespace the role unshares **for itself** (`Placement::Isolated`). No host
//! link, address, route, rule, sysctl, nft table, cgroup, service or container
//! is created, entered or modified, and the key is synthetic.
use super::super::{Error, LaunchSpec, Result, programs::ReviewedBundle};
use super::initial::{
    BindingTemplate, EnrollmentContext, KeyCustody, PendingEnrollment, Placement,
    PreservedEnrollment,
};
use rustix::fs::{self, AtFlags, Mode, OFlags};
use rustix::net;
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};

const LAB: &str = "/var/lib/vprouter-v2-lab";
const ROLE: &str = "vprouter-worker-enroll";
/// Synthetic. No real auth key exists in this tree, in a fixture, or in any
/// process this lab starts.
const KEY: &str = "tskey-auth-kSYNTHETICnotArealKEY-0123456789abcdef";
const NODE: &str = "nLABSELF1CNTRL";
const SECONDS: f64 = 30.;

fn io<T>(result: std::io::Result<T>) -> Result<T> {
    result.map_err(|_| Error::UnsafeInput)
}
fn directory(path: &Path, mode: u32) -> Result<()> {
    match std::fs::create_dir(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => return Err(Error::UnsafeInput),
    }
    io(std::fs::set_permissions(
        path,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(mode),
    ))
}
/// `CARGO_BIN_EXE_*` is not set for a dependency crate's binaries, so the role
/// image is located by walking up from this harness's own executable.
///
/// A reviewed program is a static `ET_EXEC` with neither `PT_INTERP` nor
/// `PT_DYNAMIC` (`process::elf`), which the default host build is not, so the
/// per-target directories of the statically linked builds are searched first:
///
///   `env CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \`
///   `    RUSTFLAGS='-C relocation-model=static' \`
///   `    cargo build -p vprouter-worker --bin vprouter-worker-enroll \`
///   `    --target x86_64-unknown-linux-musl`
///
/// or, where no musl std is installed, the glibc equivalent:
///
///   `env RUSTFLAGS='-C target-feature=+crt-static -C relocation-model=static' \`
///   `    cargo build -p vprouter-worker --bin vprouter-worker-enroll \`
///   `    --target x86_64-unknown-linux-gnu`
fn role_image() -> Result<PathBuf> {
    const STATIC: [&str; 4] = [
        "x86_64-unknown-linux-musl/release",
        "x86_64-unknown-linux-musl/debug",
        "x86_64-unknown-linux-gnu/release",
        "x86_64-unknown-linux-gnu/debug",
    ];
    let exe = io(std::env::current_exe())?;
    for base in exe.ancestors().skip(1).take(4) {
        for relative in STATIC {
            let candidate = base.join(relative).join(ROLE);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    Err(Error::ExecutableMismatch)
}

/// A minimal HTTP/1.1 server over one already-connected socket: exactly the
/// shape the role sees, since the role owns no socket path and cannot reconnect.
struct SyntheticLocalApi {
    socket: OwnedFd,
    buffer: Vec<u8>,
    step: usize,
    key_seen: usize,
}
impl SyntheticLocalApi {
    fn script() -> Vec<(&'static str, &'static str, bool, String)> {
        let unenrolled_status = serde_json::json!({"Version":"1.102.5",
            "BackendState":"NeedsLogin","TailscaleIPs":null,"Self":null});
        let unenrolled_prefs = serde_json::json!({"WantRunning":false,"LoggedOut":true,
            "RouteAll":false,"CorpDNS":false,"AdvertiseRoutes":null,"NetfilterMode":0,
            "ExitNodeID":"","ExitNodeIP":"","NoStatefulFiltering":true,"RunSSH":false,
            "NoSNAT":true});
        let running = serde_json::json!({"Version":"1.102.5-1-t5fb2a81b0",
            "BackendState":"Running","TailscaleIPs":["100.64.0.7"],
            "Self":{"ID":NODE,"Online":true,"ExitNodeOption":false,
                    "TailscaleIPs":["100.64.0.7"]},
            "Peer":{"synthetic-public-key-0":{"ID":"peer-0","Expired":null,
                    "InNetworkMap":true,"Online":true,"TailscaleIPs":["100.64.1.9"]}},
            "AuthURL":"SYNTHETIC_SECRET_NOT_TO_LOG"});
        let safe_prefs = serde_json::json!({"WantRunning":true,"LoggedOut":false,
            "RouteAll":false,"CorpDNS":false,"AdvertiseRoutes":[],"NetfilterMode":0,
            "ExitNodeID":"","ExitNodeIP":"","NoStatefulFiltering":true,"RunSSH":false,
            "NoSNAT":true});
        vec![
            (
                "GET",
                "/localapi/v0/status?peers=false",
                false,
                unenrolled_status.to_string(),
            ),
            (
                "GET",
                "/localapi/v0/prefs",
                false,
                unenrolled_prefs.to_string(),
            ),
            ("POST", "/localapi/v0/start", true, "{}".into()),
            (
                "GET",
                "/localapi/v0/status?peers=true",
                false,
                running.to_string(),
            ),
            ("GET", "/localapi/v0/prefs", false, safe_prefs.to_string()),
        ]
    }
    fn finished(&self) -> bool {
        self.step == Self::script().len()
    }
    /// One non-blocking pass: drain whatever arrived and answer every complete
    /// request in it, in the exact order the role is required to ask.
    fn pump(&mut self) -> Result<()> {
        let mut chunk = [0u8; 8192];
        loop {
            match rustix::io::read(&self.socket, &mut chunk) {
                Err(rustix::io::Errno::AGAIN) => break,
                Err(_) | Ok(0) => break,
                Ok(count) => self.buffer.extend_from_slice(&chunk[..count]),
            }
        }
        while let Some((method, path, body, consumed)) = Self::take(&self.buffer)? {
            self.buffer.drain(..consumed);
            let script = Self::script();
            let (expected_method, expected_path, carries_key, reply) = script
                .get(self.step)
                .ok_or(Error::OwnershipMismatch)?
                .clone();
            if method != expected_method || path != expected_path {
                eprintln!("enrollment_lab: unexpected {method} {path}");
                return Err(Error::OwnershipMismatch);
            }
            let text = String::from_utf8_lossy(&body);
            if text.contains(KEY) {
                self.key_seen += 1;
            }
            if carries_key != text.contains(KEY) {
                eprintln!("enrollment_lab: key custody violated on {path}");
                return Err(Error::ConfinementPolicy);
            }
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{reply}",
                reply.len()
            );
            let mut written = 0;
            while written < response.len() {
                match rustix::io::write(&self.socket, &response.as_bytes()[written..]) {
                    // The socket is non-blocking: a full send buffer is normal.
                    Err(rustix::io::Errno::AGAIN) => {
                        let timeout = rustix::event::Timespec {
                            tv_sec: 0,
                            tv_nsec: 25_000_000,
                        };
                        let mut fds = [rustix::event::PollFd::new(
                            &self.socket,
                            rustix::event::PollFlags::OUT,
                        )];
                        let _ = rustix::event::poll(&mut fds, Some(&timeout));
                    }
                    Err(error) => {
                        eprintln!("enrollment_lab: localapi write failed: {error:?}");
                        return Err(Error::DescriptorPolicy);
                    }
                    Ok(0) => return Err(Error::DescriptorPolicy),
                    Ok(count) => written += count,
                }
            }
            self.step += 1;
        }
        Ok(())
    }
    #[allow(clippy::type_complexity)]
    fn take(buffer: &[u8]) -> Result<Option<(String, String, Vec<u8>, usize)>> {
        let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") else {
            return Ok(None);
        };
        let head = std::str::from_utf8(&buffer[..end]).map_err(|_| Error::UnsafeInput)?;
        let mut lines = head.split("\r\n");
        let mut request = lines.next().unwrap_or_default().split(' ');
        let method = request.next().unwrap_or_default().to_owned();
        let path = request.next().unwrap_or_default().to_owned();
        let length = lines
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())?
            })
            .unwrap_or(0);
        if length > 65536 || buffer.len() < end + 4 + length {
            return Ok(None);
        }
        let body = buffer[end + 4..end + 4 + length].to_vec();
        Ok(Some((method, path, body, end + 4 + length)))
    }
}

/// Until `execveat` lands, `/proc/<pid>` still shows the forked copy of THIS
/// harness, so a scan started earlier would read the harness's own argv. The
/// wait is bounded; a role that never execs is a confinement failure.
fn await_exec(pid: u32) -> Result<()> {
    let deadline = vprouter_core::health::boot_seconds() + 10.;
    while vprouter_core::health::boot_seconds() < deadline {
        let bytes = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        if bytes.split(|b| *b == 0).any(|word| word == ROLE.as_bytes()) {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    eprintln!("enrollment_lab: role never reached its own image");
    Err(Error::ConfinementPolicy)
}

/// The key must be absent from every public surface of the LIVE role process.
fn scan_role(pid: u32) -> Result<()> {
    for name in ["cmdline", "environ", "comm"] {
        let bytes = std::fs::read(format!("/proc/{pid}/{name}")).unwrap_or_default();
        let text = String::from_utf8_lossy(&bytes);
        if text.contains(KEY) || text.contains("tskey") {
            eprintln!("enrollment_lab: key leaked into /proc/{pid}/{name}");
            return Err(Error::ConfinementPolicy);
        }
        if name == "cmdline" && !bytes.is_empty() {
            let argv: Vec<_> = bytes.split(|b| *b == 0).filter(|w| !w.is_empty()).collect();
            // Exactly the fixed one-word argv the spawner passes, and nothing else.
            if argv != [ROLE.as_bytes()] {
                eprintln!("enrollment_lab: role argv is {argv:?}");
                return Err(Error::ConfinementPolicy);
            }
        }
        if name == "environ" && !bytes.iter().all(|b| *b == 0) {
            eprintln!("enrollment_lab: role environment is not empty");
            return Err(Error::ConfinementPolicy);
        }
    }
    Ok(())
}

fn image(root: &Path) -> Result<(OwnedFd, String, u64)> {
    let source = role_image()?;
    let target = root.join(ROLE);
    io(std::fs::copy(&source, &target))?;
    // A debug-built role binary carries ~84 MiB of debug info and would fail the
    // reviewed-image bound (`bootstrap::MAX_PROGRAM`, 64 MiB) that the spawner
    // enforces before any fork, so the lab's own copy is stripped first. The
    // digest below is taken from the stripped bytes that the role actually execs.
    match std::process::Command::new("/usr/bin/strip")
        .arg("--strip-all")
        .arg(&target)
        .status()
    {
        Ok(status) if status.success() => {}
        _ => return Err(Error::ExecutableMismatch),
    }
    io(std::os::unix::fs::chown(&target, Some(0), Some(0)))?;
    // Reviewed images carry no write bit for anybody: the spawner's image check
    // refuses `st_mode & 0o7222 != 0`, which includes the owner write bit.
    io(std::fs::set_permissions(
        &target,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o555),
    ))?;
    let bytes = io(std::fs::read(&target))?;
    let fd = fs::open(
        &target,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|_| Error::ExecutableMismatch)?;
    Ok((
        fd,
        vprouter_worker::bootstrap::digest(&bytes),
        bytes.len() as u64,
    ))
}

fn key_file(path: &Path) -> Result<OwnedFd> {
    io(std::fs::write(path, KEY))?;
    io(std::os::unix::fs::chown(path, Some(0), Some(0)))?;
    io(std::fs::set_permissions(
        path,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o600),
    ))?;
    fs::open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|_| Error::UnsafeInput)
}

fn binding(spec: &LaunchSpec, node_id: &str) -> vprouter_core::health::Binding {
    vprouter_core::health::Binding {
        deployment_id: spec.allocation.deployment_id.clone(),
        exit_id: spec.exit.exit_id.clone(),
        mode: spec.exit.mode,
        generation: spec.generation,
        display_name: "enrollment-lab-exit".into(),
        expected_server: Some("de-fra-wg-404".into()),
        node_id: node_id.into(),
        config_fingerprint: "a".repeat(64),
        boot_id: "01234567-1234-1234-1234-0123456789ab".into(),
    }
}

pub(crate) fn run() -> Result<()> {
    if rustix::process::geteuid().as_raw() != 0 {
        return Err(Error::CapabilityPolicy);
    }
    // The guard must be pristine for the whole flow; asserted at the end too.
    if !vprouter_core::secret_boundary::pristine() {
        return Err(Error::OwnershipMismatch);
    }
    let nonce = format!(
        "{}-{}",
        std::process::id(),
        vprouter_core::health::boot_seconds().to_bits()
    );
    directory(Path::new(LAB), 0o755)?;
    let root = PathBuf::from(format!("{LAB}/enroll-{nonce}"));
    let outcome = (|| {
        directory(&root, 0o700)?;
        let state = root.join("state");
        directory(&state, 0o700)?;
        let key_path = root.join("auth.key");
        let (image_fd, image_sha256, image_bytes) = image(&root)?;
        let key = key_file(&key_path)?;

        let (mut spec, _staging) = super::super::tests::fixture();
        spec.exit.mode = vprouter_core::config::ExitMode::Mullvad;
        spec.exit.state_dir = state.clone();
        spec.allocation.exits[0] = spec.exit.clone();
        let bundle = ReviewedBundle::current()?;
        let exit_id = spec.exit.exit_id.clone();

        let (server, client) = net::socketpair(
            net::AddressFamily::UNIX,
            net::SocketType::STREAM,
            net::SocketFlags::CLOEXEC | net::SocketFlags::NONBLOCK,
            None,
        )
        .map_err(|_| Error::DescriptorPolicy)?;
        // Every descriptor the guard holds must be registered before the role
        // spawner's `inventory::verify()` runs. The key is registered on its own,
        // because `start` consumes and closes it: its registration has to be
        // dropped the moment `start` returns, or the inventory would still claim
        // an fd number that is free again (and a later `Registration` for that
        // same number, or a later `verify()`, would be refused).
        let _registered = super::super::inventory::Registration::owned(&[
            server.as_fd(),
            client.as_fd(),
            image_fd.as_fd(),
        ])?;
        let key_registration = super::super::inventory::Registration::owned(&[key.as_fd()])?;

        let mut api = SyntheticLocalApi {
            socket: server,
            buffer: Vec::new(),
            step: 0,
            key_seen: 0,
        };
        let pending = PendingEnrollment::start(
            key,
            &exit_id,
            EnrollmentContext {
                spec: &spec,
                bundle: &bundle,
                binding: BindingTemplate::new(binding(&spec, "placeholder-never-persisted")),
                custody: KeyCustody::Configured(key_path.clone()),
                placement: Placement::Isolated,
                localapi: client.as_fd(),
                image: image_fd.as_fd(),
                image_sha256: &image_sha256,
                image_bytes,
                seconds: SECONDS,
            },
        );
        drop(key_registration);
        let mut pending = pending?;
        let pid = pending.pid()?;
        if await_exec(pid).is_err() {
            // Surface the role's own failure (it has no diagnostic channel, only
            // an exit status) instead of the bare wait timeout.
            pending.poll()?;
            return Err(Error::ConfinementPolicy);
        }
        scan_role(pid)?;
        let deadline = vprouter_core::health::boot_seconds() + SECONDS;
        let preserved = loop {
            if vprouter_core::health::boot_seconds() > deadline {
                pending.cancel(Error::Deadline);
                return Err(Error::Deadline);
            }
            api.pump()?;
            if let Some(preserved) = pending.poll()? {
                break preserved;
            }
            scan_role(pid)?;
            let timeout = rustix::event::Timespec {
                tv_sec: 0,
                tv_nsec: 25_000_000,
            };
            let mut fds = [rustix::event::PollFd::new(
                &api.socket,
                rustix::event::PollFlags::IN,
            )];
            let _ = rustix::event::poll(&mut fds, Some(&timeout));
        };

        // The role asked for everything it was supposed to, and the key crossed
        // exactly one request: the start call.
        if !api.finished() || api.key_seen != 1 {
            eprintln!(
                "enrollment_lab: step={} key_seen={}",
                api.step, api.key_seen
            );
            return Err(Error::OwnershipMismatch);
        }
        // The report carried only public identity, and the guard, not the
        // daemon, decided what was persisted.
        if preserved.binding().node_id != NODE
            || preserved.value().ips != vec!["100.64.0.7".parse::<std::net::IpAddr>().unwrap()]
            || preserved.value().peers.len() != 1
            || !preserved.key_removed()
        {
            return Err(Error::OwnershipMismatch);
        }
        // The key no longer exists, so nothing can enroll a second identity.
        if key_path.exists() {
            eprintln!("enrollment_lab: key file survived enrollment");
            return Err(Error::OwnershipMismatch);
        }
        let document = state.join("enrollment.json");
        let stat = fs::stat(&document).map_err(|_| Error::UnsafeInput)?;
        if stat.st_mode & 0o7777 != 0o600 || stat.st_uid != 0 || stat.st_nlink != 1 {
            return Err(Error::UnsafeInput);
        }
        let bytes = io(std::fs::read(&document))?;
        let text = String::from_utf8_lossy(&bytes);
        if text.contains(KEY) || text.contains("tskey") || text.contains("AuthKey") {
            eprintln!("enrollment_lab: document contains key material");
            return Err(Error::ConfinementPolicy);
        }
        if fs::stat(state.join(".enrollment.json.pending")).is_ok() {
            return Err(Error::UnsafeInput);
        }
        let expected = binding(&spec, NODE);

        // ---- restart: the identity survives with no key in existence --------
        let restarted = PreservedEnrollment::load(&spec, &bundle, &expected)?;
        if restarted.value().binding != expected || !restarted.key_removed() {
            return Err(Error::OwnershipMismatch);
        }
        // A restart of a DIFFERENT generation, container or exit is refused by
        // the same document.
        let mut moved = spec.clone();
        moved.generation += 1;
        if PreservedEnrollment::load(&moved, &bundle, &binding(&moved, NODE)).is_ok() {
            return Err(Error::OwnershipMismatch);
        }
        let mut renamed = spec.clone();
        renamed.container_id = "b".repeat(64);
        if PreservedEnrollment::load(&renamed, &bundle, &expected).is_ok() {
            return Err(Error::OwnershipMismatch);
        }
        if PreservedEnrollment::load(&spec, &bundle, &binding(&spec, "nFOREIGN")).is_ok() {
            return Err(Error::OwnershipMismatch);
        }
        // A second enrollment attempt is refused now that an identity exists,
        // before any key reaches any child.
        let second = key_file(&key_path)?;
        let second_registration = super::super::inventory::Registration::owned(&[second.as_fd()])?;
        let refused = PendingEnrollment::start(
            second,
            &exit_id,
            EnrollmentContext {
                spec: &spec,
                bundle: &bundle,
                binding: BindingTemplate::new(binding(&spec, "placeholder-never-persisted")),
                custody: KeyCustody::Retained,
                placement: Placement::Isolated,
                localapi: client.as_fd(),
                image: image_fd.as_fd(),
                image_sha256: &image_sha256,
                image_bytes,
                seconds: SECONDS,
            },
        );
        drop(second_registration);
        if refused.is_ok() {
            return Err(Error::OwnershipMismatch);
        }
        let _ = fs::unlinkat(
            fs::open(
                &root,
                OFlags::DIRECTORY | OFlags::RDONLY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| Error::UnsafeInput)?,
            "auth.key",
            AtFlags::empty(),
        );
        // The guard never read a secret, start to finish.
        if !vprouter_core::secret_boundary::pristine() {
            eprintln!("enrollment_lab: guard ingressed a secret");
            return Err(Error::OwnershipMismatch);
        }
        println!("enrollment_lab: ok (node={NODE}, one key request, key deleted, restart clean)");
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&root);
    outcome
}
