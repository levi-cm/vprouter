#![deny(unsafe_code)]
//! Single-threaded runner for the privileged WP-R `ladder_lab`.
//!
//! libtest runs every `#[test]` body on a spawned thread and the confined
//! observer children refuse to fork from a multi-threaded process, so this
//! target is `harness = false`.
//!
//! It also supplies the lab's one unsafe call, the `ioctl(TUNSETIFF)` that
//! creates the daemon's `tailscale0`: both `vprouter-network` and
//! `attachment.rs` are `forbid(unsafe_code)`, so the hook cannot live beside
//! the code that uses it.
//!
//! Privileged: run only inside a disposable user+net namespace that maps
//! in-namespace 0 to the invoking uid and allows setgroups (confined roles
//! drop supplementary groups, which `unshare -Ur`'s `deny` forbids):
//!   sudo unshare -Un --map-users=0:$(id -u):1 --map-groups=0:$(id -g):1 \
//!        --setgroups=allow -S 0 -G 0 <ladder_lab binary> --ignored < /dev/null
#[allow(dead_code, unused_imports)]
#[path = "../../lib.rs"]
mod ladder;

use std::os::fd::{AsRawFd, OwnedFd};

/// `IFF_TUN | IFF_NO_PI | IFF_VNET_HDR`: `vprouter_network`'s
/// `project::fixed_tun_info` admits exactly this flag set (type 1, PI 0,
/// vnet_hdr 1), and nothing here sets owner, group, persistence or
/// multi-queue, so the kernel reports precisely the five TUN NLAs it demands.
const TUN_FLAGS: u16 = 0x0001 | 0x1000 | 0x4000;
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;

/// Create `tailscale0` in the CURRENT network namespace and return the
/// descriptor that keeps it alive; dropping it removes the link.
///
/// `ip tuntap add` cannot make this link: a pinned daemon's TUN must report
/// `IFLA_TUN_PERSIST = 0`, so some process has to hold the descriptor. The
/// hook is called on a thread already joined into the chain's disposable DATA
/// namespace, so it needs no namespace authority of its own. It writes no
/// packet and reads nothing back: the link exists only so the confined public
/// observer can see a daemon-shaped DATA namespace.
#[allow(unsafe_code)]
fn open_tun() -> Result<OwnedFd, String> {
    /// The first two members of `struct ifreq`, with its union tail zeroed.
    #[repr(C)]
    struct Ifreq {
        name: [u8; 16],
        flags: u16,
        tail: [u8; 22],
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")
        .map_err(|e| format!("/dev/net/tun: {e}"))?;
    let mut request = Ifreq {
        name: [0; 16],
        flags: TUN_FLAGS,
        tail: [0; 22],
    };
    request.name[..10].copy_from_slice(b"tailscale0");
    // SAFETY: TUNSETIFF takes one `struct ifreq *`. `Ifreq` is that struct's
    // layout under `repr(C)` (the 16-byte name, then the flags member of its
    // union, then the union's remaining bytes, zeroed), the pointer is valid
    // and uniquely borrowed for the call, and nothing written back through it
    // is read here.
    let code = unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF, &raw mut request) };
    if code != 0 {
        return Err(format!("TUNSETIFF: {}", std::io::Error::last_os_error()));
    }
    Ok(file.into())
}

#[allow(unsafe_code)]
fn create_scope(
    plan: vprouter_network::Plan,
    policy: vprouter_netfilter::Policy,
    host: bool,
) -> Result<ladder::operational_ladder_lab::LabScope, String> {
    std::thread::spawn(move || {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: this freshly spawned thread changes only its own network
        // namespace. It exits before the lab forks and creates no host state.
        if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
            return Err(format!("new scope: {}", std::io::Error::last_os_error()));
        }
        let namespace = std::fs::metadata("/proc/thread-self/ns/net")
            .map_err(|error| format!("scope identity: {error}"))?;
        if host {
            for args in [
                &["add", "table", "ip", "filter"][..],
                &[
                    "add",
                    "chain",
                    "ip",
                    "filter",
                    "FORWARD",
                    "{ type filter hook forward priority 0; policy drop; }",
                ][..],
            ] {
                let output = std::process::Command::new("nft")
                    .args(args)
                    .output()
                    .map_err(|error| format!("scope nft: {error}"))?;
                if !output.status.success() {
                    return Err(format!(
                        "scope nft: {}",
                        String::from_utf8_lossy(&output.stderr)
                    ));
                }
            }
        }
        Ok(ladder::operational_ladder_lab::LabScope {
            identity: (namespace.dev(), namespace.ino()),
            owner: vprouter_netfilter::Actuator::open(policy.clone())
                .map_err(|error| format!("owner actuator: {error:?}"))?,
            guard: vprouter_netfilter::Actuator::open(policy)
                .map_err(|error| format!("guard actuator: {error:?}"))?,
            network: vprouter_network::NativeNetwork::open(plan)
                .map_err(|error| format!("guard network: {error:?}"))?,
        })
    })
    .join()
    .map_err(|_| "scope thread panicked".to_string())?
}

#[allow(unsafe_code)]
fn fork_guard(run: &mut dyn FnMut() -> Result<(), String>) -> Result<(), String> {
    use rustix::{
        event::{PollFd, PollFlags, Timespec, poll},
        process::{Pid, PidfdFlags, Signal, WaitOptions, pidfd_open, pidfd_send_signal, waitpid},
    };
    let tasks = std::fs::read_dir("/proc/self/task").map_err(|error| error.to_string())?;
    if tasks.count() != 1 {
        return Err("guard fork requires a single-threaded lab owner".into());
    }
    // SAFETY: all namespace builder threads have joined. The child uses its
    // selected descriptors and then exits without running inherited destructors.
    let raw = unsafe { libc::fork() };
    if raw < 0 {
        return Err(format!("guard fork: {}", std::io::Error::last_os_error()));
    }
    if raw == 0 {
        let result = run();
        if let Err(error) = &result {
            eprintln!("scope guard: {error}");
        }
        // SAFETY: exit this fork child only, preserving the lab owner's custody.
        unsafe { libc::_exit(i32::from(result.is_err())) }
    }
    let pid = Pid::from_raw(raw).ok_or("guard pid")?;
    let pidfd = pidfd_open(pid, PidfdFlags::NONBLOCK).map_err(|error| error.to_string())?;
    let mut fds = [PollFd::new(&pidfd, PollFlags::IN)];
    let timeout = Timespec {
        tv_sec: 15,
        tv_nsec: 0,
    };
    if poll(&mut fds, Some(&timeout)).map_err(|error| error.to_string())? == 0 {
        let _ = pidfd_send_signal(&pidfd, Signal::KILL);
        let _ = waitpid(Some(pid), WaitOptions::empty());
        return Err("lab guard exceeded its test window".into());
    }
    let (_, status) = waitpid(Some(pid), WaitOptions::empty())
        .map_err(|error| error.to_string())?
        .ok_or("guard status")?;
    if status.exit_status() != Some(0) {
        return Err(format!("lab guard exit: {status:?}"));
    }
    Ok(())
}

fn main() {
    if !std::env::args().any(|argument| argument == "--ignored") {
        println!(
            "ladder_lab: ignored (privileged; uid 0 inside a disposable \
             user+net namespace only, with --ignored)"
        );
        return;
    }
    if let Err(error) = ladder::operational_ladder_lab::run(&open_tun, create_scope, fork_guard) {
        eprintln!("ladder_lab: FAILED: {error}");
        std::process::exit(1);
    }
}
