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

fn main() {
    if !std::env::args().any(|argument| argument == "--ignored") {
        println!(
            "ladder_lab: ignored (privileged; uid 0 inside a disposable \
             user+net namespace only, with --ignored)"
        );
        return;
    }
    if let Err(error) = ladder::operational_ladder_lab::run(&open_tun) {
        eprintln!("ladder_lab: FAILED: {error}");
        std::process::exit(1);
    }
}
