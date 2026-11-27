//! `vprouter-owner run|finish|check` (P55 §3, WP-H).
//!
//! One single-threaded, pristine owner process per deployment. It never
//! parses a profile, never calls `vprouter_linux::load_configuration`, never
//! reads key material, and never starts a tokio runtime. Every fork is gated
//! on `Threads == 1` and `secret_boundary::pristine()`.
//!
//! Layout (see `docs/rust-v2/owner-runtime.md`):
//! - [`argv`]: strict argv grammar (this file);
//! - [`dir`]: `/run/vprouter-v2/<digest>/` and its atomic writers;
//! - [`status`]: the WP-I `StatusDocument` builder and reason mapping;
//! - [`reconcile`]: the pure journal × boot × scope × container table;
//! - [`watchdog`]: watchdog gating and the runit feed;
//! - [`admission`]: the confined host-admission child;
//! - [`control`]: the `control.sock` server and the WP-G enrollment seam;
//! - [`guard`]: the forked product guard slot, enroll forwarding, guard stop;
//! - [`stop`]: the TERM stop sequence and its typed report;
//! - [`quarantine`]: the confined host-quarantine install/verify child;
//! - [`replay`]: read-only journal replay into [`reconcile`];
//! - [`staging`]: the owner-staged `LaunchSpec` pair under the allocation lock;
//! - [`manager`]: run/finish/check entry points over WP-A supervision.
pub(crate) mod admission;
pub(crate) mod argv;
pub(crate) mod child;
pub(crate) mod container;
pub(crate) mod control;
pub(crate) mod dir;
pub(crate) mod guard;
pub(crate) mod manager;
pub(crate) mod quarantine;
pub(crate) mod reconcile;
pub(crate) mod replay;
pub(crate) mod staging;
pub(crate) mod status;
pub(crate) mod stop;
pub(crate) mod watchdog;

#[cfg(test)]
pub mod lab;

/// A producer this runtime needs exists only as lab/test code today. The
/// owner turns it into a typed `BLOCKED` reason: never a crash, never READY.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Unavailable(pub(crate) Seam);

/// Every seam the product runtime cannot drive yet, by name. The stop report,
/// the status reason mapping and the NOT_TESTED list are all keyed on this.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Seam {
    /// Host-scope quarantine install + readback (start step 5). Wired: the
    /// allocation is committed, then [`quarantine`] installs and reads back
    /// `Policy::host_quarantine`. This is the typed reason when the records
    /// directory is absent/unsafe or the readback is not `Matching`.
    HostQuarantine,
    /// Durable journal replay into [`reconcile`] (step 6). Wired:
    /// [`replay`] reads `<exit.state_dir>/records` read-only; this is the
    /// typed reason only when step 5 never produced a committed record.
    JournalReplay,
    /// `PendingOwner::fork_product` + three expiry executors (step 7). The
    /// owner side (`launch_spec`, `finish_terminal`, D3) is wired; the
    /// `GuardInputs` need a `GuardTransport`, which has no product producer.
    GuardExecutors,
    /// Step 6b refusal: image pin, create/start, or the post-start inspect/stage failed.
    Lifecycle,
    /// The absolute readiness deadline (`manager::Deadline`, review finding
    /// 4): the next start step's success-path worst case plus every later
    /// one's no longer fits before it, or READY would be sent after it.
    ReadinessDeadline,
    /// Activation pending: attested and READY sent (step 8), the guard
    /// (D11) has not reported its activation yet. Its progress replaces it.
    Activation,
    /// WP-G: enrollment role consuming the auth-key descriptor.
    Enrollment,
    /// LocalAPI withdraw on stop.
    LocalApiWithdraw,
    /// Three-scope Offline + readback.
    ScopesOffline,
    /// Status monitor stop.
    Monitor,
    /// `Executors::finish_terminal`.
    Executors,
    /// tailscaled stop inside the gateway.
    Tailscaled,
    /// Gateway container stop.
    Container,
    /// Journal terminal record.
    JournalTerminal,
    /// runit supervision not proven. `check`/`finish` now call WP-A's
    /// `supervision::runit` verifiers; this remains the typed reason when the
    /// supervised stamp cannot be produced or read.
    RunitVerifier,
    /// `finish`: host quarantine is read back (never removed); the veth and
    /// journal readers do not exist, so the stop state stays unproven.
    StopVerifier,
}

/// The only two process-wide preconditions for any owner step and any fork.
pub(crate) fn pristine_single_threaded() -> super::Result<()> {
    super::process::single_threaded()?;
    if !vprouter_core::secret_boundary::pristine() {
        return Err(super::Error::ConfinementPolicy);
    }
    Ok(())
}

/// Binary entry (`src/run_main.rs`). Returns the process exit code.
pub(crate) fn main(args: &[std::ffi::OsString]) -> i32 {
    let parsed = match argv::parse(args) {
        Ok(parsed) => parsed,
        Err(refusal) => {
            eprintln!("vprouter-owner: refused: {}", refusal.code());
            return 2;
        }
    };
    if pristine_single_threaded().is_err() {
        eprintln!("vprouter-owner: refused: not_single_threaded_or_not_pristine");
        return 2;
    }
    match parsed.command.clone() {
        argv::Command::Run => manager::run(&parsed),
        argv::Command::Check => manager::check(&parsed),
        argv::Command::Finish(exit) => manager::finish(&parsed, exit),
    }
}
