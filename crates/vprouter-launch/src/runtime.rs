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
//! - [`lifecycle`]: the lifecycle driver and the WP-F activation seam;
//! - [`stop`]: the TERM stop sequence and its typed report;
//! - [`manager`]: run/finish/check entry points over WP-A supervision.
pub(crate) mod admission;
pub(crate) mod argv;
pub(crate) mod child;
pub(crate) mod control;
pub(crate) mod dir;
pub(crate) mod guard;
pub(crate) mod lifecycle;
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
    /// Host-scope quarantine install + readback. No product producer:
    /// `vprouter_netfilter::Policy::new` needs the gateway endpoint and WAN,
    /// which do not exist before the container (WP-L report request).
    HostQuarantine,
    /// Durable journal replay into [`reconcile`]. `owned::JournalServer` is
    /// only built per `PlannedAttempt`; no pre-container reader exists.
    JournalReplay,
    /// `PendingOwner::fork_product` + three expiry executors. Wired in
    /// `owner.rs`/[`guard`], but its `PlannedAttempt`, `JournalServer` and
    /// executor policies need a running container's `LaunchSpec`.
    GuardExecutors,
    /// docker_lifecycle create-or-start + `StagingProducer` + spine.
    Lifecycle,
    /// WP-F: `ActivatedOwner` consumer.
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
    /// systemd `finish`: host quarantine/veth/journal readers.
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
