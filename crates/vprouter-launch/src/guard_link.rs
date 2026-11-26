//! Owner ↔ guard lifecycle interface (wave 2.5, frozen by the integrator).
//!
//! P55 §2.2: the owner stays pristine and only supervises; the guard owns the
//! attachment chain, the activation continuation and the operational loop.
//! This module is the whole contract between the two halves:
//!
//! - the guard reports its lifecycle position with [`OwnerLink::report`]
//!   (latest wins; the owner maps it onto the status document);
//! - the owner hands the guard work with [`OwnerLink::next_request`]
//!   (today: an enrollment auth-key descriptor the owner never read, and stop).
//!
//! WP-L implements `OwnerLink for owner::GuardOwner` over the existing gate
//! channel and calls [`super::guard_lifecycle::run`] in the guard closure of
//! `PendingOwner::fork`. WP-M implements `guard_lifecycle::run` against this
//! trait only, so it is testable with a fake link. Changing anything here
//! needs the integrator.
use super::Result;
use std::os::fd::OwnedFd;
use vprouter_core::status_document::StatusReason;

/// Where the guard is. Each value names the step being worked on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum GuardStep {
    /// Confined docker_lifecycle create-or-start (`Origin::ExistingAdmitted`).
    Container,
    /// `spec::StagingProducer` writing the LaunchSpec + `vprouter_gateway_v1`.
    Staging,
    /// The bootstrap spine up to `BootstrappedOwner`.
    Bootstrap,
    /// `PendingActivation` A1–A6 to `ActivatedOwner`.
    Activation,
    /// `PendingOperation` O1–O5.
    Operation,
    /// `OperationalExit` serving (exit READY is decided by the publisher's
    /// verified fields, never by this value alone).
    Serving,
    /// Stop sequence in progress.
    Stopping,
}

/// One guard progress report.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", deny_unknown_fields)]
pub(crate) enum GuardProgress {
    /// Working on `step`; no verdict yet.
    Running { step: GuardStep },
    /// Fail-closed and retained at `step` with a typed producer-side reason
    /// (never a reader-side one). Quarantine stays installed.
    Blocked {
        step: GuardStep,
        reason: StatusReason,
    },
    /// `step` failed; the guard is terminalizing. The owner treats this like a
    /// guard death (P55 §2.4) and only starts a fresh lifecycle after its own
    /// host audit.
    Failed { step: GuardStep },
}

/// Work the owner hands to the guard.
#[derive(Debug)]
pub(crate) enum GuardRequest {
    /// `control.sock` `Enroll{exit}`: the descriptor was `verify_auth_key`ed by
    /// `fstat` only and never read by the owner. The guard passes it to
    /// `enrollment::initial::PendingEnrollment::start`, which consumes it.
    Enroll { exit: String, key: OwnedFd },
    /// Service stop (TERM latched in the owner): run the guard half of the
    /// P55 §2.4 stop sequence, report `Stopping`, then return.
    Stop,
}

/// The guard's view of its owner, beyond the existing `GuardOwner`
/// heartbeat/journal/host-audit clients.
pub(crate) trait OwnerLink {
    /// Send one progress report. Nonblocking and bounded; an error means the
    /// owner channel is gone and the guard must terminalize.
    fn report(&self, progress: GuardProgress) -> Result<()>;
    /// Take the next pending owner request, if any. Nonblocking.
    fn next_request(&self) -> Result<Option<GuardRequest>>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progress_wire_shape_is_tagged_snake_case() {
        let blocked = GuardProgress::Blocked {
            step: GuardStep::Operation,
            reason: StatusReason::EnrollmentRequired,
        };
        let text = serde_json::to_string(&blocked).unwrap();
        assert_eq!(
            text,
            r#"{"kind":"blocked","step":"operation","reason":"enrollment_required"}"#
        );
        assert_eq!(
            serde_json::from_str::<GuardProgress>(&text).unwrap(),
            blocked
        );
        assert!(
            serde_json::from_str::<GuardProgress>(
                r#"{"kind":"running","step":"container","extra":1}"#
            )
            .is_err()
        );
    }
}
