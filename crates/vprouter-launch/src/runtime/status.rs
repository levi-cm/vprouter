//! The WP-I `StatusDocument` the owner publishes, and the typed mapping from
//! every owner condition onto the frozen `StatusReason` set.
//!
//! Rules this module enforces (on top of `StatusDocument::validate`):
//! - `supervised` is true only once [`Condition::Supervised`] or later was
//!   reached, i.e. after `SupervisedContained::attest` succeeded. A BLOCKED
//!   owner that never read back quarantine is `supervised: false`.
//! - every per-exit observation is `not_tested`: the owner has no producer
//!   for them yet, and a field is never claimed without a readback.
//! - the document lifetime is [`LIFETIME`] (the 90 s watchdog period), so a
//!   wedged owner's last document expires before any manager would act.
use super::{Seam, Unavailable};
use vprouter_core::{
    config::{Configuration, ExitMode},
    status_document::{ExitStatus, ManagerName, Phase, SCHEMA, StatusDocument, StatusReason},
};

/// Document lifetime: the watchdog period. Refreshed every `FEED_INTERVAL`.
pub(crate) const LIFETIME: f64 = 90.;

/// What the owner currently knows about itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Condition {
    /// Before admission/quarantine; never supervised.
    Starting,
    /// Admission or a later start step refused; quarantine not read back.
    Blocked(Blocked),
    /// `SupervisedContained` was attested (quarantine read back) but the
    /// lifecycle is not live yet; `reason` says why.
    Supervised(Option<Blocked>),
    /// TERM received; the stop sequence is running.
    Stopping,
    /// A verifier (`finish`) could not prove the stop state.
    Failed(StatusReason),
}

/// Every typed reason the owner can block on. Mapped onto the frozen WP-I
/// `StatusReason` set by [`Blocked::reason`]; nothing is invented.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Blocked {
    Host(vprouter_linux::platform::Refusal),
    /// The admission child died, timed out or reported garbage.
    AdmissionUnknown,
    Ambiguous,
    Seam(Seam),
    ImagePin,
    /// The guard reported `GuardProgress::Blocked`; always a producer-side
    /// code (see [`guard_condition`]).
    Guard(StatusReason),
}
impl Blocked {
    pub(crate) fn reason(self) -> StatusReason {
        use vprouter_linux::platform::Refusal as Host;
        match self {
            Self::Host(Host::HostFirewallLegacyUnsupported) => {
                StatusReason::HostFirewallLegacyUnsupported
            }
            Self::Host(Host::HostIpv4ForwardingDisabled) => {
                StatusReason::HostIpv4ForwardingDisabled
            }
            // No dedicated frozen code: docker-nftables, unknown firewall and
            // unreadable forwarding all mean "this platform is not admitted".
            Self::Host(_) | Self::AdmissionUnknown => StatusReason::UnsupportedPlatform,
            Self::Ambiguous => StatusReason::AmbiguousResources,
            Self::ImagePin => StatusReason::ImagePinMismatch,
            Self::Guard(reason) => reason,
            Self::Seam(seam) => match seam {
                Seam::Activation => StatusReason::ActivationPending,
                Seam::Enrollment => StatusReason::EnrollmentRequired,
                Seam::RunitVerifier => StatusReason::SupervisionUnverified,
                Seam::StopVerifier
                | Seam::LocalApiWithdraw
                | Seam::ScopesOffline
                | Seam::Monitor
                | Seam::Executors
                | Seam::Tailscaled
                | Seam::Container
                | Seam::JournalTerminal => StatusReason::StopQuarantineUnverified,
                Seam::HostQuarantine
                | Seam::JournalReplay
                | Seam::GuardExecutors
                | Seam::Lifecycle
                | Seam::ReadinessDeadline => StatusReason::GuardUnavailable,
            },
        }
    }
}
impl Unavailable {
    pub(crate) fn blocked(self) -> Blocked {
        Blocked::Seam(self.0)
    }
}

/// Fold the guard's latest `GuardProgress` into the owner condition.
///
/// `attested` is whether `SupervisedContained` was attested in this
/// invocation (quarantine read back, executors armed). Before that the guard's
/// progress can never make the owner supervised.
///
/// - `Running{Stopping}`: the guard is tearing down → `Stopping`.
/// - `Running{_}`: the lifecycle is advancing → `Supervised(None)`
///   (never READY: the owner has no exit observation producer).
/// - `Blocked{reason}`: the guard waits (e.g. `enrollment_required`); the
///   service stays supervised with that typed reason. A reader-side or
///   `stopping` code from the guard is not a producer statement and is
///   narrowed to `guard_unavailable`.
/// - `Failed{_}`: P55 §2.4 guard death; the owner terminates → `Failed`.
pub(crate) fn guard_condition(
    progress: super::super::guard_link::GuardProgress,
    attested: bool,
) -> Condition {
    use super::super::guard_link::{GuardProgress, GuardStep};
    match progress {
        GuardProgress::Failed { .. } => Condition::Failed(StatusReason::GuardUnavailable),
        GuardProgress::Running {
            step: GuardStep::Stopping,
        } => Condition::Stopping,
        GuardProgress::Running { .. } if attested => Condition::Supervised(None),
        GuardProgress::Running { .. } => Condition::Starting,
        GuardProgress::Blocked { reason, .. } => {
            let blocked = Blocked::Guard(guard_reason(reason));
            if attested {
                Condition::Supervised(Some(blocked))
            } else {
                Condition::Blocked(blocked)
            }
        }
    }
}
/// Only producer-side, non-terminal codes may come from the guard.
fn guard_reason(reason: StatusReason) -> StatusReason {
    use StatusReason::*;
    match reason {
        EnrollmentRequired
        | AmbiguousResources
        | StopQuarantineUnverified
        | HostFirewallLegacyUnsupported
        | HostIpv4ForwardingDisabled
        | UnsupportedPlatform
        | SupervisionUnverified
        | ActivationPending
        | GuardUnavailable
        | ProviderUnverified
        | HandshakeIncomplete
        | PolicyUnapproved
        | ImagePinMismatch => reason,
        ExitDisabled
        | Stopping
        | OwnerNotRunning
        | StatusUnavailable
        | StatusMalformed
        | StatusStale
        | StatusBootMismatch
        | StatusForeignDeployment
        | ControlUnavailable
        | ControlRefused => GuardUnavailable,
    }
}

/// The public, secret-free rows: id, derived display name, mode, enabled.
pub(crate) fn exit_rows(config: &Configuration) -> Vec<ExitStatus> {
    use vprouter_core::config::Mode;
    let base: Vec<String> = config
        .exits
        .iter()
        .map(|exit| match &exit.mode {
            Mode::Mullvad {
                expected_server, ..
            } => format!("mullvad-{}-exit-{}", config.site, expected_server),
            Mode::Direct {} => format!("unsafe-direct-host-ip-{}-exit", config.site),
        })
        .collect();
    // Mirrors `validate_structure`: a duplicated base name gets `-<id>`.
    config
        .exits
        .iter()
        .zip(&base)
        .map(|(exit, name)| {
            let display = if base.iter().filter(|n| *n == name).count() > 1 {
                format!("{name}-{}", exit.id)
            } else {
                name.clone()
            };
            ExitStatus::unknown(
                exit.id.clone(),
                Some(display),
                exit.mode.kind(),
                exit.enabled,
            )
        })
        .collect()
}

/// Identity the document is bound to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Identity {
    pub(crate) deployment: String,
    pub(crate) invocation: String,
    pub(crate) boot_id: String,
    pub(crate) manager: ManagerName,
}

/// Clocks are passed in so documents are reproducible in tests.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Clock {
    pub(crate) realtime: f64,
    pub(crate) boottime: f64,
}
impl Clock {
    pub(crate) fn now() -> Self {
        let real = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.);
        Self {
            realtime: real,
            boottime: vprouter_core::health::boot_seconds(),
        }
    }
}

pub(crate) fn document(
    identity: &Identity,
    rows: &[ExitStatus],
    condition: Condition,
    clock: Clock,
) -> super::super::Result<StatusDocument> {
    let (phase, reason, supervised) = match condition {
        Condition::Starting => (Phase::Starting, None, false),
        Condition::Blocked(b) => (Phase::Blocked, Some(b.reason()), false),
        Condition::Supervised(None) => (Phase::Supervised, None, true),
        Condition::Supervised(Some(b)) => (Phase::Blocked, Some(b.reason()), true),
        Condition::Stopping => (Phase::Stopping, Some(StatusReason::Stopping), false),
        Condition::Failed(reason) => (Phase::Failed, Some(reason), false),
    };
    let exits = rows
        .iter()
        .cloned()
        .map(|row| match reason {
            // A disabled exit says so; an enabled one carries the deployment
            // reason. Neither ever claims an observation.
            _ if !row.enabled => row.into_untested(StatusReason::ExitDisabled),
            Some(reason) => row.into_untested(reason),
            None => row,
        })
        .collect();
    let document = StatusDocument {
        schema: SCHEMA,
        deployment: identity.deployment.clone(),
        invocation: identity.invocation.clone(),
        boot_id: identity.boot_id.clone(),
        manager: identity.manager,
        written_at: clock.realtime,
        expires_at: clock.realtime + LIFETIME,
        boot_seconds: clock.boottime,
        phase,
        reason,
        supervised,
        exits,
    };
    document
        .validate()
        .map_err(|_| super::super::Error::InvalidSpec)?;
    Ok(document)
}

/// Read `/proc/sys/kernel/random/boot_id` (36-char uuid).
pub(crate) fn boot_id() -> super::super::Result<String> {
    let text = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map_err(|_| super::super::Error::UnsupportedPlatform)?;
    let value = text.trim_end_matches('\n');
    if value.len() != 36 {
        return Err(super::super::Error::UnsupportedPlatform);
    }
    Ok(value.into())
}

pub(crate) fn mode_is_direct(mode: ExitMode) -> bool {
    mode == ExitMode::Direct
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use vprouter_core::status_document::Field;

    pub(crate) fn config() -> Configuration {
        let cfg = serde_json::json!({
            "schema_version": 2,
            "deployment_id": "lab",
            "site": "ams",
            "gateway_image": format!("ghcr.io/x/y@sha256:{}", "a".repeat(64)),
            "exits": [
                {"id":"a","enabled":true,"state_dir":"/var/lib/v/a","enrollment_key_file":null,
                 "mode":{"kind":"mullvad","profile":"/etc/v/a.conf","expected_server":"nl-ams-wg-001"}},
                {"id":"b","enabled":false,"state_dir":"/var/lib/v/b","enrollment_key_file":null,
                 "mode":{"kind":"mullvad","profile":"/etc/v/b.conf","expected_server":"nl-ams-wg-001"}},
                {"id":"c","enabled":true,"state_dir":"/var/lib/v/c","enrollment_key_file":null,
                 "mode":{"kind":"direct"}}
            ],
            "dependency_adapters": [],
            "client_policies": []
        });
        serde_json::from_value(cfg).unwrap()
    }
    pub(crate) fn identity() -> Identity {
        Identity {
            deployment: super::super::dir::tests::D.into(),
            invocation: "0123456789abcdef0123456789abcdef".into(),
            boot_id: "01234567-89ab-cdef-0123-456789abcdef".into(),
            manager: ManagerName::Runit,
        }
    }
    pub(crate) const CLOCK: Clock = Clock {
        realtime: 1_800_000_000.,
        boottime: 1000.,
    };

    #[test]
    fn rows_mirror_validated_hostnames() {
        let cfg = config();
        let structured = cfg.clone().validate_structure().unwrap();
        let rows = exit_rows(&cfg);
        let names: Vec<_> = rows
            .iter()
            .map(|r| r.display_name.as_deref().unwrap())
            .collect();
        assert_eq!(
            names,
            [
                "mullvad-ams-exit-nl-ams-wg-001-a",
                "mullvad-ams-exit-nl-ams-wg-001-b",
                "unsafe-direct-host-ip-ams-exit"
            ]
        );
        assert_eq!(structured.configuration().exits.len(), rows.len());
        assert!(mode_is_direct(rows[2].mode));
    }

    #[test]
    fn every_condition_yields_a_valid_honest_document() {
        use vprouter_linux::platform::Refusal;
        let rows = exit_rows(&config());
        let conditions = [
            Condition::Starting,
            Condition::Blocked(Blocked::Host(Refusal::HostFirewallLegacyUnsupported)),
            Condition::Blocked(Blocked::Host(Refusal::HostIpv4ForwardingDisabled)),
            Condition::Blocked(Blocked::Host(Refusal::HostFirewallUnknown)),
            Condition::Blocked(Blocked::AdmissionUnknown),
            Condition::Blocked(Blocked::Ambiguous),
            Condition::Blocked(Blocked::Seam(Seam::HostQuarantine)),
            Condition::Supervised(Some(Blocked::Seam(Seam::Activation))),
            Condition::Supervised(None),
            Condition::Stopping,
            Condition::Failed(StatusReason::StopQuarantineUnverified),
        ];
        for condition in conditions {
            let doc = document(&identity(), &rows, condition, CLOCK).unwrap();
            let bytes = doc.encode().unwrap();
            assert_eq!(StatusDocument::decode(&bytes).unwrap(), doc);
            assert_ne!(doc.phase, Phase::Ready, "{condition:?}");
            // Supervision is claimed only after attestation.
            assert_eq!(
                doc.supervised,
                matches!(condition, Condition::Supervised(_)),
                "{condition:?}"
            );
            for exit in &doc.exits {
                assert!(exit.quarantine_installed.is_not_tested());
                assert!(exit.online.is_not_tested());
                assert_ne!(exit.phase, Phase::Ready);
                if !exit.enabled {
                    assert_eq!(exit.reason, Some(StatusReason::ExitDisabled));
                }
            }
            assert_eq!(doc.expires_at - doc.written_at, LIFETIME);
        }
        let blocked = document(
            &identity(),
            &rows,
            Condition::Blocked(Blocked::Host(Refusal::HostFirewallLegacyUnsupported)),
            CLOCK,
        )
        .unwrap();
        assert_eq!(
            blocked.reason,
            Some(StatusReason::HostFirewallLegacyUnsupported)
        );
        assert_eq!(blocked.phase, Phase::Blocked);
        let _: Field<bool> = Field::not_tested();
    }

    #[test]
    fn seam_reasons_use_only_frozen_codes() {
        use Seam::*;
        let expect = [
            (HostQuarantine, StatusReason::GuardUnavailable),
            (JournalReplay, StatusReason::GuardUnavailable),
            (GuardExecutors, StatusReason::GuardUnavailable),
            (Lifecycle, StatusReason::GuardUnavailable),
            (Activation, StatusReason::ActivationPending),
            (Enrollment, StatusReason::EnrollmentRequired),
            (RunitVerifier, StatusReason::SupervisionUnverified),
            (StopVerifier, StatusReason::StopQuarantineUnverified),
            (Container, StatusReason::StopQuarantineUnverified),
        ];
        for (seam, reason) in expect {
            assert_eq!(Blocked::Seam(seam).reason(), reason);
        }
    }

    #[test]
    fn guard_progress_maps_to_a_phase_and_a_typed_reason() {
        use super::super::super::guard_link::{GuardProgress, GuardStep};
        let rows = exit_rows(&config());
        let blocked = |reason| GuardProgress::Blocked {
            step: GuardStep::Operation,
            reason,
        };
        let cases = [
            (
                GuardProgress::Running {
                    step: GuardStep::Container,
                },
                true,
                Phase::Supervised,
                None,
                true,
            ),
            (
                GuardProgress::Running {
                    step: GuardStep::Container,
                },
                false,
                Phase::Starting,
                None,
                false,
            ),
            (
                GuardProgress::Running {
                    step: GuardStep::Stopping,
                },
                true,
                Phase::Stopping,
                Some(StatusReason::Stopping),
                false,
            ),
            // Enrollment wait: still a supervised (READY=1) service.
            (
                blocked(StatusReason::EnrollmentRequired),
                true,
                Phase::Blocked,
                Some(StatusReason::EnrollmentRequired),
                true,
            ),
            (
                blocked(StatusReason::EnrollmentRequired),
                false,
                Phase::Blocked,
                Some(StatusReason::EnrollmentRequired),
                false,
            ),
            // The WP-M stub.
            (
                GuardProgress::Blocked {
                    step: GuardStep::Container,
                    reason: StatusReason::GuardUnavailable,
                },
                true,
                Phase::Blocked,
                Some(StatusReason::GuardUnavailable),
                true,
            ),
            // A reader-side code is never re-published.
            (
                blocked(StatusReason::StatusStale),
                true,
                Phase::Blocked,
                Some(StatusReason::GuardUnavailable),
                true,
            ),
            (
                blocked(StatusReason::Stopping),
                true,
                Phase::Blocked,
                Some(StatusReason::GuardUnavailable),
                true,
            ),
            // Guard death.
            (
                GuardProgress::Failed {
                    step: GuardStep::Serving,
                },
                true,
                Phase::Failed,
                Some(StatusReason::GuardUnavailable),
                false,
            ),
        ];
        for (progress, attested, phase, reason, supervised) in cases {
            let condition = guard_condition(progress, attested);
            let doc = document(&identity(), &rows, condition, CLOCK).unwrap();
            assert_eq!(
                (doc.phase, doc.reason, doc.supervised),
                (phase, reason, supervised),
                "{progress:?} attested={attested}"
            );
        }
    }
}
