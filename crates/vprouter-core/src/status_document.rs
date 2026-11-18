//! The frozen `status.json` wire schema (WP-I).
//!
//! The owner/publisher writes one document per deployment to
//! `/run/vprouter-v2/<digest>/status.json`, mode 0644, inside a 0700 root-owned
//! directory. The CLI is the only reader in this workspace.
//!
//! The document is **public by construction**: there is no field for key
//! material, profile contents, a private state directory or any other operator
//! path. [`FIELD_NAMES`] is the complete, frozen set of JSON keys that may ever
//! appear, and `document_exposes_only_public_keys` enforces it.
//!
//! Every observational per-exit field is either `{"value":…,"verified_at_boot":…}`
//! or the literal string `"not_tested"` (IMPLEMENTATION.md:40-42). A document
//! that has expired, or that was written in another boot, is reported as
//! `not_tested` everywhere and never as READY: see [`assess`].
use crate::{
    config::{ExitMode, MAX_EXITS, label},
    reason::{Reason, Result, err},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::net::Ipv4Addr;

/// Wire schema version. A reader refuses any other value.
pub const SCHEMA: u32 = 1;
/// Upper bound on an encoded document, enforced by [`StatusDocument::decode`].
pub const MAX_BYTES: usize = 64 * 1024;
/// Longest lifetime a producer may claim for one document, in seconds. The
/// publisher refreshes far more often (the contract's 45 s heartbeat bound);
/// this is only the ceiling a reader will tolerate.
pub const MAX_LIFETIME_SECONDS: f64 = 300.;

/// Which service manager supervises the owner that wrote the document.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagerName {
    Systemd,
    Runit,
}

/// Lifecycle phase. `SUPERVISED` is the service-manager meaning of readiness
/// ("supervised and contained", P55 §3.4); `READY` is the exit meaning and is
/// strictly stronger. A reader never infers `READY` from supervision.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Phase {
    Starting,
    Supervised,
    Blocked,
    Recovering,
    Ready,
    Stopping,
    Failed,
}

/// Typed, snake_case refusal/explanation codes. No untrusted text is ever
/// carried by a reason, and no reason names a path.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatusReason {
    // Producer-side (owner/publisher) states.
    EnrollmentRequired,
    AmbiguousResources,
    StopQuarantineUnverified,
    HostFirewallLegacyUnsupported,
    HostIpv4ForwardingDisabled,
    UnsupportedPlatform,
    SupervisionUnverified,
    ActivationPending,
    GuardUnavailable,
    ProviderUnverified,
    HandshakeIncomplete,
    PolicyUnapproved,
    ImagePinMismatch,
    ExitDisabled,
    Stopping,
    // Reader-side states. These are never written to `status.json`; the CLI
    // mints them when it cannot obtain a usable document.
    OwnerNotRunning,
    StatusUnavailable,
    StatusMalformed,
    StatusStale,
    StatusBootMismatch,
    StatusForeignDeployment,
    ControlUnavailable,
    ControlRefused,
}

/// Exposure classification. A direct exit always reports `direct_exposed` and
/// is never described as protected (IMPLEMENTATION.md:41).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Exposure {
    DirectExposed,
    ProtectedUnverified,
    ProtectedVerified,
}

/// A value that a producer claims to have verified at `verified_at_boot`
/// seconds on the host CLOCK_BOOTTIME clock of the document's `boot_id`.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tested<T> {
    pub value: T,
    pub verified_at_boot: f64,
}

/// The literal `"not_tested"`. A separate type so that `Field` stays a closed
/// two-shape union with no third serialization.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotTested {
    NotTested,
}

/// Exactly `{"value":…,"verified_at_boot":…}` or `"not_tested"`. Anything else
/// fails to decode: there is no silent third state.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Field<T> {
    Tested(Tested<T>),
    Untested(NotTested),
}
impl<T> Field<T> {
    pub const fn not_tested() -> Self {
        Self::Untested(NotTested::NotTested)
    }
    pub const fn verified(value: T, verified_at_boot: f64) -> Self {
        Self::Tested(Tested {
            value,
            verified_at_boot,
        })
    }
    pub const fn tested(&self) -> Option<&T> {
        match self {
            Self::Tested(t) => Some(&t.value),
            Self::Untested(_) => None,
        }
    }
    pub const fn is_not_tested(&self) -> bool {
        matches!(self, Self::Untested(_))
    }
    fn verified_at_boot(&self) -> Option<f64> {
        match self {
            Self::Tested(t) => Some(t.verified_at_boot),
            Self::Untested(_) => None,
        }
    }
    /// Reject a timestamp that is absent, non-finite, negative or in the
    /// future relative to the producer's own boot clock reading.
    fn validate(&self, boot_seconds: f64) -> Result<()> {
        match self.verified_at_boot() {
            None => Ok(()),
            Some(at) if at.is_finite() && at >= 0. && at <= boot_seconds => Ok(()),
            Some(_) => Err(err(Reason::InvalidEvidence)),
        }
    }
}
impl<T> Default for Field<T> {
    fn default() -> Self {
        Self::not_tested()
    }
}

/// One exit's published observation. Public fields only: no state directory,
/// no profile path, no key identity.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExitStatus {
    pub exit_id: String,
    /// The derived display name (`mullvad-<site>-exit-<server>` or
    /// `unsafe-direct-host-ip-<site>-exit`), which is public by contract.
    ///
    /// A publisher always knows it. It is `None` only in a row the reader
    /// minted itself, because the public configuration does not currently
    /// expose the derived hostnames (see the WP-I report).
    pub display_name: Option<String>,
    pub mode: ExitMode,
    pub enabled: bool,
    pub exposure: Exposure,
    pub phase: Phase,
    pub reason: Option<StatusReason>,
    pub online: Field<bool>,
    pub server: Field<String>,
    pub egress_ipv4: Field<Ipv4Addr>,
    pub node_id: Field<String>,
    pub handshake_age_seconds: Field<f64>,
    pub dns_guard: Field<bool>,
    pub ipv6_blocked: Field<bool>,
    pub quarantine_installed: Field<bool>,
    pub enrolled: Field<bool>,
}
impl ExitStatus {
    /// An honest all-unknown row for one configured exit.
    pub fn unknown(
        exit_id: String,
        display_name: Option<String>,
        mode: ExitMode,
        enabled: bool,
    ) -> Self {
        Self {
            exit_id,
            display_name,
            mode,
            enabled,
            exposure: match mode {
                ExitMode::Direct => Exposure::DirectExposed,
                ExitMode::Mullvad => Exposure::ProtectedUnverified,
            },
            phase: Phase::Starting,
            reason: None,
            online: Field::not_tested(),
            server: Field::not_tested(),
            egress_ipv4: Field::not_tested(),
            node_id: Field::not_tested(),
            handshake_age_seconds: Field::not_tested(),
            dns_guard: Field::not_tested(),
            ipv6_blocked: Field::not_tested(),
            quarantine_installed: Field::not_tested(),
            enrolled: Field::not_tested(),
        }
    }
    /// Drop every observation: used for a stale or foreign-boot document, and
    /// whenever no owner answered. `READY` can never survive this.
    pub fn into_untested(mut self, reason: StatusReason) -> Self {
        self.phase = if self.enabled {
            Phase::Starting
        } else {
            Phase::Stopping
        };
        self.reason = Some(reason);
        if self.mode == ExitMode::Mullvad {
            self.exposure = Exposure::ProtectedUnverified;
        }
        self.online = Field::not_tested();
        self.server = Field::not_tested();
        self.egress_ipv4 = Field::not_tested();
        self.node_id = Field::not_tested();
        self.handshake_age_seconds = Field::not_tested();
        self.dns_guard = Field::not_tested();
        self.ipv6_blocked = Field::not_tested();
        self.quarantine_installed = Field::not_tested();
        self.enrolled = Field::not_tested();
        self
    }
    fn validate(&self, boot_seconds: f64) -> Result<()> {
        label(&self.exit_id, 32)?;
        if let Some(display_name) = &self.display_name {
            label(display_name, 63)?;
        }
        if (self.mode == ExitMode::Direct) != (self.exposure == Exposure::DirectExposed) {
            return Err(err(Reason::InvalidEvidence));
        }
        // READY requires an actual verified egress observation in this boot.
        if self.phase == Phase::Ready
            && (self.online.tested() != Some(&true)
                || self.egress_ipv4.is_not_tested()
                || self.reason.is_some())
        {
            return Err(err(Reason::InvalidEvidence));
        }
        if !self.enabled && self.phase == Phase::Ready {
            return Err(err(Reason::InvalidEvidence));
        }
        if let Some(server) = self.server.tested() {
            crate::config::server_name(server)?;
            if self.mode == ExitMode::Direct {
                return Err(err(Reason::InvalidEvidence));
            }
        }
        if let Some(node) = self.node_id.tested()
            && (node.is_empty()
                || node.len() > 128
                || !node
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')))
        {
            return Err(err(Reason::InvalidEvidence));
        }
        if self
            .handshake_age_seconds
            .tested()
            .is_some_and(|age| !age.is_finite() || *age < 0. || *age > 180.)
        {
            return Err(err(Reason::InvalidEvidence));
        }
        self.online.validate(boot_seconds)?;
        self.server.validate(boot_seconds)?;
        self.egress_ipv4.validate(boot_seconds)?;
        self.node_id.validate(boot_seconds)?;
        self.handshake_age_seconds.validate(boot_seconds)?;
        self.dns_guard.validate(boot_seconds)?;
        self.ipv6_blocked.validate(boot_seconds)?;
        self.quarantine_installed.validate(boot_seconds)?;
        self.enrolled.validate(boot_seconds)
    }
}

/// The complete published document. `deployment` is the owner digest (see
/// [`deployment_digest`]); `invocation` is the manager invocation id;
/// `written_at`/`expires_at` are CLOCK_REALTIME seconds, which are only
/// meaningful together with `boot_id`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusDocument {
    pub schema: u32,
    pub deployment: String,
    pub invocation: String,
    pub boot_id: String,
    pub manager: ManagerName,
    /// CLOCK_REALTIME seconds at publication.
    pub written_at: f64,
    /// CLOCK_REALTIME seconds after which a reader must treat the whole
    /// document as `not_tested`.
    pub expires_at: f64,
    /// The producer's CLOCK_BOOTTIME reading at publication. Every
    /// `verified_at_boot` must be at or before it.
    pub boot_seconds: f64,
    pub phase: Phase,
    pub reason: Option<StatusReason>,
    /// "supervised and contained" (P55 §3.4). Never implies exit readiness.
    pub supervised: bool,
    pub exits: Vec<ExitStatus>,
}
impl StatusDocument {
    /// Decode and fully validate operator-invisible producer bytes. A document
    /// never grants authority; this only establishes that the bytes are a
    /// well-formed document of this schema.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_BYTES {
            return Err(err(Reason::InvalidEvidence));
        }
        let document: Self =
            serde_json::from_slice(bytes).map_err(|_| err(Reason::InvalidSchema))?;
        document.validate()?;
        Ok(document)
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|_| err(Reason::InvalidSchema))?;
        if bytes.len() > MAX_BYTES {
            return Err(err(Reason::InvalidSchema));
        }
        Ok(bytes)
    }
    pub fn validate(&self) -> Result<()> {
        if self.schema != SCHEMA
            || !hex_digest(&self.deployment)
            || !hex_digest(&self.invocation)
            || !boot_id(&self.boot_id)
            || self.exits.is_empty()
            || self.exits.len() > MAX_EXITS
        {
            return Err(err(Reason::InvalidSchema));
        }
        if !self.written_at.is_finite()
            || !self.expires_at.is_finite()
            || !self.boot_seconds.is_finite()
            || self.written_at < 0.
            || self.boot_seconds < 0.
            || self.expires_at <= self.written_at
            || self.expires_at - self.written_at > MAX_LIFETIME_SECONDS
        {
            return Err(err(Reason::InvalidEvidence));
        }
        // READY at the deployment level requires supervision plus at least one
        // READY exit, and carries no reason.
        if self.phase == Phase::Ready
            && (!self.supervised
                || self.reason.is_some()
                || !self.exits.iter().any(|exit| exit.phase == Phase::Ready))
        {
            return Err(err(Reason::InvalidEvidence));
        }
        if matches!(self.phase, Phase::Starting | Phase::Failed) && self.supervised {
            return Err(err(Reason::InvalidEvidence));
        }
        let mut seen = std::collections::HashSet::new();
        for exit in &self.exits {
            if !seen.insert(exit.exit_id.as_str()) {
                return Err(err(Reason::DuplicateId));
            }
            exit.validate(self.boot_seconds)?;
        }
        Ok(())
    }
}

fn hex_digest(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}
fn boot_id(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, c)| {
            if [8, 13, 18, 23].contains(&i) {
                c == b'-'
            } else {
                c.is_ascii_digit() || (b'a'..=b'f').contains(&c)
            }
        })
}

/// The deployment-stable owner digest that names the owner unit, the runit
/// service directory, the runit cgroup subtree and `/run/vprouter-v2/<digest>`.
///
/// This derivation is the single source of truth: `supervision::Domains`
/// (WP-A) computes the same bytes, and `owner_digest_matches_supervision`
/// pins the exact preimage so a divergence is caught in CI.
pub fn deployment_digest(deployment_id: &str) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let hash =
        Sha256::digest(format!("vprouter-v2-deployment-owner-v1:{deployment_id}").as_bytes());
    let mut output = String::with_capacity(64);
    for byte in hash {
        output.push(DIGITS[(byte >> 4) as usize] as char);
        output.push(DIGITS[(byte & 15) as usize] as char);
    }
    output
}

/// Why a reader could not trust a document's observations.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Staleness {
    Expired,
    ForeignBoot,
    ForeignDeployment,
}
impl Staleness {
    pub const fn reason(self) -> StatusReason {
        match self {
            Self::Expired => StatusReason::StatusStale,
            Self::ForeignBoot => StatusReason::StatusBootMismatch,
            Self::ForeignDeployment => StatusReason::StatusForeignDeployment,
        }
    }
}

/// The reader's verdict. `phase` is `None` whenever the phase is unknown:
/// there is no document, or the document cannot be trusted. A `None` phase is
/// never reported as READY, and `ready` is false.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Assessment {
    pub ok: bool,
    pub ready: bool,
    pub fresh: bool,
    pub stale: Option<Staleness>,
    pub phase: Option<Phase>,
    pub supervised: bool,
    pub reason: Option<StatusReason>,
    pub manager: Option<ManagerName>,
    pub deployment: Option<String>,
    pub age_seconds: Option<f64>,
    pub exits: Vec<ExitStatus>,
    pub exit_code: u8,
}
impl Assessment {
    /// No usable document at all: an absent, unreadable or malformed file, or
    /// no owner. Every field stays unknown and the exit code is nonzero.
    pub fn absent(reason: StatusReason, exits: Vec<ExitStatus>) -> Self {
        Self {
            ok: false,
            ready: false,
            fresh: false,
            stale: None,
            phase: None,
            supervised: false,
            reason: Some(reason),
            manager: None,
            deployment: None,
            age_seconds: None,
            exits: exits
                .into_iter()
                .map(|exit| exit.into_untested(reason))
                .collect(),
            exit_code: 2,
        }
    }
}

/// The one pure judgement both the CLI and the tests use.
///
/// `now` is CLOCK_REALTIME seconds and `boot_id` is this boot's
/// `/proc/sys/kernel/random/boot_id`. A document that has expired, or that was
/// written in a different boot, or that belongs to another deployment, is
/// reported as `not_tested` everywhere and never as READY.
pub fn assess(document: &StatusDocument, now: f64, boot_id: &str, deployment: &str) -> Assessment {
    let stale = if document.deployment != deployment {
        Some(Staleness::ForeignDeployment)
    } else if document.boot_id != boot_id {
        Some(Staleness::ForeignBoot)
    } else if !now.is_finite() || now > document.expires_at || now < document.written_at {
        Some(Staleness::Expired)
    } else {
        None
    };
    if let Some(stale) = stale {
        let mut assessment = Assessment::absent(stale.reason(), document.exits.clone());
        assessment.stale = Some(stale);
        assessment.manager = Some(document.manager);
        assessment.deployment = Some(document.deployment.clone());
        return assessment;
    }
    let ready = document.phase == Phase::Ready;
    Assessment {
        ok: ready,
        ready,
        fresh: true,
        stale: None,
        phase: Some(document.phase),
        supervised: document.supervised,
        reason: document.reason,
        manager: Some(document.manager),
        deployment: Some(document.deployment.clone()),
        age_seconds: Some(now - document.written_at),
        exits: document.exits.clone(),
        exit_code: u8::from(!ready) * 2,
    }
}

/// Every JSON key this schema may ever emit, at any depth. The guard test
/// `document_exposes_only_public_keys` fails if a field is added without being
/// listed here, which is the point: a new key must be reviewed as public.
pub const FIELD_NAMES: &[&str] = &[
    "boot_id",
    "boot_seconds",
    "deployment",
    "display_name",
    "dns_guard",
    "egress_ipv4",
    "enabled",
    "enrolled",
    "exit_id",
    "exits",
    "expires_at",
    "exposure",
    "handshake_age_seconds",
    "invocation",
    "ipv6_blocked",
    "manager",
    "mode",
    "node_id",
    "online",
    "phase",
    "quarantine_installed",
    "reason",
    "schema",
    "server",
    "supervised",
    "value",
    "verified_at_boot",
    "written_at",
];

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) const BOOT: &str = "01234567-89ab-cdef-0123-456789abcdef";

    fn exit(id: &str, enabled: bool) -> ExitStatus {
        ExitStatus {
            exit_id: id.into(),
            display_name: Some("mullvad-debdev-exit-de-fra-wg-404".into()),
            mode: ExitMode::Mullvad,
            enabled,
            exposure: Exposure::ProtectedVerified,
            phase: Phase::Ready,
            reason: None,
            online: Field::verified(true, 900.),
            server: Field::verified("de-fra-wg-404".into(), 900.),
            egress_ipv4: Field::verified(Ipv4Addr::new(193, 32, 127, 70), 900.),
            node_id: Field::verified("n1AbC".into(), 900.),
            handshake_age_seconds: Field::verified(12.5, 900.),
            dns_guard: Field::verified(true, 900.),
            ipv6_blocked: Field::verified(true, 900.),
            quarantine_installed: Field::verified(true, 900.),
            enrolled: Field::verified(true, 900.),
        }
    }
    pub(crate) fn document() -> StatusDocument {
        StatusDocument {
            schema: SCHEMA,
            deployment: deployment_digest("debdev"),
            invocation: "a".repeat(32),
            boot_id: BOOT.into(),
            manager: ManagerName::Runit,
            written_at: 1_700_000_000.,
            expires_at: 1_700_000_045.,
            boot_seconds: 1000.,
            phase: Phase::Ready,
            reason: None,
            supervised: true,
            exits: vec![exit("primary", true)],
        }
    }

    #[test]
    fn round_trip_is_exact_and_bounded() {
        let document = document();
        let bytes = document.encode().unwrap();
        assert!(bytes.len() <= MAX_BYTES);
        assert_eq!(StatusDocument::decode(&bytes).unwrap(), document);
        assert!(StatusDocument::decode(&[b'{'; MAX_BYTES + 1]).is_err());
    }

    #[test]
    fn field_is_a_closed_two_shape_union() {
        assert_eq!(
            serde_json::to_string(&Field::verified(true, 7.5)).unwrap(),
            r#"{"value":true,"verified_at_boot":7.5}"#
        );
        assert_eq!(
            serde_json::to_string(&Field::<bool>::not_tested()).unwrap(),
            r#""not_tested""#
        );
        assert!(serde_json::from_str::<Field<bool>>(r#""not_tested""#).is_ok());
        for bad in [
            r#""verified""#,
            r#""NOT_TESTED""#,
            r#"{"value":true}"#,
            r#"{"verified_at_boot":1.0}"#,
            r#"{"value":true,"verified_at_boot":1.0,"extra":1}"#,
            r#"true"#,
            r#"null"#,
        ] {
            assert!(
                serde_json::from_str::<Field<bool>>(bad).is_err(),
                "accepted {bad}"
            );
        }
    }

    #[test]
    fn every_schema_refusal_is_enforced() {
        let base = document();
        type Mutation = (&'static str, Box<dyn Fn(&mut StatusDocument)>);
        let mutate: Vec<Mutation> = vec![
            ("schema", Box::new(|d| d.schema = 2)),
            ("deployment", Box::new(|d| d.deployment = "ZZ".into())),
            (
                "deployment_empty",
                Box::new(|d| d.deployment = String::new()),
            ),
            (
                "deployment_long",
                Box::new(|d| d.deployment = "a".repeat(65)),
            ),
            ("invocation", Box::new(|d| d.invocation = "x".into())),
            ("boot_id", Box::new(|d| d.boot_id = "short".into())),
            ("no_exits", Box::new(|d| d.exits.clear())),
            (
                "too_many_exits",
                Box::new(|d| {
                    d.exits = (0..=MAX_EXITS)
                        .map(|i| {
                            let mut e = d.exits[0].clone();
                            e.exit_id = format!("e{i}");
                            e
                        })
                        .collect();
                }),
            ),
            (
                "duplicate_exit",
                Box::new(|d| {
                    let first = d.exits[0].clone();
                    d.exits.push(first);
                }),
            ),
            ("written_at_nan", Box::new(|d| d.written_at = f64::NAN)),
            ("negative_written", Box::new(|d| d.written_at = -1.)),
            (
                "expiry_not_after",
                Box::new(|d| d.expires_at = d.written_at),
            ),
            (
                "expiry_too_far",
                Box::new(|d| d.expires_at = d.written_at + MAX_LIFETIME_SECONDS + 1.),
            ),
            ("unsupervised_ready", Box::new(|d| d.supervised = false)),
            (
                "ready_with_reason",
                Box::new(|d| d.reason = Some(StatusReason::GuardUnavailable)),
            ),
            (
                "ready_without_ready_exit",
                Box::new(|d| d.exits[0].phase = Phase::Blocked),
            ),
            (
                "supervised_while_starting",
                Box::new(|d| {
                    d.phase = Phase::Starting;
                    d.exits[0].phase = Phase::Starting;
                }),
            ),
            (
                "exit_id_label",
                Box::new(|d| d.exits[0].exit_id = "Primary".into()),
            ),
            (
                "display_name_label",
                Box::new(|d| d.exits[0].display_name = Some("-bad".into())),
            ),
            (
                "direct_reported_protected",
                Box::new(|d| d.exits[0].mode = ExitMode::Direct),
            ),
            (
                "ready_without_egress",
                Box::new(|d| d.exits[0].egress_ipv4 = Field::not_tested()),
            ),
            (
                "ready_offline",
                Box::new(|d| d.exits[0].online = Field::verified(false, 900.)),
            ),
            (
                "ready_with_exit_reason",
                Box::new(|d| d.exits[0].reason = Some(StatusReason::ProviderUnverified)),
            ),
            ("disabled_ready", Box::new(|d| d.exits[0].enabled = false)),
            (
                "bad_server_name",
                Box::new(|d| d.exits[0].server = Field::verified("not-a-server".into(), 900.)),
            ),
            (
                "future_verification",
                Box::new(|d| d.exits[0].dns_guard = Field::verified(true, d.boot_seconds + 1.)),
            ),
            (
                "negative_verification",
                Box::new(|d| d.exits[0].ipv6_blocked = Field::verified(true, -1.)),
            ),
            (
                "handshake_over_bound",
                Box::new(|d| d.exits[0].handshake_age_seconds = Field::verified(181., 900.)),
            ),
            (
                "node_id_charset",
                Box::new(|d| d.exits[0].node_id = Field::verified("bad id".into(), 900.)),
            ),
        ];
        for (name, apply) in mutate {
            let mut document = base.clone();
            apply(&mut document);
            assert!(document.validate().is_err(), "accepted {name}");
            assert!(document.encode().is_err(), "encoded {name}");
        }
        assert!(base.validate().is_ok());
    }

    #[test]
    fn unknown_fields_and_wrong_case_are_refused() {
        let mut value = serde_json::to_value(document()).unwrap();
        value["unexpected"] = serde_json::json!(1);
        assert!(
            StatusDocument::decode(&serde_json::to_vec(&value).unwrap()).is_err(),
            "unknown top-level field accepted"
        );
        let mut value = serde_json::to_value(document()).unwrap();
        value["exits"][0]["secret"] = serde_json::json!("x");
        assert!(StatusDocument::decode(&serde_json::to_vec(&value).unwrap()).is_err());
        let mut value = serde_json::to_value(document()).unwrap();
        value["phase"] = serde_json::json!("ready");
        assert!(StatusDocument::decode(&serde_json::to_vec(&value).unwrap()).is_err());
        let mut value = serde_json::to_value(document()).unwrap();
        value["manager"] = serde_json::json!("openrc");
        assert!(StatusDocument::decode(&serde_json::to_vec(&value).unwrap()).is_err());
    }

    #[test]
    fn stale_expired_or_foreign_boot_is_never_ready() {
        let document = document();
        let deployment = deployment_digest("debdev");
        let fresh = assess(&document, 1_700_000_010., BOOT, &deployment);
        assert!(fresh.ready && fresh.fresh && fresh.ok);
        assert_eq!(fresh.exit_code, 0);
        assert_eq!(fresh.phase, Some(Phase::Ready));
        assert_eq!(fresh.age_seconds, Some(10.));
        assert!(fresh.exits[0].online.tested() == Some(&true));

        for (name, now, boot, want) in [
            ("expired", 1_700_000_046., BOOT, Staleness::Expired),
            ("before_written", 1_600_000_000., BOOT, Staleness::Expired),
            (
                "foreign_boot",
                1_700_000_010.,
                "fedcba98-7654-3210-fedc-ba9876543210",
                Staleness::ForeignBoot,
            ),
        ] {
            let a = assess(&document, now, boot, &deployment);
            assert_eq!(a.stale, Some(want), "{name}");
            assert!(!a.ready && !a.ok && !a.fresh, "{name}");
            assert_eq!(a.phase, None, "{name}");
            assert_eq!(a.exit_code, 2, "{name}");
            assert_eq!(a.reason, Some(want.reason()), "{name}");
            assert!(!a.supervised, "{name}");
            let row = &a.exits[0];
            assert!(
                row.online.is_not_tested()
                    && row.server.is_not_tested()
                    && row.egress_ipv4.is_not_tested()
                    && row.node_id.is_not_tested()
                    && row.handshake_age_seconds.is_not_tested()
                    && row.dns_guard.is_not_tested()
                    && row.ipv6_blocked.is_not_tested()
                    && row.quarantine_installed.is_not_tested()
                    && row.enrolled.is_not_tested(),
                "{name} kept an observation"
            );
            assert_ne!(row.phase, Phase::Ready, "{name}");
            assert_eq!(row.exposure, Exposure::ProtectedUnverified, "{name}");
        }
        let foreign = assess(&document, 1_700_000_010., BOOT, &deployment_digest("other"));
        assert_eq!(foreign.stale, Some(Staleness::ForeignDeployment));
        assert_eq!(foreign.reason, Some(StatusReason::StatusForeignDeployment));
        assert_eq!(foreign.phase, None);
    }

    #[test]
    fn absence_is_reported_honestly() {
        let rows = vec![ExitStatus::unknown(
            "primary".into(),
            Some("mullvad-debdev-exit-de-fra-wg-404".into()),
            ExitMode::Mullvad,
            true,
        )];
        let a = Assessment::absent(StatusReason::OwnerNotRunning, rows);
        assert_eq!(a.phase, None);
        assert_eq!(a.exit_code, 2);
        assert!(!a.ok && !a.ready && !a.fresh && !a.supervised);
        assert_eq!(a.reason, Some(StatusReason::OwnerNotRunning));
        assert!(a.exits[0].online.is_not_tested());
        assert_eq!(a.exits[0].reason, Some(StatusReason::OwnerNotRunning));
    }

    #[test]
    fn direct_exit_is_always_reported_exposed() {
        let row = ExitStatus::unknown(
            "d".into(),
            Some("unsafe-direct-host-ip-s-exit".into()),
            ExitMode::Direct,
            true,
        );
        assert_eq!(row.exposure, Exposure::DirectExposed);
        assert_eq!(
            row.clone()
                .into_untested(StatusReason::OwnerNotRunning)
                .exposure,
            Exposure::DirectExposed
        );
        let mut document = document();
        document.phase = Phase::Blocked;
        document.exits = vec![row];
        document.exits[0].exposure = Exposure::ProtectedVerified;
        assert!(document.validate().is_err());
    }

    /// The document is public by construction: the only keys it may emit are
    /// the frozen allowlist, and no value may look like key material.
    #[test]
    fn document_exposes_only_public_keys() {
        let encoded = serde_json::to_string(&document()).unwrap();
        let value: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        let mut keys = std::collections::BTreeSet::new();
        let mut strings = Vec::new();
        fn walk(
            value: &serde_json::Value,
            keys: &mut std::collections::BTreeSet<String>,
            strings: &mut Vec<String>,
        ) {
            match value {
                serde_json::Value::Object(map) => {
                    for (key, child) in map {
                        keys.insert(key.clone());
                        walk(child, keys, strings);
                    }
                }
                serde_json::Value::Array(items) => {
                    for item in items {
                        walk(item, keys, strings);
                    }
                }
                serde_json::Value::String(text) => strings.push(text.clone()),
                _ => {}
            }
        }
        walk(&value, &mut keys, &mut strings);
        let allowed: std::collections::BTreeSet<String> =
            FIELD_NAMES.iter().map(|s| (*s).to_owned()).collect();
        assert_eq!(keys, allowed, "status.json key set changed");
        // No secret-shaped value and no path of any kind.
        for text in &strings {
            assert!(!text.contains('/'), "path-shaped value {text}");
            assert!(!text.contains('='), "base64-padded value {text}");
            assert!(!text.contains("BEGIN"), "pem-shaped value {text}");
            assert!(text.len() <= 64, "oversized value {text}");
            // Deliberately not "run"/"var"/"etc": those are substrings of
            // legitimate public values such as the manager name "runit", and
            // every path shape is already refused by the '/' assertion above.
            for forbidden in [
                "secret",
                "profile",
                "private",
                "preshared",
                "token",
                "auth_",
                "password",
                "_key",
                "key=",
            ] {
                assert!(
                    !text.to_ascii_lowercase().contains(forbidden),
                    "value {text} contains {forbidden}"
                );
            }
        }
        for forbidden in [
            "private_key",
            "preshared",
            "auth_key",
            "state_dir",
            "profile",
            "password",
            "/etc/",
            "/var/",
        ] {
            assert!(
                !encoded.contains(forbidden),
                "document mentions {forbidden}"
            );
        }
    }

    /// Pins the exact preimage shared with `supervision::Domains::owner_digest`
    /// (`crates/vprouter-launch/src/supervision.rs:424-429`).
    #[test]
    fn owner_digest_matches_supervision() {
        let expected = {
            use sha2::Digest as _;
            let hash = sha2::Sha256::digest(b"vprouter-v2-deployment-owner-v1:debdev".as_slice());
            hash.iter().map(|b| format!("{b:02x}")).collect::<String>()
        };
        assert_eq!(deployment_digest("debdev"), expected);
        assert_eq!(deployment_digest("debdev").len(), 64);
        assert_ne!(deployment_digest("debdev"), deployment_digest("other"));
    }
}
