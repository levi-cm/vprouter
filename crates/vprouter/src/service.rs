//! The public-only client paths: `status`, `probe` and `exit enroll`.
//!
//! Nothing reachable from here opens a Mullvad profile or any other protected
//! file. The configuration arrives from `vprouter_linux::load_public_
//! configuration` (structure only, no profile reads), the published document
//! is public by construction (`vprouter_core::status_document`), the control
//! protocol has no field that could carry key bytes, and an auth key is only
//! ever *opened* and passed by `SCM_RIGHTS` — never read. The in-process tests
//! assert `secret_boundary::pristine()` after each of the three operations.
//!
//! Every wait is bounded against CLOCK_BOOTTIME, so no command can hang on an
//! owner that is wedged or gone, and absence is always reported honestly: no
//! document and no answer mean phase unknown, every field `not_tested`, a
//! typed reason and a nonzero exit (IMPLEMENTATION.md:40-42, P55 §3.4).
use serde_json::{Value, json};
use std::{
    fmt::Write as _,
    os::fd::{AsFd, OwnedFd},
    path::{Path, PathBuf},
};
use vprouter_linux::{
    capabilities,
    status::{
        self, Assessment, Client, Field, PublicRoot, Refusal, Reply, Request, StatusReason,
        StructuredConfiguration, TrustedUid, assess, control_message, deployment_digest,
        open_auth_key, status_document,
    },
};

const SOURCE_STATUS: &str = "published_status";
const SOURCE_PROBE: &str = "control_probe";
const SOURCE_ENROLL: &str = "control_enroll";
const NOT_TESTED: &str = "not_tested";

/// Which published tree and uid the public-only paths trust, and how long a
/// control round trip may take.
///
/// [`Runtime::production`] is the only constructor a shipped binary contains:
/// the test constructor is `#[cfg(test)]`, so nothing reachable from argv, the
/// environment or a wire message can relocate the tree or lower the uid.
pub struct Runtime {
    root: PublicRoot,
    uid: TrustedUid,
    /// Test-only trusted base for auth-key resolution. `None` in production,
    /// where [`open_auth_key`] descends from `/` with `O_NOFOLLOW` on every
    /// component; no unprivileged test can own such a chain on a normal host
    /// (`/tmp` is 1777), so the tests descend from a fixture directory they
    /// created themselves instead.
    key_base: Option<PathBuf>,
    timeout: f64,
}

impl Runtime {
    pub fn production() -> Self {
        Self {
            root: PublicRoot::production(),
            uid: TrustedUid::ROOT,
            key_base: None,
            timeout: control_message::DEFAULT_TIMEOUT_SECONDS,
        }
    }
    #[cfg(test)]
    fn for_tests(directory: PathBuf, timeout: f64) -> Self {
        Self {
            root: PublicRoot::for_tests(directory.clone()),
            uid: TrustedUid::current_process_for_tests(),
            key_base: Some(directory),
            timeout,
        }
    }

    /// `vprouter status`: read `/run/vprouter-v2/<digest>/status.json` and
    /// judge it with the pure `assess`. Entirely passive — no socket, no
    /// sample, no write.
    pub fn status(&self, cfg: &StructuredConfiguration) -> Observation {
        Observation {
            source: SOURCE_STATUS,
            refusal: None,
            assessment: status::observe(cfg, &self.root),
        }
    }

    /// `vprouter probe`: exactly one bounded `control.sock` round trip asking
    /// for one fresh sample.
    ///
    /// The sample is judged exactly as a published document is, so a sample
    /// for another boot or another deployment is still never READY.
    pub fn probe(&self, cfg: &StructuredConfiguration) -> Observation {
        let digest = deployment_digest(&cfg.configuration().deployment_id);
        let unknown = |reason| Observation {
            source: SOURCE_PROBE,
            refusal: None,
            assessment: Assessment::absent(reason, status::configured_rows(cfg)),
        };
        let end = control_message::deadline(self.timeout);
        let Ok(client) = Client::connect(&self.root.control_path(&digest), end) else {
            return unknown(StatusReason::ControlUnavailable);
        };
        match client.round_trip(&Request::Probe, None, end) {
            Ok(Reply::Sample { document }) => match status::boot_id() {
                Some(boot) => Observation {
                    source: SOURCE_PROBE,
                    refusal: None,
                    assessment: assess(&document, status::realtime_seconds(), &boot, &digest),
                },
                // Without this boot's id nothing can be judged fresh.
                None => unknown(StatusReason::StatusBootMismatch),
            },
            Ok(Reply::Refused { reason }) => Observation {
                source: SOURCE_PROBE,
                refusal: Some(reason),
                assessment: Assessment::absent(
                    refusal_reason(reason),
                    status::configured_rows(cfg),
                ),
            },
            // A `Probe` is answered with exactly one `Sample`. Anything else
            // is a protocol violation, not an observation.
            Ok(_) => unknown(StatusReason::ControlRefused),
            Err(_) => unknown(StatusReason::ControlUnavailable),
        }
    }

    /// `vprouter exit enroll`: hand one exit's Tailscale auth key to the owner
    /// as a descriptor.
    ///
    /// The path may appear in argv; the contents may not appear anywhere. The
    /// file is validated by `fstat` alone ([`control_message::verify_auth_key`])
    /// and passed with `SCM_RIGHTS`, so this process never reads a key byte and
    /// stays `secret_boundary::pristine()`. A rejected path is reported as the
    /// bare typed refusal, never echoed.
    pub fn enroll(
        &self,
        cfg: &StructuredConfiguration,
        exit: &str,
        auth_key_file: &Path,
    ) -> Enrollment {
        let digest = deployment_digest(&cfg.configuration().deployment_id);
        // A local pre-check, so an obvious mistake never reaches the owner and
        // no descriptor is opened for it. The owner re-checks authoritatively.
        match cfg
            .configuration()
            .exits
            .iter()
            .find(|candidate| candidate.id == exit)
        {
            None => return Enrollment::refused(exit, Refusal::UnknownExit),
            Some(target) if !target.enabled => {
                return Enrollment::refused(exit, Refusal::ExitDisabled);
            }
            Some(_) => (),
        }
        let Ok(key) = self.open_key(auth_key_file) else {
            return Enrollment::refused(exit, Refusal::UnsafeAuthKey);
        };
        let end = control_message::deadline(self.timeout);
        let Ok(client) = Client::connect(&self.root.control_path(&digest), end) else {
            return Enrollment::blocked(exit, StatusReason::ControlUnavailable);
        };
        let request = Request::Enroll {
            exit: exit.to_owned(),
        };
        match client.round_trip(&request, Some(key.as_fd()), end) {
            // The echo must match: an acceptance for another exit is a
            // protocol violation, never a success.
            Ok(Reply::Accepted { exit: echoed }) if echoed == exit => Enrollment::accepted(exit),
            Ok(Reply::Refused { reason }) => Enrollment::refused(exit, reason),
            Ok(_) => Enrollment::blocked(exit, StatusReason::ControlRefused),
            Err(_) => Enrollment::blocked(exit, StatusReason::ControlUnavailable),
        }
    }

    /// Open the auth-key file without reading it. The error is deliberately
    /// opaque: the caller reports `unsafe_auth_key` and nothing about the path.
    fn open_key(&self, path: &Path) -> Result<OwnedFd, ()> {
        match &self.key_base {
            None => open_auth_key(path, self.uid).map_err(|_| ()),
            Some(base) => {
                let relative = path.strip_prefix(base).map_err(|_| ())?;
                let directory = std::fs::File::open(base).map_err(|_| ())?;
                control_message::open_auth_key_at(directory.as_fd(), relative, self.uid)
                    .map_err(|_| ())
            }
        }
    }
}

/// How the CLI reports an owner refusal it cannot interpret further. The typed
/// `Refusal` is reported alongside, so nothing is lost by this collapse.
fn refusal_reason(refusal: Refusal) -> StatusReason {
    match refusal {
        Refusal::ProbeUnavailable | Refusal::StatusUnavailable => StatusReason::StatusUnavailable,
        _ => StatusReason::ControlRefused,
    }
}

/// The operator-facing gloss for a typed refusal. The wire code stays the
/// machine-readable field; this is a fixed string chosen by the CLI, never
/// owner-supplied text, so nothing untrusted reaches the terminal. The match
/// is exhaustive on purpose: a new `Refusal` must not reach an operator as a
/// bare code.
fn refusal_detail(refusal: Refusal) -> &'static str {
    match refusal {
        Refusal::PeerNotRoot => "the owner saw a non-root peer; run this command as root",
        Refusal::UnsupportedProtocol => {
            "the owner speaks a different control protocol; CLI and owner are not the same release"
        }
        Refusal::MalformedRequest => {
            "the owner rejected the request frame; CLI and owner are not the same release"
        }
        Refusal::OversizeRequest => {
            "the request frame exceeded the owner's fixed size limit; CLI and owner are not the same release"
        }
        Refusal::MissingAuthKey => "no auth-key descriptor reached the owner",
        Refusal::UnexpectedDescriptor => "a descriptor was passed with a request that takes none",
        Refusal::UnsafeAuthKey => {
            "the auth-key file is not a root-owned 0600/0400 regular file; fix its owner and mode"
        }
        Refusal::UnknownExit => "no exit with that id is configured for this deployment",
        Refusal::ExitDisabled => "that exit is disabled in the configuration; enable it first",
        Refusal::EnrollmentInProgress => {
            "an enrollment for that exit is already running; wait for it to finish"
        }
        // P55 §3.4: the owner only enrolls from an activated custody state.
        Refusal::EnrollmentUnavailable => {
            "the owner cannot enroll right now: it is not in an activated custody state (check `vprouter status` for the phase), or this build has no enrollment seam"
        }
        Refusal::ProbeUnavailable => "the owner could not take a fresh sample",
        Refusal::StatusUnavailable => "the owner has no published status document yet",
        Refusal::Busy => "the owner is serving another request; retry",
        Refusal::Stopping => "the owner is shutting down",
        Refusal::Internal => "the owner faulted while handling the request; check its journal",
    }
}

/// The result of `status` or `probe`: a frozen reader verdict, plus the typed
/// refusal when the owner answered with one.
pub struct Observation {
    source: &'static str,
    refusal: Option<Refusal>,
    assessment: Assessment,
}
impl Observation {
    pub const fn code(&self) -> u8 {
        self.assessment.exit_code
    }
    pub fn json(&self) -> Value {
        let assessment = &self.assessment;
        json!({
            "ok": assessment.ok,
            "reason": assessment.reason,
            "source": self.source,
            "schema": status_document::SCHEMA,
            "fresh": assessment.fresh,
            // Only a fresh sample this command took itself is actively
            // verified; a published document never is.
            "actively_verified": self.source == SOURCE_PROBE && assessment.fresh,
            "activation_ready": false,
            "refusal": self.refusal,
            "refusal_detail": self.refusal.map(refusal_detail),
            // The frozen verdict exactly as `status_document` defines it: each
            // per-exit field is `{value, verified_at_boot}` or the literal
            // "not_tested" (IMPLEMENTATION.md:40-42). Every float in a
            // validated document is finite, so this cannot fail; a null would
            // still be honest if it ever did.
            "assessment": serde_json::to_value(assessment).unwrap_or(Value::Null),
            "capabilities": capabilities(),
        })
    }
    pub fn text(&self) -> String {
        let assessment = &self.assessment;
        let mut out = String::new();
        let _ = writeln!(out, "source      {}", self.source);
        let _ = writeln!(
            out,
            "deployment  {}",
            short(assessment.deployment.as_deref())
        );
        let _ = writeln!(
            out,
            "manager     {}",
            word(serde_json::to_value(assessment.manager))
        );
        // P55 §3.4: SUPERVISED means the owner is running and contained;
        // READY additionally means an exit is verified through its tunnel.
        let _ = writeln!(
            out,
            "phase       {}",
            word(serde_json::to_value(assessment.phase))
        );
        let _ = writeln!(out, "supervised  {}", yes(assessment.supervised));
        let _ = writeln!(out, "ready       {}", yes(assessment.ready));
        let _ = writeln!(
            out,
            "reason      {}",
            word(serde_json::to_value(assessment.reason))
        );
        if let Some(refusal) = self.refusal {
            let _ = writeln!(out, "refusal     {}", word(serde_json::to_value(refusal)));
            let _ = writeln!(out, "detail      {}", refusal_detail(refusal));
        }
        let _ = writeln!(
            out,
            "age         {}",
            assessment
                .age_seconds
                .map_or_else(|| NOT_TESTED.to_owned(), |age| format!("{age:.1}s"))
        );
        let _ = writeln!(out, "exits");
        for exit in &assessment.exits {
            let _ = writeln!(
                out,
                "  {}  phase={} enabled={} exposure={} reason={}",
                exit.exit_id,
                word(serde_json::to_value(exit.phase)),
                yes(exit.enabled),
                word(serde_json::to_value(exit.exposure)),
                word(serde_json::to_value(exit.reason))
            );
            let _ = writeln!(
                out,
                "      name={} online={} server={} egress_ipv4={} node_id={}",
                exit.display_name.as_deref().unwrap_or(NOT_TESTED),
                shown(&exit.online),
                shown(&exit.server),
                shown(&exit.egress_ipv4),
                shown(&exit.node_id)
            );
            let _ = writeln!(
                out,
                "      handshake_age={} dns_guard={} ipv6_blocked={} quarantine={} enrolled={}",
                shown(&exit.handshake_age_seconds),
                shown(&exit.dns_guard),
                shown(&exit.ipv6_blocked),
                shown(&exit.quarantine_installed),
                shown(&exit.enrolled)
            );
        }
        out
    }
}

/// The result of `exit enroll`. Exactly one of `refusal` (the owner's or the
/// local pre-check's typed code) and `reason` (the owner could not be reached)
/// is set when the key was not accepted.
pub struct Enrollment {
    exit: String,
    accepted: bool,
    refusal: Option<Refusal>,
    reason: Option<StatusReason>,
}
impl Enrollment {
    fn accepted(exit: &str) -> Self {
        Self {
            exit: exit.to_owned(),
            accepted: true,
            refusal: None,
            reason: None,
        }
    }
    fn refused(exit: &str, refusal: Refusal) -> Self {
        Self {
            exit: exit.to_owned(),
            accepted: false,
            refusal: Some(refusal),
            reason: None,
        }
    }
    fn blocked(exit: &str, reason: StatusReason) -> Self {
        Self {
            exit: exit.to_owned(),
            accepted: false,
            refusal: None,
            reason: Some(reason),
        }
    }
    pub const fn code(&self) -> u8 {
        if self.accepted { 0 } else { 2 }
    }
    pub fn json(&self) -> Value {
        json!({
            "ok": self.accepted,
            "reason": self.reason,
            "refusal": self.refusal,
            "refusal_detail": self.refusal.map(refusal_detail),
            "source": SOURCE_ENROLL,
            "exit": self.exit,
            "accepted": self.accepted,
            // The key travelled as a descriptor only. No byte of it was read
            // by this process, and the path is deliberately not echoed.
            "auth_key_read": false,
            "activation_ready": false,
            "capabilities": capabilities(),
        })
    }
    pub fn text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "source      {SOURCE_ENROLL}");
        let _ = writeln!(out, "exit        {}", self.exit);
        let _ = writeln!(out, "accepted    {}", yes(self.accepted));
        let _ = writeln!(
            out,
            "refusal     {}",
            word(serde_json::to_value(self.refusal))
        );
        if let Some(refusal) = self.refusal {
            let _ = writeln!(out, "detail      {}", refusal_detail(refusal));
        }
        let _ = writeln!(
            out,
            "reason      {}",
            word(serde_json::to_value(self.reason))
        );
        let _ = writeln!(out, "auth_key    passed by descriptor; never read");
        out
    }
}

/// The snake_case wire word for a typed enum (or `unknown` for `None`), taken
/// from the enum's own `serde` spelling so text and JSON can never diverge.
fn word(value: serde_json::Result<Value>) -> String {
    value
        .ok()
        .as_ref()
        .and_then(Value::as_str)
        .map_or_else(|| "unknown".to_owned(), str::to_owned)
}
/// A verified per-exit value, or the literal `not_tested`.
fn shown<T: std::fmt::Display>(field: &Field<T>) -> String {
    field
        .tested()
        .map_or_else(|| NOT_TESTED.to_owned(), ToString::to_string)
}
fn yes(flag: bool) -> &'static str {
    if flag { "yes" } else { "no" }
}
/// Digests are 64 hex characters; an operator only ever needs the prefix.
fn short(digest: Option<&str>) -> String {
    digest.map_or_else(
        || "unknown".to_owned(),
        |digest| digest.chars().take(12).collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;
    use vprouter_linux::status::{
        ExitMode, Exposure, ManagerName, Phase, PublishedExitStatus, StatusDocument,
        secret_boundary,
    };

    /// A disposable fixture tree owned by the running user, removed on drop.
    /// Nothing outside it is created or changed.
    struct Tree(PathBuf);
    impl Tree {
        /// The name is deliberately short: `<tree>/<64-hex digest>/
        /// control.sock` has to fit in the 108-byte `AF_UNIX` address.
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "vprt-{}-{:x}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .expect("clock")
                    .as_nanos()
                    & 0xff_ffff
            ));
            std::fs::create_dir(&path).expect("fixture");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
                .expect("fixture");
            Self(path)
        }
        fn runtime(&self) -> Runtime {
            Runtime::for_tests(self.0.clone(), 2.)
        }
        fn deployment(&self, digest: &str) -> PathBuf {
            let directory = self.0.join(digest);
            if !directory.exists() {
                std::fs::create_dir(&directory).expect("fixture");
                std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))
                    .expect("fixture");
            }
            directory
        }
        /// Publish `<root>/<digest>/status.json`, mode 0644.
        fn publish(&self, digest: &str, document: &StatusDocument) {
            let path = self.deployment(digest).join("status.json");
            std::fs::write(&path, document.encode().expect("fixture")).expect("fixture");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
                .expect("fixture");
        }
        /// A synthetic 0600 auth key. No real key material exists anywhere in
        /// this repository; these bytes are generated here and thrown away.
        fn auth_key(&self, name: &str, mode: u32, bytes: &[u8]) -> PathBuf {
            let path = self.0.join(name);
            std::fs::write(&path, bytes).expect("fixture");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
                .expect("fixture");
            path
        }
    }
    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn config() -> StructuredConfiguration {
        vprouter_linux::parse_public_configuration(
            br#"{"schema_version":2,"deployment_id":"wpi-cli","site":"site","gateway_image":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","exits":[{"id":"primary","enabled":true,"state_dir":"/private/primary","mode":{"kind":"mullvad","profile":"/private/primary/wg.conf","expected_server":"de-fra-wg-404"}},{"id":"parked","enabled":false,"state_dir":"/private/parked","mode":{"kind":"mullvad","profile":"/private/parked/wg.conf","expected_server":"se-mma-wg-001"}}],"dependency_adapters":[],"client_policies":[{"id":"client","exit_id":"primary","selected_node_id":"node1","mode":"protected","dependency_adapters":[]}]}"#,
        )
        .expect("fixture configuration")
    }
    fn digest() -> String {
        deployment_digest(&config().configuration().deployment_id)
    }
    /// A READY document for this boot and this instant, so the live-clock
    /// reader paths (`status`, `probe`) accept it.
    fn ready(digest: &str) -> StatusDocument {
        let now = status::realtime_seconds();
        StatusDocument {
            schema: status_document::SCHEMA,
            deployment: digest.to_owned(),
            invocation: "d".repeat(16),
            boot_id: status::boot_id().expect("boot_id"),
            manager: ManagerName::Runit,
            written_at: now,
            expires_at: now + 45.,
            boot_seconds: 1.,
            phase: Phase::Ready,
            reason: None,
            supervised: true,
            exits: vec![
                PublishedExitStatus {
                    exposure: Exposure::ProtectedVerified,
                    phase: Phase::Ready,
                    online: Field::verified(true, 0.5),
                    server: Field::verified("de-fra-wg-404".into(), 0.5),
                    egress_ipv4: Field::verified(std::net::Ipv4Addr::new(203, 0, 113, 9), 0.5),
                    dns_guard: Field::verified(true, 0.5),
                    ipv6_blocked: Field::verified(true, 0.5),
                    ..PublishedExitStatus::unknown(
                        "primary".into(),
                        Some("mullvad-site-exit-de-fra-wg-404".into()),
                        ExitMode::Mullvad,
                        true,
                    )
                },
                PublishedExitStatus::unknown("parked".into(), None, ExitMode::Mullvad, false),
            ],
        }
    }

    /// A one-shot fake owner on the fixture tree's `control.sock`.
    ///
    /// It answers exactly one connection with `answer`, and records whether
    /// the request carried a descriptor and whether that descriptor passed
    /// `verify_auth_key` — the owner's own check — without being read.
    struct Server {
        worker: std::thread::JoinHandle<Served>,
    }
    #[derive(Debug, Default)]
    struct Served {
        request: Option<Request>,
        descriptor: bool,
        key_safe: bool,
    }
    impl Server {
        fn start(path: PathBuf, answer: Reply) -> Self {
            let listener = control_message::bind(&path).expect("fixture listener");
            let worker = std::thread::spawn(move || {
                let end = control_message::deadline(5.);
                let mut served = Served::default();
                let mut connection =
                    control_message::accept(listener.as_fd(), end).expect("accept");
                // Both peers are the same unprivileged uid here, so the
                // SO_PEERCRED uid-0 refusal is covered by the core test
                // `a_non_root_peer_is_refused` instead.
                let (request, descriptor) = connection.request(end).expect("request");
                served.descriptor = descriptor.is_some();
                if let Some(key) = descriptor {
                    served.key_safe = control_message::verify_auth_key(
                        key.as_fd(),
                        TrustedUid::current_process_for_tests(),
                    )
                    .is_ok();
                }
                served.request = Some(request);
                connection.reply(&answer, end).expect("reply");
                served
            });
            Self { worker }
        }
        fn served(self) -> Served {
            self.worker.join().expect("server thread")
        }
    }

    #[test]
    fn status_reads_a_published_document_and_never_crosses_the_secret_boundary() {
        let cfg = config();
        let digest = digest();
        let tree = Tree::new();
        let runtime = tree.runtime();

        // No owner at all: honest absence, a typed reason, nothing READY.
        let absent = runtime.status(&cfg);
        assert_eq!(absent.code(), 2);
        let value = absent.json();
        assert_eq!(value["ok"], false);
        assert_eq!(value["reason"], "owner_not_running");
        assert_eq!(value["assessment"]["phase"], Value::Null);
        assert_eq!(value["assessment"]["exits"][0]["online"], NOT_TESTED);
        assert_eq!(value["assessment"]["exits"][1]["enrolled"], NOT_TESTED);
        assert!(absent.text().contains("phase       unknown"));
        assert!(absent.text().contains("online=not_tested"));

        // A published READY document is reported as READY, with exit 0.
        tree.publish(&digest, &ready(&digest));
        let fresh = runtime.status(&cfg);
        assert_eq!(fresh.code(), 0);
        let value = fresh.json();
        assert_eq!(value["ok"], true);
        assert_eq!(value["source"], SOURCE_STATUS);
        assert_eq!(value["assessment"]["phase"], "READY");
        assert_eq!(value["assessment"]["exits"][0]["online"]["value"], true);
        assert_eq!(value["assessment"]["exits"][1]["online"], NOT_TESTED);
        // A published document is never "actively verified".
        assert_eq!(value["actively_verified"], false);
        let text = fresh.text();
        assert!(text.contains("phase       READY"));
        assert!(text.contains("egress_ipv4=203.0.113.9"));

        // A document for another boot is never READY, whatever it claims.
        let mut foreign = ready(&digest);
        foreign.boot_id = "fedcba98-7654-3210-fedc-ba9876543210".into();
        tree.publish(&digest, &foreign);
        let stale = runtime.status(&cfg);
        assert_eq!(stale.code(), 2);
        assert_eq!(stale.json()["reason"], "status_boot_mismatch");
        assert_eq!(stale.json()["assessment"]["phase"], Value::Null);

        assert!(secret_boundary::pristine());
    }

    #[test]
    fn probe_is_one_bounded_round_trip_and_judges_the_sample() {
        let cfg = config();
        let digest = digest();
        let tree = Tree::new();
        let runtime = tree.runtime();
        let directory = tree.deployment(&digest);

        // No socket: control_unavailable, never a phase, nonzero exit.
        let absent = runtime.probe(&cfg);
        assert_eq!(absent.code(), 2);
        assert_eq!(absent.json()["reason"], "control_unavailable");
        assert_eq!(absent.json()["assessment"]["phase"], Value::Null);

        // One fresh sample.
        let server = Server::start(
            directory.join("control.sock"),
            Reply::Sample {
                document: ready(&digest),
            },
        );
        let sample = runtime.probe(&cfg);
        let served = server.served();
        assert_eq!(served.request, Some(Request::Probe));
        assert!(!served.descriptor);
        assert_eq!(sample.code(), 0);
        let value = sample.json();
        assert_eq!(value["source"], SOURCE_PROBE);
        assert_eq!(value["actively_verified"], true);
        assert_eq!(value["assessment"]["phase"], "READY");
        assert_eq!(value["assessment"]["exits"][0]["dns_guard"]["value"], true);

        assert!(secret_boundary::pristine());
    }

    #[test]
    fn a_refusal_and_a_wrong_reply_are_reported_without_inventing_a_phase() {
        let cfg = config();
        let digest = digest();
        for (answer, reason, refusal) in [
            (
                Reply::refused(Refusal::ProbeUnavailable),
                "status_unavailable",
                Value::from("probe_unavailable"),
            ),
            (
                Reply::refused(Refusal::Stopping),
                "control_refused",
                Value::from("stopping"),
            ),
            (
                // A `Probe` answered with an enrollment acceptance is a
                // protocol violation, not an observation.
                Reply::Accepted {
                    exit: "primary".into(),
                },
                "control_refused",
                Value::Null,
            ),
        ] {
            let tree = Tree::new();
            let runtime = tree.runtime();
            let directory = tree.deployment(&digest);
            let server = Server::start(directory.join("control.sock"), answer);
            let observation = runtime.probe(&cfg);
            server.served();
            assert_eq!(observation.code(), 2);
            let value = observation.json();
            assert_eq!(value["reason"], reason);
            assert_eq!(value["refusal"], refusal);
            assert_eq!(value["assessment"]["phase"], Value::Null);
            assert_eq!(value["assessment"]["exits"][0]["online"], NOT_TESTED);
        }
        assert!(secret_boundary::pristine());
    }

    #[test]
    fn enroll_passes_the_key_as_a_descriptor_and_never_reads_it() {
        let cfg = config();
        let digest = digest();
        let tree = Tree::new();
        let runtime = tree.runtime();
        let directory = tree.deployment(&digest);
        let key = tree.auth_key("auth.key", 0o600, b"tskey-auth-synthetic-in-test-only");

        let server = Server::start(
            directory.join("control.sock"),
            Reply::Accepted {
                exit: "primary".into(),
            },
        );
        let accepted = runtime.enroll(&cfg, "primary", &key);
        let served = server.served();
        assert_eq!(
            served.request,
            Some(Request::Enroll {
                exit: "primary".into()
            })
        );
        // The key arrived as a descriptor and passed the owner's own check.
        assert!(served.descriptor && served.key_safe);
        assert_eq!(accepted.code(), 0);
        let value = accepted.json();
        assert_eq!(value["ok"], true);
        assert_eq!(value["accepted"], true);
        assert_eq!(value["auth_key_read"], false);
        // Neither the key bytes nor the key path appear in any output.
        let text = format!("{value}{}", accepted.text());
        assert!(!text.contains("tskey-auth-synthetic-in-test-only"));
        assert!(!text.contains(key.to_str().expect("fixture path")));

        assert!(secret_boundary::pristine());
    }

    #[test]
    fn an_owner_refusal_is_reported_with_a_fixed_operator_message() {
        let cfg = config();
        let digest = digest();
        let tree = Tree::new();
        let runtime = tree.runtime();
        let directory = tree.deployment(&digest);
        let key = tree.auth_key("auth.key", 0o600, b"tskey-auth-synthetic-in-test-only");
        let server = Server::start(
            directory.join("control.sock"),
            Reply::refused(Refusal::EnrollmentUnavailable),
        );
        let outcome = runtime.enroll(&cfg, "primary", &key);
        server.served();
        assert_eq!(outcome.code(), 2);
        let value = outcome.json();
        assert_eq!(value["ok"], false);
        assert_eq!(value["refusal"], "enrollment_unavailable");
        assert_eq!(
            value["refusal_detail"],
            Value::from(refusal_detail(Refusal::EnrollmentUnavailable))
        );
        // The operator sees the gloss, not just the code.
        assert!(outcome.text().contains("activated custody state"));

        // Every typed code has a non-empty, distinct gloss, and none of them
        // can be mistaken for owner-supplied text.
        let mut seen = std::collections::BTreeSet::new();
        for refusal in [
            Refusal::PeerNotRoot,
            Refusal::UnsupportedProtocol,
            Refusal::MalformedRequest,
            Refusal::OversizeRequest,
            Refusal::MissingAuthKey,
            Refusal::UnexpectedDescriptor,
            Refusal::UnsafeAuthKey,
            Refusal::UnknownExit,
            Refusal::ExitDisabled,
            Refusal::EnrollmentInProgress,
            Refusal::EnrollmentUnavailable,
            Refusal::ProbeUnavailable,
            Refusal::StatusUnavailable,
            Refusal::Busy,
            Refusal::Stopping,
            Refusal::Internal,
        ] {
            let detail = refusal_detail(refusal);
            assert!(!detail.is_empty());
            assert!(detail.is_ascii() && !detail.contains('\n'));
            assert!(seen.insert(detail), "duplicate gloss for {refusal:?}");
        }
        assert!(secret_boundary::pristine());
    }

    #[test]
    fn enroll_refuses_an_unsafe_key_or_an_impossible_exit_before_connecting() {
        let cfg = config();
        let tree = Tree::new();
        let runtime = tree.runtime();
        let good = tree.auth_key("good.key", 0o600, b"tskey-auth-synthetic-in-test-only");

        // Exit shapes are pre-checked locally; no socket exists at all here,
        // so each of these must be refused before any connection is tried.
        for (exit, path, refusal) in [
            ("absent", &good, "unknown_exit"),
            ("parked", &good, "exit_disabled"),
        ] {
            let outcome = runtime.enroll(&cfg, exit, path);
            assert_eq!(outcome.code(), 2);
            assert_eq!(outcome.json()["refusal"], refusal);
            assert_eq!(outcome.json()["ok"], false);
        }

        // Every unsafe key shape is refused by `fstat` alone.
        let group = tree.auth_key("group.key", 0o640, b"x");
        let empty = tree.auth_key("empty.key", 0o600, b"");
        let oversize = tree.auth_key(
            "big.key",
            0o600,
            &vec![b'x'; status::MAX_AUTH_KEY_BYTES as usize + 1],
        );
        let link = tree.0.join("link.key");
        std::os::unix::fs::symlink(&good, &link).expect("fixture");
        // A twin, so that `good.key` itself keeps `st_nlink == 1`.
        let twin = tree.auth_key("twin.key", 0o600, b"tskey-auth-synthetic-in-test-only");
        let hard = tree.0.join("twin-link.key");
        std::fs::hard_link(&twin, &hard).expect("fixture");
        for path in [
            &group,
            &empty,
            &oversize,
            &link,
            &twin,
            &hard,
            &tree.0.join("missing.key"),
            &tree.0,
        ] {
            let outcome = runtime.enroll(&cfg, "primary", path);
            assert_eq!(outcome.code(), 2, "{path:?}");
            assert_eq!(outcome.json()["refusal"], "unsafe_auth_key", "{path:?}");
        }

        // A good key with no owner listening: honest, typed, nonzero.
        let unreachable = runtime.enroll(&cfg, "primary", &good);
        assert_eq!(unreachable.code(), 2);
        assert_eq!(unreachable.json()["reason"], "control_unavailable");
        assert_eq!(unreachable.json()["refusal"], Value::Null);

        assert!(secret_boundary::pristine());
    }
}
