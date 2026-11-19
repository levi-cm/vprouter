#![forbid(unsafe_code)]
//! Fixed host cache writer. Its private inherited IPC accepts data only from the
//! guard; worker sockets/paths are never exposed to this process.
use super::{Error, Result, kernel, owned};
use rustix::{
    fs::{self, FileType, Mode, OFlags},
    net::{self, RecvFlags, SendFlags},
};
use std::{io::Write, os::fd::AsFd};
use vprouter_core::{
    health::{Binding, MAX_BYTES, Snapshot, boot_seconds},
    status_document::{self, ExitStatus, Exposure, ManagerName, Phase, StatusDocument},
};

/// Frame kinds on the guard-to-writer channel. The kind byte selects the
/// layout, so the two artifacts can never be decoded as each other.
///
/// * `KIND_HEALTH` `[1][expires_at:8][Snapshot JSON]` -> `health.json`. The
///   snapshot carries its own `sequence`.
/// * `KIND_STATUS` `[2][expires_at:8][sequence:8][StatusDocument JSON]` ->
///   `status.json`. A `StatusDocument` has no sequence of its own, so the
///   guard supplies a monotonic one for the writer to acknowledge.
const KIND_HEALTH: u8 = 1;
const KIND_STATUS: u8 = 2;
/// Largest frame either kind can produce, including both headers.
const FRAME_MAX: usize = if status_document::MAX_BYTES > MAX_BYTES {
    status_document::MAX_BYTES + 17
} else {
    MAX_BYTES + 17
};

/// Which host cache a frame publishes. The names are fixed in code: no
/// caller-supplied path ever reaches the writer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cache {
    Health,
    Status,
}
impl Cache {
    const fn names(self) -> (&'static str, &'static str) {
        match self {
            Cache::Health => ("health.json", ".health.pending"),
            Cache::Status => ("status.json", ".status.pending"),
        }
    }
}

/// Envelope facts a `StatusDocument` needs that are not per-exit observations
/// and that the publisher cannot verify for itself.
pub(super) struct StatusEnvelope {
    pub(super) manager: ManagerName,
    /// Whether the operator has this exit enabled in the spec.
    pub(super) enabled: bool,
    pub(super) exposure: Exposure,
    /// "supervised and contained" (P55 §3.4). Never implies exit readiness,
    /// and it is dropped outright for a Starting or Failed deployment, which
    /// WP-I refuses to call supervised.
    pub(super) supervised: bool,
}

#[derive(Default)]
struct Pending {
    value: Option<(u64, f64)>,
    failed: bool,
    original_expiry: Option<f64>,
}
impl Pending {
    fn begin(&mut self, sequence: u64, now: f64) -> Result<()> {
        self.check(now)?;
        if sequence == 0 || self.value.is_some() {
            return Err(Error::Interrupted);
        }
        self.value = Some((sequence, now));
        Ok(())
    }
    fn limit(&mut self, expiry: f64) -> Result<()> {
        if !expiry.is_finite() {
            self.failed = true;
            return Err(Error::Deadline);
        }
        self.original_expiry = Some(expiry);
        self.check(boot_seconds())
    }
    fn check(&mut self, now: f64) -> Result<()> {
        if self.failed
            || !now.is_finite()
            || now < 0.
            || self.original_expiry.is_some_and(|end| now >= end)
            || self.value.is_some_and(|(_, at)| now < at || now - at >= 2.)
        {
            self.failed = true;
            return Err(Error::Deadline);
        }
        Ok(())
    }
    fn ack(&mut self, sequence: u64, now: f64) -> Result<()> {
        self.check(now)?;
        if self.value.is_none_or(|(expected, _)| sequence != expected) {
            self.failed = true;
            return Err(Error::DescriptorPolicy);
        }
        self.value = None;
        self.original_expiry = None;
        Ok(())
    }
}
/// The host guard owns this channel. No public constructor or worker IPC path.
/// submit/poll never block on writer IO; one outstanding packet bounds memory.
/// Runtime must quarantine on any error, and only ACK health after poll succeeds.
pub(super) struct Publisher {
    child: kernel::Child,
    directory: owned::Identity,
    binding: Binding,
    pending: Pending,
    /// Monotonic sequence for the document channel only. It starts at 1 so
    /// that `Pending::begin` (which refuses zero) can bound it like a
    /// snapshot sequence.
    status_sequence: u64,
}
fn publication_authority(
    snapshot: &Snapshot,
    proof: Option<&super::audit::ReadyPublication>,
) -> Result<()> {
    if snapshot.state == vprouter_core::state::HealthState::Ready {
        proof.ok_or(Error::DescriptorPolicy)?.check(snapshot)?;
    } else if proof.is_some() {
        return Err(Error::DescriptorPolicy);
    }
    Ok(())
}
impl Publisher {
    pub fn spawn(binding: Binding) -> Result<Self> {
        super::process::publisher_preflight()?;
        let dir = owned::directory(&binding.host_directory().map_err(|_| Error::InvalidSpec)?)?;
        let directory = owned::Identity::of(&dir)?;
        let child = kernel::spawn_publisher(&dir, &binding)?;
        Ok(Self {
            child,
            directory,
            binding,
            pending: Pending::default(),
            status_sequence: 0,
        })
    }
    fn verify(&self) -> Result<()> {
        self.child.require_live()?;
        if owned::Identity::of(owned::directory(
            &self
                .binding
                .host_directory()
                .map_err(|_| Error::InvalidSpec)?,
        )?)? != self.directory
        {
            return Err(Error::OwnershipMismatch);
        }
        Ok(())
    }
    pub fn submit(&mut self, snapshot: &Snapshot) -> Result<()> {
        publication_authority(snapshot, None)?;
        self.submit_inner(snapshot, boot_seconds() + 2.)
    }
    pub fn submit_ready(
        &mut self,
        snapshot: &Snapshot,
        proof: &super::audit::ReadyPublication,
    ) -> Result<()> {
        publication_authority(snapshot, Some(proof))?;
        self.submit_inner(snapshot, proof.expires_at())?;
        proof.check(snapshot)
    }
    fn submit_inner(&mut self, snapshot: &Snapshot, expires_at: f64) -> Result<()> {
        self.verify()?;
        snapshot
            .validate(&self.binding, boot_seconds())
            .map_err(|_| Error::DescriptorPolicy)?;
        let snapshot_bytes = serde_json::to_vec(snapshot).map_err(|_| Error::DescriptorPolicy)?;
        let mut bytes = vec![KIND_HEALTH];
        bytes.extend_from_slice(&expires_at.to_be_bytes());
        bytes.extend_from_slice(&snapshot_bytes);
        if bytes.len() > MAX_BYTES + 9 {
            return Err(Error::TooLarge);
        }
        self.send_frame(snapshot.sequence, expires_at, bytes)
    }
    /// Publish the PUBLIC status document through WP-I's own encoder.
    ///
    /// The per-exit input is `ExitPublication`, whose every observation is
    /// either `{value, verified_at_boot}` or `not_tested`; nothing else can be
    /// expressed, so a field this boot did not verify cannot be written. A
    /// document that claims Ready is refused without a `ReadyPublication`,
    /// which only the lease path mints, and a document that does not claim
    /// Ready is refused if one is offered.
    ///
    /// An observation stamped after this parent's own boot clock reading makes
    /// `StatusDocument::validate` refuse the whole document rather than
    /// silently dropping the field. For a fail-closed exit that is the correct
    /// outcome: the caller quarantines and publishes BLOCKED.
    pub fn submit_status(
        &mut self,
        envelope: &StatusEnvelope,
        invocation: &str,
        exit: &super::attachment::operational::running::ExitPublication,
        proof: Option<&super::audit::ReadyPublication>,
    ) -> Result<()> {
        self.verify()?;
        let ready = exit.phase == Phase::Ready;
        match (ready, proof) {
            (true, Some(proof)) => proof.check_time()?,
            (false, None) => (),
            _ => return Err(Error::DescriptorPolicy),
        }
        let now = boot_seconds();
        if !now.is_finite() || now < 0. {
            return Err(Error::Deadline);
        }
        // The document's own lifetime never outlives the lease that authorized
        // it, and never exceeds the two seconds every other publication gets.
        let lifetime = match proof {
            Some(proof) => {
                let remaining = proof.expires_at() - now;
                if !remaining.is_finite() || remaining <= 0. {
                    return Err(Error::Deadline);
                }
                remaining.min(2.)
            }
            None => 2.,
        };
        let document = self.document(envelope, invocation, exit, now, lifetime)?;
        let document_bytes = document.encode().map_err(|_| Error::DescriptorPolicy)?;
        let sequence = self
            .status_sequence
            .checked_add(1)
            .ok_or(Error::Interrupted)?;
        let expires_at = now + lifetime;
        let mut bytes = vec![KIND_STATUS];
        bytes.extend_from_slice(&expires_at.to_be_bytes());
        bytes.extend_from_slice(&sequence.to_be_bytes());
        bytes.extend_from_slice(&document_bytes);
        if bytes.len() > status_document::MAX_BYTES + 17 {
            return Err(Error::TooLarge);
        }
        self.send_frame(sequence, expires_at, bytes)?;
        self.status_sequence = sequence;
        Ok(())
    }
    /// Build the document from the retained binding plus PUBLIC-only inputs.
    /// Nothing here reads the spec, the worker or the network again: a
    /// publication is a projection of what was already verified.
    fn document(
        &self,
        envelope: &StatusEnvelope,
        invocation: &str,
        exit: &super::attachment::operational::running::ExitPublication,
        boot_now: f64,
        lifetime: f64,
    ) -> Result<StatusDocument> {
        let written_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| Error::Deadline)?
            .as_secs_f64();
        let phase = exit.phase;
        let reason = if phase == Phase::Ready {
            None
        } else {
            exit.reason
        };
        Ok(StatusDocument {
            schema: status_document::SCHEMA,
            deployment: status_document::deployment_digest(&self.binding.deployment_id),
            invocation: invocation.into(),
            boot_id: self.binding.boot_id.clone(),
            manager: envelope.manager,
            written_at,
            expires_at: written_at + lifetime,
            boot_seconds: boot_now,
            phase,
            reason,
            // WP-I refuses a supervised Starting or Failed deployment, and
            // requires supervision for Ready. Both are structural, not a
            // preference, so the envelope's claim is narrowed, never widened.
            supervised: match phase {
                Phase::Ready => true,
                Phase::Starting | Phase::Failed => false,
                _ => envelope.supervised,
            },
            exits: vec![ExitStatus {
                exit_id: self.binding.exit_id.clone(),
                display_name: self.binding.display_name.clone(),
                mode: self.binding.mode,
                enabled: envelope.enabled,
                exposure: envelope.exposure,
                phase,
                reason,
                online: exit.online.clone(),
                server: exit.server.clone(),
                egress_ipv4: exit.egress_ipv4.clone(),
                node_id: exit.node_id.clone(),
                handshake_age_seconds: exit.handshake_age_seconds.clone(),
                dns_guard: exit.dns_guard.clone(),
                ipv6_blocked: exit.ipv6_blocked.clone(),
                quarantine_installed: exit.quarantine_installed.clone(),
                enrolled: exit.enrolled.clone(),
            }],
        })
    }
    /// One outstanding packet for either kind, bounded by the same window.
    fn send_frame(&mut self, sequence: u64, expires_at: f64, bytes: Vec<u8>) -> Result<()> {
        self.pending.begin(sequence, boot_seconds())?;
        self.pending.limit(expires_at)?;
        match net::send(
            self.child.publisher_socket()?,
            &bytes,
            SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
        ) {
            Ok(n) if n == bytes.len() => Ok(()),
            _ => {
                self.pending.failed = true;
                Err(Error::DescriptorPolicy)
            }
        }
    }
    pub fn poll(&mut self) -> Result<Option<u64>> {
        self.verify()?;
        self.pending.check(boot_seconds())?;
        let mut bytes = [0; 9];
        match net::recv(
            self.child.publisher_socket()?,
            &mut bytes,
            RecvFlags::DONTWAIT,
        ) {
            Err(rustix::io::Errno::AGAIN) => Ok(None),
            Ok((8, 8)) => {
                let sequence =
                    u64::from_be_bytes(bytes[..8].try_into().map_err(|_| Error::DescriptorPolicy)?);
                self.verify()?;
                self.pending.ack(sequence, boot_seconds())?;
                Ok(Some(sequence))
            }
            _ => {
                self.pending.failed = true;
                Err(Error::DescriptorPolicy)
            }
        }
    }
    #[cfg(test)]
    pub fn lab_pid(&self) -> u32 {
        self.child.pid()
    }
    #[cfg(test)]
    pub fn lab_freeze(&self) -> Result<()> {
        self.child.signal(libc::SIGSTOP)
    }
    pub fn stop(self) -> Result<()> {
        self.child.terminate()
    }
}
/// Runs only in the fixed confined child after namespace/root/FD/capability setup.
pub(super) fn run_child(directory: impl AsFd, socket: impl AsFd, binding: &Binding) -> Result<()> {
    let mut health_sequence = 0;
    let mut status_sequence = 0;
    let mut status_written_at = f64::NEG_INFINITY;
    let mut bytes = vec![0; FRAME_MAX];
    loop {
        let (n, full) = net::recv(&socket, &mut bytes, RecvFlags::TRUNC)
            .map_err(|_| Error::DescriptorPolicy)?;
        if n != full || n < 2 || n > FRAME_MAX {
            return Err(Error::TooLarge);
        }
        let kind = bytes[0];
        let header = match kind {
            KIND_HEALTH => 9,
            KIND_STATUS => 17,
            _ => return Err(Error::DescriptorPolicy),
        };
        if n <= header {
            return Err(Error::TooLarge);
        }
        let expires_at = f64::from_be_bytes(
            bytes[1..9]
                .try_into()
                .map_err(|_| Error::DescriptorPolicy)?,
        );
        publication_time(expires_at)?;
        let (cache, sequence) = match kind {
            KIND_HEALTH => {
                if n > MAX_BYTES + 9 {
                    return Err(Error::TooLarge);
                }
                let snapshot =
                    Snapshot::decode(&bytes[header..n]).map_err(|_| Error::DescriptorPolicy)?;
                snapshot
                    .validate(binding, boot_seconds())
                    .map_err(|_| Error::DescriptorPolicy)?;
                if snapshot.sequence <= health_sequence {
                    return Err(Error::DescriptorPolicy);
                }
                health_sequence = snapshot.sequence;
                (Cache::Health, snapshot.sequence)
            }
            _ => {
                if n > status_document::MAX_BYTES + 17 {
                    return Err(Error::TooLarge);
                }
                let sequence = u64::from_be_bytes(
                    bytes[9..17]
                        .try_into()
                        .map_err(|_| Error::DescriptorPolicy)?,
                );
                // The document is re-decoded and re-validated HERE, inside the
                // confined writer: the guard's encode is not evidence to this
                // process, and a stale or replayed document must not land in
                // the cache the operator reads.
                let document = StatusDocument::decode(&bytes[header..n])
                    .map_err(|_| Error::DescriptorPolicy)?;
                if document.boot_id != binding.boot_id
                    || document.deployment
                        != status_document::deployment_digest(&binding.deployment_id)
                    || sequence <= status_sequence
                    || document.written_at <= status_written_at
                {
                    return Err(Error::DescriptorPolicy);
                }
                status_sequence = sequence;
                status_written_at = document.written_at;
                (Cache::Status, sequence)
            }
        };
        write_cache(&directory, 0, &bytes[header..n], expires_at, cache)?;
        publication_time(expires_at)?;
        if net::send(&socket, &sequence.to_be_bytes(), SendFlags::NOSIGNAL)
            .map_err(|_| Error::DescriptorPolicy)?
            != 8
        {
            return Err(Error::DescriptorPolicy);
        }
        publication_time(expires_at)?;
    }
}
fn publication_time(expires_at: f64) -> Result<()> {
    let now = boot_seconds();
    if !expires_at.is_finite() || !now.is_finite() || now >= expires_at || expires_at - now > 2. {
        return Err(Error::Deadline);
    }
    Ok(())
}
fn write_cache(
    directory: impl AsFd,
    uid: u32,
    bytes: &[u8],
    expires_at: f64,
    cache: Cache,
) -> Result<()> {
    let (final_name, pending_name) = cache.names();
    publication_time(expires_at)?;
    let stat = fs::fstat(&directory).map_err(|_| Error::OwnershipMismatch)?;
    if stat.st_uid != uid
        || stat.st_mode & 0o7777 != 0o700
        || FileType::from_raw_mode(stat.st_mode) != FileType::Directory
    {
        return Err(Error::OwnershipMismatch);
    }
    match fs::statat(&directory, final_name, fs::AtFlags::SYMLINK_NOFOLLOW) {
        Ok(s)
            if s.st_uid == uid
                && s.st_mode & 0o7777 == 0o600
                && s.st_nlink == 1
                && FileType::from_raw_mode(s.st_mode) == FileType::RegularFile => {}
        Err(rustix::io::Errno::NOENT) => (),
        _ => return Err(Error::OwnershipMismatch),
    }
    let fd = fs::openat(
        &directory,
        pending_name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )
    .map_err(|_| Error::Interrupted)?;
    let mut file = std::fs::File::from(fd);
    file.write_all(bytes).map_err(|_| Error::Interrupted)?;
    fs::fsync(&file).map_err(|_| Error::Interrupted)?;
    publication_time(expires_at)?;
    fs::renameat(&directory, pending_name, &directory, final_name)
        .map_err(|_| Error::Interrupted)?;
    fs::fsync(&directory).map_err(|_| Error::Interrupted)?;
    publication_time(expires_at)
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    #[test]
    fn atomic_host_publication_refuses_substituted_cache_and_interrupted_temp() {
        let path = std::env::temp_dir().join(format!("vpr-publisher-{}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let dir = rustix::fs::open(
            &path,
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY,
            rustix::fs::Mode::empty(),
        )
        .unwrap();
        let uid = rustix::fs::fstat(&dir).unwrap().st_uid;
        write_cache(&dir, uid, b"first", boot_seconds() + 2., Cache::Health).unwrap();
        write_cache(&dir, uid, b"second", boot_seconds() + 2., Cache::Health).unwrap();
        assert_eq!(std::fs::read(path.join("health.json")).unwrap(), b"second");
        assert_eq!(
            std::fs::metadata(path.join("health.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        std::fs::write(path.join(".health.pending"), b"retained-interruption").unwrap();
        assert!(write_cache(&dir, uid, b"third", boot_seconds() + 2., Cache::Health).is_err());
        assert_eq!(std::fs::read(path.join("health.json")).unwrap(), b"second");
        assert_eq!(
            std::fs::read(path.join(".health.pending")).unwrap(),
            b"retained-interruption"
        );
        std::fs::remove_file(path.join(".health.pending")).unwrap();
        std::fs::remove_file(path.join("health.json")).unwrap();
        symlink("foreign", path.join("health.json")).unwrap();
        assert!(write_cache(&dir, uid, b"third", boot_seconds() + 2., Cache::Health).is_err());
        assert!(!path.join("foreign").exists());
        std::fs::remove_file(path.join("health.json")).unwrap();
        std::fs::remove_dir(path).unwrap();
    }
    #[test]
    fn valid_ready_snapshot_alone_cannot_authorize_cache_publication() {
        use vprouter_core::{
            config::ExitMode,
            state::{Evidence, HealthMachine, VerificationResult},
        };
        let binding = Binding {
            deployment_id: "test".into(),
            exit_id: "one".into(),
            mode: ExitMode::Mullvad,
            generation: 1,
            display_name: "test-exit".into(),
            expected_server: Some("de-fra-wg-404".into()),
            node_id: "node".into(),
            config_fingerprint: "a".repeat(64),
            boot_id: "01234567-1234-1234-1234-0123456789ab".into(),
        };
        let mut machine =
            HealthMachine::new(ExitMode::Mullvad, Some("de-fra-wg-404"), "node").unwrap();
        for now in [10., 11., 12., 13.] {
            machine
                .observe(
                    now,
                    Evidence {
                        provider_ok: true,
                        structural_ok: true,
                        provider_at: now,
                        structural_at: now,
                        heartbeat_at: now,
                        handshake_age_seconds: Some(1.),
                        online: true,
                        policy_approved: true,
                        server: Some("de-fra-wg-404".into()),
                        node_id: Some("node".into()),
                        egress: Some("1.2.3.4".parse().unwrap()),
                        verified_at: Some(now),
                        dns: VerificationResult::NotTested,
                        ipv6: VerificationResult::NotTested,
                    },
                )
                .unwrap();
        }
        let snapshot = Snapshot::from_machine(binding.clone(), 4, 13., &machine).unwrap();
        snapshot.validate(&binding, 13.).unwrap();
        assert_eq!(
            publication_authority(&snapshot, None),
            Err(Error::DescriptorPolicy)
        );
        machine.block(vprouter_core::reason::Reason::ProviderFailure);
        let blocked = Snapshot::from_machine(binding, 5, 14., &machine).unwrap();
        publication_authority(&blocked, None).unwrap();
    }
    #[test]
    fn original_host_expiry_does_not_refresh_when_publication_starts_later() {
        let mut pending = Pending::default();
        pending.begin(7, 101.5).unwrap();
        pending.original_expiry = Some(102.);
        assert!(pending.check(101.9).is_ok());
        assert!(pending.ack(7, 102.).is_err());
        assert!(pending.ack(7, 101.9).is_err());
    }
    #[test]
    fn pending_publication_cannot_queue_more_or_accept_stale_ack() {
        let mut pending = Pending::default();
        pending.begin(7, 100.).unwrap();
        assert!(pending.begin(8, 101.).is_err());
        assert!(pending.ack(6, 101.).is_err());
        assert!(pending.begin(8, 101.).is_err());
        let mut pending = Pending::default();
        pending.begin(7, 100.).unwrap();
        pending.ack(7, 101.).unwrap();
        pending.begin(8, 101.).unwrap();
        assert!(pending.check(103.).is_err());
        assert!(pending.ack(8, 102.).is_err());
    }
}
