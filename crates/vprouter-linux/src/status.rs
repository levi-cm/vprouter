use crate::{
    Error, Result, sha256,
    storage::{self, Kind},
};
use rustix::fs::{FileType, Mode as FileMode, OFlags, fstat, open, openat};
use serde::Serialize;
use std::{
    fs::File,
    io::Read,
    os::fd::OwnedFd,
    path::{Path, PathBuf},
};
use vprouter_core::{
    allocation::AllocationRecord,
    config::{Mode, ValidatedConfiguration},
    health::{Binding, Snapshot},
};

/// The WP-I wire schemas, re-exported so that the CLI (which depends only on
/// `vprouter-linux`) can speak them without a manifest change.
pub use vprouter_core::{
    config::{ExitMode, StructuredConfiguration},
    control_message::{
        self, Client, MAX_AUTH_KEY_BYTES, Peer, Refusal, Reply, Request, TrustedUid, open_auth_key,
    },
    secret_boundary,
    status_document::{
        self, Assessment, ExitStatus as PublishedExitStatus, Exposure, Field, ManagerName, Phase,
        StatusDocument, StatusReason, assess, deployment_digest,
    },
};

#[derive(Serialize)]
pub struct ExitStatus {
    pub exit_id: String,
    pub display_name: String,
    pub mode: ExitMode,
    pub exposure: &'static str,
    pub state: &'static str,
    pub guard_runtime: bool,
    pub activation_ready: bool,
    pub source: &'static str,
    pub snapshot_valid: bool,
    pub snapshot_reason: Option<Error>,
    pub cached_verified_age_seconds: Option<f64>,
    pub dns: &'static str,
    pub ipv6: &'static str,
}
pub fn config_fingerprint(cfg: &ValidatedConfiguration) -> Result<String> {
    serde_json::to_vec(cfg.configuration())
        .map(|bytes| sha256(&bytes))
        .map_err(|_| Error::InvalidConfiguration)
}
fn public_text(path: &str) -> Option<String> {
    let mut bytes = Vec::new();
    File::open(path)
        .ok()?
        .take(4097)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() <= 4096).then_some(())?;
    String::from_utf8(bytes).ok()
}
/// Shared producer-to-reader validation. Expected generation comes from the
/// independently owned allocation record, never from a received snapshot.
pub fn expected_binding(
    cfg: &ValidatedConfiguration,
    index: usize,
    generation: u64,
    boot: &str,
) -> Result<Binding> {
    let exit = cfg.exits().get(index).ok_or(Error::InvalidSnapshot)?;
    let expected_server = match &exit.exit().mode {
        Mode::Mullvad {
            expected_server, ..
        } => Some(expected_server.clone()),
        Mode::Direct {} => None,
    };
    let mut nodes = cfg
        .configuration()
        .client_policies
        .iter()
        .filter(|p| p.exit_id == exit.exit().id)
        .map(|p| p.selected_node_id.as_str());
    let node = nodes.next().ok_or(Error::InvalidSnapshot)?;
    if nodes.any(|n| n != node) {
        return Err(Error::InvalidSnapshot);
    }
    let binding = Binding {
        deployment_id: cfg.configuration().deployment_id.clone(),
        exit_id: exit.exit().id.clone(),
        generation,
        mode: exit.exit().mode.kind(),
        display_name: exit.hostname().into(),
        expected_server,
        node_id: node.into(),
        config_fingerprint: config_fingerprint(cfg)?,
        boot_id: boot.into(),
    };
    Ok(binding)
}
pub fn validate_snapshot(
    snapshot: &Snapshot,
    cfg: &ValidatedConfiguration,
    index: usize,
    generation: u64,
    now: f64,
    boot: &str,
) -> Result<Option<f64>> {
    let binding = expected_binding(cfg, index, generation, boot)?;
    if snapshot.binding != binding {
        return Err(Error::SnapshotBindingMismatch);
    }
    snapshot
        .validate(&binding, now)
        .map_err(|e| match e.reason() {
            vprouter_core::reason::Reason::StaleEvidence => Error::StaleSnapshot,
            _ => Error::InvalidSnapshot,
        })
}
pub fn status(cfg: &ValidatedConfiguration) -> Vec<ExitStatus> {
    let now = vprouter_core::health::boot_seconds();
    let allocation_path = PathBuf::from("/run/vprouter-v2")
        .join(&cfg.configuration().deployment_id)
        .join("allocations.json");
    let allocation =
        storage::read(&allocation_path, Kind::SecretFile, 64 * 1024).and_then(|bytes| {
            let a = AllocationRecord::parse(&bytes, &cfg.configuration().deployment_id, &[])
                .map_err(|_| Error::InvalidSnapshot)?;
            a.matches_configuration(cfg)
                .map_err(|_| Error::SnapshotBindingMismatch)?;
            Ok(a)
        });
    let boot = public_text("/proc/sys/kernel/random/boot_id").map(|s| s.trim().to_owned());
    cfg.exits()
        .iter()
        .enumerate()
        .map(|(i, exit)| {
            let mut row = ExitStatus {
                exit_id: exit.exit().id.clone(),
                display_name: exit.hostname().into(),
                mode: exit.exit().mode.kind(),
                exposure: if matches!(exit.exit().mode, Mode::Direct {}) {
                    "direct-exposed"
                } else {
                    "unverified"
                },
                state: if exit.exit().enabled {
                    "NOT_TESTED"
                } else {
                    "disabled"
                },
                guard_runtime: false,
                activation_ready: false,
                source: "none",
                snapshot_valid: false,
                snapshot_reason: None,
                cached_verified_age_seconds: None,
                dns: "NOT_TESTED",
                ipv6: "NOT_TESTED",
            };
            if !exit.exit().enabled {
                return row;
            }
            let path = PathBuf::from("/run/vprouter-v2")
                .join(&cfg.configuration().deployment_id)
                .join(&exit.exit().id)
                .join("health.json");
            let result = path
                .parent()
                .ok_or(Error::UnsafePath)
                .and_then(|parent| storage::metadata(parent, Kind::PrivateDirectory))
                .and_then(|_| storage::read(&path, Kind::SecretFile, 64 * 1024))
                .and_then(|bytes| Snapshot::decode(&bytes).map_err(|_| Error::InvalidSnapshot))
                .and_then(|snapshot| {
                    validate_snapshot(
                        &snapshot,
                        cfg,
                        i,
                        allocation.as_ref().map_err(|e| *e)?.generation,
                        now,
                        boot.as_deref().ok_or(Error::InvalidSnapshot)?,
                    )
                });
            match result {
                Ok(age) => {
                    row.source = "cached";
                    row.snapshot_valid = true;
                    row.cached_verified_age_seconds = age;
                }
                Err(reason) => row.snapshot_reason = Some(reason),
            }
            row
        })
        .collect()
}

/// The public runtime root, `/run/vprouter-v2` in production.
///
/// A deployment's directory is `<root>/<digest>` (0700, root-owned) and holds
/// the published `status.json` (0644) and `control.sock` (P55 §2.3). The `uid`
/// a check must find is part of this value so that the in-process CLI tests
/// can point at a fixture tree they own; `production()` is the only
/// constructor any shipped path uses, and nothing reachable from argv, the
/// environment or a wire message can change it.
#[derive(Clone, Debug)]
pub struct PublicRoot {
    directory: PathBuf,
    uid: TrustedUid,
}
impl PublicRoot {
    /// The tmpfs root the owner publishes into.
    pub const DIRECTORY: &'static str = "/run/vprouter-v2";
    /// Largest `status.json` the reader will accept, matching the schema bound.
    pub const MAX_STATUS_BYTES: usize = status_document::MAX_BYTES;

    pub fn production() -> Self {
        Self {
            directory: PathBuf::from(Self::DIRECTORY),
            uid: TrustedUid::ROOT,
        }
    }
    /// Test-only: a fixture tree owned by the running user.
    #[doc(hidden)]
    pub fn for_tests(directory: PathBuf) -> Self {
        Self {
            directory,
            uid: TrustedUid::current_process_for_tests(),
        }
    }
    pub fn directory(&self) -> &Path {
        &self.directory
    }
    pub fn deployment_directory(&self, digest: &str) -> PathBuf {
        self.directory.join(digest)
    }
    /// `<root>/<digest>/status.json`.
    pub fn status_path(&self, digest: &str) -> PathBuf {
        self.deployment_directory(digest).join("status.json")
    }
    /// `<root>/<digest>/control.sock`.
    pub fn control_path(&self, digest: &str) -> PathBuf {
        self.deployment_directory(digest).join("control.sock")
    }

    /// Open the root directory itself, refusing a symlink in its place.
    ///
    /// The directory must be owned by the expected uid and must not be group-
    /// or other-writable. Its own parents are the distribution's (`/run` is a
    /// root-owned tmpfs) and are not re-checked here.
    fn open_root(&self) -> Result<OwnedFd> {
        let fd = open(
            &self.directory,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            FileMode::empty(),
        )
        .map_err(|_| Error::Unavailable)?;
        self.check_directory(&fd, 0o022)?;
        Ok(fd)
    }
    fn check_directory(&self, fd: &OwnedFd, forbidden: u32) -> Result<()> {
        let st = fstat(fd).map_err(|_| Error::Unavailable)?;
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory
            || st.st_uid != self.uid.raw()
            || st.st_mode & forbidden != 0
            || st.st_mode & 0o7000 != 0
        {
            return Err(Error::UnsafePath);
        }
        Ok(())
    }
    /// Read and validate `status.json` without touching any protected file.
    ///
    /// Every step is descriptor-relative with `O_NOFOLLOW`, the deployment
    /// directory must be 0700 and owned by the expected uid, and the document
    /// must be a single-link regular file that is not group- or other-writable
    /// and no larger than the schema bound. Nothing here crosses the secret
    /// boundary.
    pub fn read_status(&self, digest: &str) -> Result<StatusDocument> {
        if digest.is_empty()
            || digest.len() > 64
            || !digest
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        {
            return Err(Error::UnsafePath);
        }
        let root = self.open_root()?;
        let deployment = openat(
            &root,
            digest,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            FileMode::empty(),
        )
        .map_err(|_| Error::Unavailable)?;
        self.check_directory(&deployment, 0o077)?;
        let file = openat(
            &deployment,
            "status.json",
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            FileMode::empty(),
        )
        .map_err(|_| Error::Unavailable)?;
        let st = fstat(&file).map_err(|_| Error::Unavailable)?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
            || st.st_uid != self.uid.raw()
            || st.st_mode & 0o022 != 0
            || st.st_mode & 0o7000 != 0
            || st.st_nlink != 1
        {
            return Err(Error::UnsafePath);
        }
        if st.st_size < 0 || st.st_size as u64 > Self::MAX_STATUS_BYTES as u64 {
            return Err(Error::TooLarge);
        }
        let mut bytes = Vec::with_capacity(Self::MAX_STATUS_BYTES.min(st.st_size as usize + 1));
        File::from(file)
            .take(Self::MAX_STATUS_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::Unavailable)?;
        if bytes.len() > Self::MAX_STATUS_BYTES {
            return Err(Error::TooLarge);
        }
        StatusDocument::decode(&bytes).map_err(|_| Error::InvalidSnapshot)
    }
}

/// How a failed read of `status.json` is reported. An absent file or directory
/// means "no owner is running"; anything else is a typed read failure. In no
/// case is a phase invented.
pub fn read_reason(error: Error) -> StatusReason {
    match error {
        Error::Unavailable => StatusReason::OwnerNotRunning,
        Error::InvalidSnapshot | Error::TooLarge => StatusReason::StatusMalformed,
        _ => StatusReason::StatusUnavailable,
    }
}

/// This boot's `boot_id`, or `None` if it cannot be read.
pub fn boot_id() -> Option<String> {
    let text = public_text("/proc/sys/kernel/random/boot_id")?;
    let value = text.trim();
    (value.len() == 36).then(|| value.to_owned())
}
/// CLOCK_REALTIME seconds, for comparison against `written_at`/`expires_at`.
pub fn realtime_seconds() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0., |since| since.as_secs_f64())
}

/// The honest all-unknown rows for a configuration, used when no trustworthy
/// document exists. `display_name` carries the derived Tailscale hostname,
/// taken from [`StructuredConfiguration::hostnames`]: it is a public fact, so
/// a reader-minted row names the same node the owner would publish instead of
/// leaving the operator without a name.
pub fn configured_rows(cfg: &StructuredConfiguration) -> Vec<PublishedExitStatus> {
    cfg.configuration()
        .exits
        .iter()
        .zip(cfg.hostnames())
        .map(|(exit, (_, hostname))| {
            PublishedExitStatus::unknown(
                exit.id.clone(),
                Some(hostname.to_owned()),
                exit.mode.kind(),
                exit.enabled,
            )
        })
        .collect()
}

/// The complete public-only observation: derive the digest, read the document
/// if there is one, and judge it with the pure `assess`. `now` and `boot` are
/// parameters so the judgement is testable without a clock or a real boot.
pub fn assess_deployment(
    cfg: &StructuredConfiguration,
    root: &PublicRoot,
    now: f64,
    boot: Option<&str>,
) -> Assessment {
    let digest = deployment_digest(&cfg.configuration().deployment_id);
    let document = match root.read_status(&digest) {
        Ok(document) => document,
        Err(error) => return Assessment::absent(read_reason(error), configured_rows(cfg)),
    };
    // Without this boot's id, nothing in the document can be trusted as fresh.
    let Some(boot) = boot else {
        return Assessment::absent(StatusReason::StatusBootMismatch, configured_rows(cfg));
    };
    assess(&document, now, boot, &digest)
}
/// `assess_deployment` against the live clocks.
pub fn observe(cfg: &StructuredConfiguration, root: &PublicRoot) -> Assessment {
    assess_deployment(cfg, root, realtime_seconds(), boot_id().as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;
    use vprouter_core::config::Configuration;

    /// A disposable fixture tree owned by the running user. Nothing outside it
    /// is created, and it is removed on drop.
    struct Tree(PathBuf);
    impl Tree {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "vprouter-status-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .expect("clock")
                    .as_nanos()
            ));
            std::fs::create_dir(&path).expect("fixture");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
                .expect("fixture");
            Self(path)
        }
        fn root(&self) -> PublicRoot {
            PublicRoot::for_tests(self.0.clone())
        }
        /// Create `<root>/<digest>/status.json` with the given bytes and mode.
        fn publish(&self, digest: &str, bytes: &[u8], file_mode: u32, dir_mode: u32) -> PathBuf {
            let directory = self.0.join(digest);
            if !directory.exists() {
                std::fs::create_dir(&directory).expect("fixture");
            }
            let path = directory.join("status.json");
            std::fs::write(&path, bytes).expect("fixture");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(file_mode))
                .expect("fixture");
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(dir_mode))
                .expect("fixture");
            path
        }
    }
    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
            for entry in std::fs::read_dir(&self.0).into_iter().flatten().flatten() {
                let _ =
                    std::fs::set_permissions(entry.path(), std::fs::Permissions::from_mode(0o755));
            }
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const FIXTURE_BOOT: &str = "01234567-89ab-cdef-0123-456789abcdef";
    fn public_config() -> StructuredConfiguration {
        crate::parse_public_configuration(br#"{"schema_version":2,"deployment_id":"test","site":"site","gateway_image":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","exits":[{"id":"direct","enabled":true,"state_dir":"/private/direct","mode":{"kind":"direct"}}],"dependency_adapters":[],"client_policies":[{"id":"client","exit_id":"direct","selected_node_id":"node1","mode":"direct","dependency_adapters":[]}]}"#).expect("fixture")
    }
    fn published(digest: &str) -> StatusDocument {
        StatusDocument {
            schema: status_document::SCHEMA,
            deployment: digest.to_owned(),
            invocation: "c".repeat(16),
            boot_id: FIXTURE_BOOT.into(),
            manager: ManagerName::Runit,
            written_at: 1_700_000_000.,
            expires_at: 1_700_000_045.,
            boot_seconds: 800.,
            phase: Phase::Ready,
            reason: None,
            supervised: true,
            exits: vec![PublishedExitStatus {
                exposure: Exposure::DirectExposed,
                phase: Phase::Ready,
                online: Field::verified(true, 700.),
                egress_ipv4: Field::verified(std::net::Ipv4Addr::new(203, 0, 113, 9), 700.),
                ..PublishedExitStatus::unknown(
                    "direct".into(),
                    Some("unsafe-direct-host-ip-site-exit".into()),
                    ExitMode::Direct,
                    true,
                )
            }],
        }
    }

    #[test]
    fn the_published_document_is_read_only_from_a_trusted_tree() {
        let cfg = public_config();
        let digest = deployment_digest(&cfg.configuration().deployment_id);
        let bytes = published(&digest).encode().expect("fixture");
        let tree = Tree::new();
        let root = tree.root();

        // No tree at all: honest absence, never a phase.
        assert_eq!(root.read_status(&digest), Err(Error::Unavailable));
        let absent = assess_deployment(&cfg, &root, 1_700_000_010., Some(FIXTURE_BOOT));
        assert_eq!(absent.reason, Some(StatusReason::OwnerNotRunning));
        assert_eq!(absent.phase, None);
        assert_eq!(absent.exit_code, 2);
        assert!(absent.exits[0].online.is_not_tested());
        assert_eq!(absent.exits[0].exposure, Exposure::DirectExposed);

        // 0700 directory, 0644 document: accepted and READY.
        let path = tree.publish(&digest, &bytes, 0o644, 0o700);
        assert_eq!(root.read_status(&digest).expect("read"), published(&digest));
        let fresh = assess_deployment(&cfg, &root, 1_700_000_010., Some(FIXTURE_BOOT));
        assert_eq!(fresh.phase, Some(Phase::Ready));
        assert!(fresh.ready && fresh.ok && fresh.supervised);
        assert_eq!(fresh.exit_code, 0);

        // A stale document, and a foreign boot, are never READY.
        for (now, boot, reason) in [
            (
                1_700_000_046.,
                Some(FIXTURE_BOOT),
                StatusReason::StatusStale,
            ),
            (
                1_700_000_010.,
                Some("fedcba98-7654-3210-fedc-ba9876543210"),
                StatusReason::StatusBootMismatch,
            ),
            (1_700_000_010., None, StatusReason::StatusBootMismatch),
        ] {
            let stale = assess_deployment(&cfg, &root, now, boot);
            assert_eq!(stale.phase, None, "{reason:?}");
            assert!(!stale.ready && !stale.ok, "{reason:?}");
            assert_eq!(stale.reason, Some(reason));
            assert!(stale.exits[0].online.is_not_tested());
        }

        // A group- or other-writable document is refused.
        for mode in [0o666, 0o664, 0o622] {
            tree.publish(&digest, &bytes, mode, 0o700);
            assert_eq!(
                root.read_status(&digest),
                Err(Error::UnsafePath),
                "accepted mode {mode:o}"
            );
        }
        // A deployment directory that is not 0700 is refused.
        for mode in [0o755, 0o750, 0o770, 0o701] {
            tree.publish(&digest, &bytes, 0o644, mode);
            assert_eq!(
                root.read_status(&digest),
                Err(Error::UnsafePath),
                "accepted dir mode {mode:o}"
            );
        }
        tree.publish(&digest, &bytes, 0o644, 0o700);

        // A malformed or oversize document is a typed failure, not a phase.
        tree.publish(&digest, b"{}", 0o644, 0o700);
        assert_eq!(root.read_status(&digest), Err(Error::InvalidSnapshot));
        assert_eq!(
            assess_deployment(&cfg, &root, 1_700_000_010., Some(FIXTURE_BOOT)).reason,
            Some(StatusReason::StatusMalformed)
        );
        tree.publish(
            &digest,
            &vec![b' '; PublicRoot::MAX_STATUS_BYTES + 1],
            0o644,
            0o700,
        );
        assert_eq!(root.read_status(&digest), Err(Error::TooLarge));

        // A document published for another deployment is refused.
        let foreign = published(&deployment_digest("other"));
        tree.publish(&digest, &foreign.encode().expect("fixture"), 0o644, 0o700);
        let mismatch = assess_deployment(&cfg, &root, 1_700_000_010., Some(FIXTURE_BOOT));
        assert_eq!(mismatch.reason, Some(StatusReason::StatusForeignDeployment));
        assert_eq!(mismatch.phase, None);

        // A hard-linked or symlinked document is refused.
        tree.publish(&digest, &bytes, 0o644, 0o700);
        let elsewhere = tree.0.join("copy.json");
        std::fs::hard_link(&path, &elsewhere).expect("fixture");
        assert_eq!(root.read_status(&digest), Err(Error::UnsafePath));
        std::fs::remove_file(&path).expect("fixture");
        std::os::unix::fs::symlink(&elsewhere, &path).expect("fixture");
        assert_eq!(root.read_status(&digest), Err(Error::Unavailable));

        // A malformed digest never reaches the filesystem.
        for bad in ["", "../etc", "ABCDEF", &"a".repeat(65)] {
            assert_eq!(root.read_status(bad), Err(Error::UnsafePath), "{bad}");
        }
    }

    #[test]
    fn the_public_loader_never_opens_a_profile() {
        // A Mullvad exit whose profile does not exist still validates as
        // public structure, which is exactly what `status` needs.
        let bytes = br#"{"schema_version":2,"deployment_id":"test","site":"site","gateway_image":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","exits":[{"id":"primary","enabled":true,"state_dir":"/private/primary","enrollment_key_file":"/private/absent.key","mode":{"kind":"mullvad","profile":"/private/absent.conf","expected_server":"de-fra-wg-404"}}],"dependency_adapters":[],"client_policies":[{"id":"client","exit_id":"primary","selected_node_id":"node1","mode":"protected","dependency_adapters":[]}]}"#;
        let public = crate::parse_public_configuration(bytes).expect("public structure");
        assert_eq!(public.configuration().exits.len(), 1);
        // The same bytes fail the protected loader, because the profile is
        // required there and cannot be read.
        assert!(crate::parse_configuration(bytes).is_err());
        let rows = configured_rows(&public);
        assert_eq!(rows[0].exit_id, "primary");
        // The derived hostname is a public fact, so a reader-minted row names
        // the node rather than reporting it as untested.
        assert_eq!(
            rows[0].display_name.as_deref(),
            Some("mullvad-site-exit-de-fra-wg-404")
        );
        assert_eq!(
            public.hostnames().collect::<Vec<_>>(),
            vec![("primary", "mullvad-site-exit-de-fra-wg-404")]
        );
        assert_eq!(rows[0].exposure, Exposure::ProtectedUnverified);
        assert!(rows[0].enrolled.is_not_tested());
    }

    fn config() -> ValidatedConfiguration {
        Configuration::parse(br#"{"schema_version":2,"deployment_id":"test","site":"site","gateway_image":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","exits":[{"id":"direct","enabled":true,"state_dir":"/private/direct","mode":{"kind":"direct"}}],"dependency_adapters":[],"client_policies":[{"id":"client","exit_id":"direct","selected_node_id":"node1","mode":"direct","dependency_adapters":[]}]}"#).unwrap().validate().unwrap()
    }
    const BOOT: &str = "01234567-1234-1234-1234-0123456789ab";
    fn snapshot(cfg: &ValidatedConfiguration) -> Snapshot {
        serde_json::from_value(serde_json::json!({"version":2,"binding":{"deployment_id":"test","exit_id":"direct","mode":"direct","generation":1,"node_id":"node1","display_name":cfg.exits()[0].hostname(),"expected_server":null,"config_fingerprint":config_fingerprint(cfg).unwrap(),"boot_id":BOOT},"sequence":1,"published_at":100.,"state":"READY","reason":null,
            "evidence":{"provider_ok":true,"structural_ok":true,"provider_at":100.0,"structural_at":100.0,"heartbeat_at":100.0,"handshake_age_seconds":null,"online":true,"policy_approved":true,"server":null,"node_id":"node1","egress":"8.8.8.8","verified_at":100.0,"dns":"not_tested","ipv6":"not_tested"}})).unwrap()
    }
    #[test]
    fn stale_wrong_boot_or_config_cannot_validate() {
        let cfg = config();
        let mut s = snapshot(&cfg);
        assert_eq!(
            validate_snapshot(&s, &cfg, 0, 1, 101.0, BOOT),
            Ok(Some(1.0))
        );
        assert_eq!(
            validate_snapshot(&s, &cfg, 0, 1, 145.0, BOOT),
            Err(Error::StaleSnapshot)
        );
        assert_eq!(
            validate_snapshot(&s, &cfg, 0, 1, 101.0, "otherboot"),
            Err(Error::SnapshotBindingMismatch)
        );
        s.binding.display_name = "old-name".into();
        assert_eq!(
            validate_snapshot(&s, &cfg, 0, 1, 101.0, BOOT),
            Err(Error::SnapshotBindingMismatch)
        );
        s = snapshot(&cfg);
        s.evidence.as_mut().unwrap().node_id = Some("forged-node".into());
        assert_eq!(
            validate_snapshot(&s, &cfg, 0, 1, 101.0, BOOT),
            Err(Error::InvalidSnapshot)
        );
        for change in ["deployment", "id", "mode", "server", "fingerprint"] {
            let mut s = snapshot(&cfg);
            match change {
                "deployment" => s.binding.deployment_id = "other".into(),
                "id" => s.binding.exit_id = "other".into(),
                "mode" => s.binding.mode = ExitMode::Mullvad,
                "server" => s.binding.expected_server = Some("de-fra-wg-404".into()),
                "fingerprint" => s.binding.config_fingerprint = "0".repeat(64),
                _ => unreachable!(),
            }
            assert_eq!(
                validate_snapshot(&s, &cfg, 0, 1, 101.0, BOOT),
                Err(Error::SnapshotBindingMismatch)
            );
        }
        s = snapshot(&cfg);
        s.evidence.as_mut().unwrap().policy_approved = false;
        assert_eq!(
            validate_snapshot(&s, &cfg, 0, 1, 101.0, BOOT),
            Err(Error::InvalidSnapshot)
        );
    }
    #[test]
    fn missing_health_never_yields_ready_and_direct_is_always_exposed() {
        let rows = status(&config());
        assert_eq!(rows[0].state, "NOT_TESTED");
        assert!(!rows[0].activation_ready);
        assert!(!rows[0].guard_runtime);
        assert_eq!(rows[0].exposure, "direct-exposed");
        let mut configuration = config().configuration().clone();
        configuration.exits[0].enabled = false;
        let disabled = configuration.validate().unwrap();
        let rows = status(&disabled);
        assert_eq!(rows[0].state, "disabled");
        assert_eq!(rows[0].exposure, "direct-exposed");
        assert_eq!(rows[0].source, "none");
    }
}
