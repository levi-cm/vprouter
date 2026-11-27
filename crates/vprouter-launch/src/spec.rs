#![forbid(unsafe_code)]
use super::{Error, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use vprouter_core::allocation::{AllocationRecord, ExitAllocation};
use vprouter_linux::storage::{self, Kind};

pub(super) const WORKER: &str = "/usr/local/bin/vprouter-worker";
pub(super) const LIMIT: usize = 64 * 1024 * 1024;
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchSpec {
    pub(super) schema_version: u32,
    pub(super) allocation: AllocationRecord,
    pub(super) generation: u64,
    pub(super) exit: ExitAllocation,
    pub(super) container_id: String,
    pub(super) started_at: String,
    pub(super) process_start_time: u64,
    pub(super) image_ref: String,
    pub(super) worker_sha256: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StagingEvidence {
    pub(super) schema_version: u32,
    pub(super) image_ref: String,
    pub(super) content_id: String,
    pub(super) os: String,
    pub(super) architecture: String,
    pub(super) artifact_kind: String,
    pub(super) artifact_path: PathBuf,
    pub(super) artifact_sha256: String,
    pub(super) artifact_size: u64,
    pub(super) worker_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) execution_policy_sha256: Option<String>,
}
pub(super) fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}
pub(super) fn image_ref(s: &str) -> bool {
    s.split_once("@sha256:").is_some_and(|(name, hash)| {
        !name.is_empty()
            && name.len() < 192
            && name
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"/._-:".contains(&c))
            && digest(hash)
    })
}
pub(super) fn safe_absolute(path: &Path) -> bool {
    path.to_str().is_some_and(|s| {
        s.starts_with('/')
            && s.len() <= 4096
            && !s.chars().any(char::is_control)
            && s.split('/')
                .skip(1)
                .all(|s| !s.is_empty() && s != "." && s != "..")
    })
}
fn read(path: &Path) -> Result<Vec<u8>> {
    storage::read(path, Kind::SecretFile, 512 * 1024).map_err(|_| Error::UnsafeInput)
}
impl LaunchSpec {
    pub fn load(path: &Path) -> Result<Self> {
        Self::parse(&read(path)?)
    }
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > 512 * 1024 {
            return Err(Error::TooLarge);
        }
        let spec: Self = serde_json::from_slice(bytes).map_err(|_| Error::InvalidSpec)?;
        spec.validate()?;
        Ok(spec)
    }
    pub(super) fn validate(&self) -> Result<()> {
        self.allocation
            .validate(&self.allocation.deployment_id, &[])
            .map_err(|_| Error::AllocationMismatch)?;
        if self.generation != self.allocation.generation
            || !self.allocation.exits.contains(&self.exit)
        {
            return Err(Error::AllocationMismatch);
        }
        if self.schema_version != 1
            || !digest(&self.container_id)
            || !digest(&self.worker_sha256)
            || !image_ref(&self.image_ref)
            || self.process_start_time == 0
            || !valid_start(&self.started_at)
        {
            return Err(Error::InvalidSpec);
        }
        Ok(())
    }
    pub(super) fn bind_staging(&self, staging: &StagingEvidence) -> Result<()> {
        self.validate()?;
        if self.image_ref != staging.image_ref || self.worker_sha256 != staging.artifact_sha256 {
            return Err(Error::ImageMismatch);
        }
        Ok(())
    }
}
pub(super) fn valid_start(s: &str) -> bool {
    // Docker RFC3339 UTC timestamp, exact comparison remains mandatory.
    let b = s.as_bytes();
    if b.len() < 20
        || b.len() > 35
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[b.len() - 1] != b'Z'
    {
        return false;
    }
    b.iter().enumerate().all(|(i, c)| match i {
        4 | 7 | 10 | 13 | 16 => true,
        i if i == b.len() - 1 => true,
        19 if b.len() > 20 => *c == b'.',
        _ => c.is_ascii_digit(),
    })
}
impl StagingEvidence {
    pub fn load(path: &Path) -> Result<Self> {
        Self::parse(&read(path)?)
    }
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let value = Self::decode(bytes)?;
        if value.artifact_kind != "vprouter_worker_v1" {
            return Err(Error::ExecutableMismatch);
        }
        // No worker implementation/staging integration exists yet. An operator
        // cannot turn arbitrary root-owned bytes into production worker evidence.
        Err(Error::LaunchUnavailable)
    }
    /// The owner-staged gateway evidence (start step 6b), read back by the
    /// guard through `GuardOwner::staging`. Only the one kind this runtime
    /// mints for itself is accepted, and only for the reviewed bundle's own
    /// gateway pid 1: what `StagingProducer::evidence` writes and nothing
    /// else. `parse` still refuses every operator-supplied kind.
    pub(super) fn load_staged(path: &Path) -> Result<Self> {
        Self::parse_staged(&read(path)?)
    }
    pub(super) fn parse_staged(bytes: &[u8]) -> Result<Self> {
        let value = Self::decode(bytes)?;
        let bundle = super::programs::ReviewedBundle::current()?;
        let (sha256, size) = bundle.init()?;
        if value.artifact_kind != GATEWAY_KIND
            || value.artifact_path != Path::new(WORKER)
            || value.artifact_sha256 != sha256
            || value.artifact_size != size
            || value.execution_policy_sha256.is_some()
        {
            return Err(Error::ExecutableMismatch);
        }
        Ok(value)
    }
    fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > 512 * 1024 {
            return Err(Error::TooLarge);
        }
        let v: Self = serde_json::from_slice(bytes).map_err(|_| Error::InvalidSpec)?;
        if v.schema_version != 1
            || !image_ref(&v.image_ref)
            || !v.content_id.strip_prefix("sha256:").is_some_and(digest)
            || v.os != "linux"
            || !matches!(v.architecture.as_str(), "amd64" | "arm64")
            || !safe_absolute(&v.artifact_path)
            || !digest(&v.artifact_sha256)
            || v.artifact_size < 64
            || v.artifact_size > LIMIT as u64
            || v.execution_policy_sha256
                .as_ref()
                .is_some_and(|s| !digest(s))
            || v.worker_path != WORKER
        {
            return Err(Error::InvalidSpec);
        }
        let arch = if cfg!(target_arch = "x86_64") {
            "amd64"
        } else if cfg!(target_arch = "aarch64") {
            "arm64"
        } else {
            return Err(Error::UnsupportedPlatform);
        };
        if v.architecture != arch {
            return Err(Error::UnsupportedPlatform);
        }
        Ok(v)
    }
    #[cfg(test)]
    pub(super) fn load_probe(path: &Path) -> Result<Self> {
        let v = Self::decode(&read(path)?)?;
        if v.artifact_kind != "synthetic_static_probe_v1" {
            return Err(Error::ExecutableMismatch);
        }
        Ok(v)
    }
    #[cfg(test)]
    pub(super) fn load_actual_gateway(path: &Path) -> Result<Self> {
        Self::parse_actual_gateway(&read(path)?)
    }
    #[cfg(test)]
    pub(super) fn parse_actual_gateway(bytes: &[u8]) -> Result<Self> {
        let value = Self::decode(bytes)?;
        let bundle = super::programs::ReviewedBundle::current()?;
        let (sha256, size) = bundle.init()?;
        if value.artifact_kind != "actual_gateway_lab_v1"
            || value.image_ref != format!("vprouter-v2-lab@{}", value.content_id)
            || value.artifact_path
                != Path::new(&format!(
                    "/var/lib/vprouter-v2-lab/task8b2-{sha256}.gateway-init"
                ))
            || value.artifact_sha256 != sha256
            || value.artifact_size != size
            || value.execution_policy_sha256.is_some()
        {
            return Err(Error::ExecutableMismatch);
        }
        // This is only the inert, immutable test image's staging declaration.
        // The fixed query and native process checks still verify actual bytes;
        // no production staging or placement authority is minted here.
        Ok(value)
    }
}

/// The only product kind this runtime mints for itself. It is produced in
/// process after the confined lifecycle child has started the container, from
/// the reviewed bundle and the verified image identity, and never by reading
/// operator-supplied bytes: `StagingEvidence::parse` still refuses every kind
/// it is given, this one included.
// WP-B wires the producer into the admission path; until then nothing in this
// crate constructs it, and the tests below are the only callers.
#[allow(dead_code)]
pub(super) const GATEWAY_KIND: &str = "vprouter_gateway_v1";

/// Mints the staging evidence and launch spec for one started gateway
/// container. Every field is derived, not accepted: the producer takes the
/// allocation it was admitted under, the image identity the confined query
/// child read back, and nothing else.
#[allow(dead_code)]
pub(super) struct StagingProducer {
    allocation: AllocationRecord,
    exit: ExitAllocation,
    image_ref: String,
    content_id: String,
    architecture: &'static str,
    artifact_sha256: String,
    artifact_size: u64,
}
#[allow(dead_code)]
impl StagingProducer {
    /// `image_ref` and `content_id` are the values the verifying query child
    /// read from Docker for the image that was actually created from; the
    /// artifact is the reviewed gateway pid 1 inside that image.
    pub(super) fn new(
        allocation: &AllocationRecord,
        exit: &ExitAllocation,
        reference: &str,
        content_id: &str,
    ) -> Result<Self> {
        let architecture = if cfg!(target_arch = "x86_64") {
            "amd64"
        } else if cfg!(target_arch = "aarch64") {
            "arm64"
        } else {
            return Err(Error::UnsupportedPlatform);
        };
        if !allocation.exits.contains(exit) {
            return Err(Error::AllocationMismatch);
        }
        let bundle = super::programs::ReviewedBundle::current()?;
        let (artifact_sha256, artifact_size) = bundle.init()?;
        if !image_ref(reference) || !content_id.strip_prefix("sha256:").is_some_and(digest) {
            return Err(Error::ImageMismatch);
        }
        Ok(Self {
            allocation: allocation.clone(),
            exit: exit.clone(),
            image_ref: reference.to_owned(),
            content_id: content_id.to_owned(),
            architecture,
            artifact_sha256: artifact_sha256.to_owned(),
            artifact_size,
        })
    }
    /// The staging evidence for this product. The value is round-tripped
    /// through the same `decode` every on-disk declaration must pass, so the
    /// producer cannot drift away from the verifier; what it may not do is
    /// reach `parse`, which is the only entry point an operator controls.
    pub(super) fn evidence(&self) -> Result<StagingEvidence> {
        let value = StagingEvidence {
            schema_version: 1,
            image_ref: self.image_ref.clone(),
            content_id: self.content_id.clone(),
            os: "linux".into(),
            architecture: self.architecture.into(),
            artifact_kind: GATEWAY_KIND.into(),
            // The gateway worker is the image's own reviewed pid 1 at this
            // path. Nothing is bind-mounted over it, which is why the created
            // container carries no binds and no mounts at all.
            artifact_path: PathBuf::from(WORKER),
            artifact_sha256: self.artifact_sha256.clone(),
            artifact_size: self.artifact_size,
            worker_path: WORKER.into(),
            execution_policy_sha256: None,
        };
        let decoded =
            StagingEvidence::decode(&serde_json::to_vec(&value).map_err(|_| Error::InvalidSpec)?)?;
        if decoded.artifact_kind != GATEWAY_KIND {
            return Err(Error::ExecutableMismatch);
        }
        Ok(decoded)
    }
    /// The launch spec for the container the confined child created and
    /// started. `container_id`, `started_at` and `process_start_time` are the
    /// values read back by the verifying query child, so an unstarted or
    /// substituted container cannot produce a spec at all.
    pub(super) fn spec(
        &self,
        container_id: &str,
        started_at: &str,
        process_start_time: u64,
    ) -> Result<LaunchSpec> {
        let spec = LaunchSpec {
            schema_version: 1,
            allocation: self.allocation.clone(),
            generation: self.allocation.generation,
            exit: self.exit.clone(),
            container_id: container_id.to_owned(),
            started_at: started_at.to_owned(),
            process_start_time,
            image_ref: self.image_ref.clone(),
            worker_sha256: self.artifact_sha256.clone(),
        };
        spec.bind_staging(&self.evidence()?)?;
        Ok(spec)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn producer() -> (StagingProducer, String) {
        let allocation = super::super::tests::record();
        let exit = allocation.exits[0].clone();
        let content_id = format!("sha256:{}", "d".repeat(64));
        let reference = format!("vprouter-v2-local/gateway@sha256:{}", "b".repeat(64));
        (
            StagingProducer::new(&allocation, &exit, &reference, &content_id).unwrap(),
            content_id,
        )
    }
    #[test]
    fn the_producer_mints_exactly_one_product_kind_and_disk_bytes_stay_refused() {
        let (producer, content_id) = producer();
        let evidence = producer.evidence().unwrap();
        let bundle = super::super::programs::ReviewedBundle::current().unwrap();
        let (sha256, size) = bundle.init().unwrap();
        assert_eq!(evidence.artifact_kind, GATEWAY_KIND);
        assert_eq!(evidence.content_id, content_id);
        assert_eq!(evidence.artifact_path, Path::new(WORKER));
        assert_eq!(evidence.worker_path, WORKER);
        assert_eq!(evidence.artifact_sha256, sha256);
        assert_eq!(evidence.artifact_size, size);
        assert!(evidence.execution_policy_sha256.is_none());

        // The same bytes handed back as an operator-supplied declaration are
        // still refused: minting is in-process authority only.
        let bytes = serde_json::to_vec(&evidence).unwrap();
        assert_eq!(
            StagingEvidence::parse(&bytes).err().unwrap(),
            Error::ExecutableMismatch
        );
        let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        value["artifact_kind"] = "vprouter_worker_v1".into();
        assert_eq!(
            StagingEvidence::parse(&serde_json::to_vec(&value).unwrap())
                .err()
                .unwrap(),
            Error::LaunchUnavailable
        );
        // And the shape itself is the one every on-disk declaration must pass.
        assert!(StagingEvidence::decode(&bytes).is_ok());
    }
    #[test]
    fn a_minted_spec_binds_its_own_evidence_and_the_started_container() {
        let (producer, _) = producer();
        let id = "a".repeat(64);
        let started = "2026-11-18T09:15:00.000000001Z";
        let spec = producer.spec(&id, started, 4242).unwrap();
        spec.bind_staging(&producer.evidence().unwrap()).unwrap();
        assert_eq!(spec.container_id, id);
        assert_eq!(spec.worker_sha256, producer.artifact_sha256);
        // A container that was never started, or whose identity is not a full
        // Docker ID, cannot produce a spec.
        for (container, started_at, start_time) in [
            (id.as_str(), started, 0),
            ("short", started, 4242),
            (id.as_str(), "yesterday", 4242),
        ] {
            assert_eq!(
                producer
                    .spec(container, started_at, start_time)
                    .err()
                    .unwrap(),
                Error::InvalidSpec
            );
        }
    }
    #[test]
    fn a_producer_needs_a_live_allocation_and_a_content_addressed_image() {
        let allocation = super::super::tests::record();
        let exit = allocation.exits[0].clone();
        let content_id = format!("sha256:{}", "d".repeat(64));
        let reference = format!("vprouter-v2-local/gateway@sha256:{}", "b".repeat(64));
        let bare = "d".repeat(64);
        for (reference, content) in [
            ("vprouter-v2-local/gateway:latest", content_id.as_str()),
            ("vprouter-v2-local/gateway", content_id.as_str()),
            (reference.as_str(), bare.as_str()),
            (reference.as_str(), "sha256:short"),
        ] {
            assert_eq!(
                StagingProducer::new(&allocation, &exit, reference, content)
                    .err()
                    .unwrap(),
                Error::ImageMismatch
            );
        }
    }
}
