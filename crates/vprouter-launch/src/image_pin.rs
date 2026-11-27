#![forbid(unsafe_code)]
//! Local image pin. A gateway image is built offline on the host that runs it,
//! so there is no registry, no signature and no upstream name to trust: the
//! only durable statement about which bytes were reviewed is the record this
//! module writes once at install time and re-reads on every admission.
//!
//! The record lives at `/var/lib/vprouter-v2/<content hex>/image.json`,
//! root-owned and 0600, and holds exactly the four identifiers the offline
//! build can produce (`tools/image/pin_record.py`):
//!
//! * `image_id` — what `docker image inspect .Id` reports. On Docker 29.8 with
//!   the containerd image store this is the OCI *manifest* digest, equal to
//!   `.Descriptor.digest`; with the classic store it is the config digest.
//!   Either way it is the value the daemon keeps reporting, so it is compared
//!   with the live image on every admission.
//! * `config_digest` — the image config blob's digest. It is NOT reachable
//!   through the read-only Docker API under the containerd store, so it is
//!   never re-derived here. It is an install-time binding whose only
//!   protection is that the record is immutable (exclusive create; a second
//!   write must be byte-identical). It is reported onward so that a change is
//!   visible rather than silently absorbed.
//! * `repo_digests` — compared field for field with the live image, so a
//!   retag, a push or a pull cannot quietly widen this image's identity.
//! * `bundle_sha256` — `sha256(docs/rust-v2/programs-<arch>.json)`, i.e.
//!   `ReviewedBundle::digest()`. This is what ties the image to the reviewed
//!   program set rather than to whatever the local daemon happens to hold.
//!
//! Nothing here grants admission. `verify_local_pin` returns evidence that the
//! live image still matches an immutable local record; the container, process,
//! namespace and cgroup checks are unchanged and still have to pass.
use super::{
    Error, Result,
    spec::{LaunchSpec, StagingEvidence},
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use vprouter_linux::{
    docker::LaunchImage,
    storage::{self, Kind},
};

/// Root of the per-image pin directories. The installer creates
/// `<DIRECTORY>/<content hex>/` as a root-owned directory; this module never
/// creates a parent, because `storage::write_plan` deliberately cannot.
pub(crate) const DIRECTORY: &str = "/var/lib/vprouter-v2";
const NAME: &str = "image.json";
/// A record is five short fields; anything larger is not this record.
const LIMIT: usize = 4 * 1024;
/// A local image carries at most one synthesized repo digest per tag. A longer
/// list means the image was pushed or retagged after it was pinned.
const MAX_REPO_DIGESTS: usize = 4;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PinRecord {
    pub(crate) schema: u32,
    pub(crate) image_id: String,
    pub(crate) config_digest: String,
    pub(crate) repo_digests: Vec<String>,
    pub(crate) bundle_sha256: String,
}
/// What `verify_local_pin` proved: an immutable root-owned record naming this
/// exact live image and the reviewed bundle it was built from. WP-B's
/// `ImagePin::LocalPin` is minted from one of these and from nothing else.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct LocalPin {
    pub(crate) record_path: PathBuf,
    pub(crate) config_digest: String,
}

fn content_digest(s: &str) -> bool {
    s.strip_prefix("sha256:").is_some_and(super::spec::digest)
}
impl PinRecord {
    /// Build the record the offline build's JSON describes. Every field is
    /// validated here, so a record that reaches disk is already well formed.
    pub(crate) fn new(
        image_id: &str,
        config_digest: &str,
        repo_digests: &[&str],
        bundle_sha256: &str,
    ) -> Result<Self> {
        let value = Self {
            schema: 1,
            image_id: image_id.to_owned(),
            config_digest: config_digest.to_owned(),
            repo_digests: repo_digests.iter().map(|s| (*s).to_owned()).collect(),
            bundle_sha256: bundle_sha256.to_owned(),
        };
        value.validate()?;
        Ok(value)
    }
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > LIMIT {
            return Err(Error::TooLarge);
        }
        let value: Self = serde_json::from_slice(bytes).map_err(|_| Error::InvalidSpec)?;
        value.validate()?;
        Ok(value)
    }
    fn validate(&self) -> Result<()> {
        if self.schema != 1
            || !content_digest(&self.image_id)
            || !content_digest(&self.config_digest)
            || !super::spec::digest(&self.bundle_sha256)
            || self.repo_digests.len() > MAX_REPO_DIGESTS
            || !self.repo_digests.iter().all(|r| super::spec::image_ref(r))
        {
            return Err(Error::InvalidSpec);
        }
        Ok(())
    }
    /// The canonical encoding. Idempotent writes are decided by exact bytes, so
    /// the field order is the struct's own declaration order and nothing else,
    /// and a decode of these bytes must reproduce this value.
    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut bytes = serde_json::to_vec(self).map_err(|_| Error::InvalidSpec)?;
        bytes.push(b'\n');
        if bytes.len() > LIMIT {
            return Err(Error::TooLarge);
        }
        if Self::parse(&bytes)? != *self {
            return Err(Error::InvalidSpec);
        }
        Ok(bytes)
    }
}

/// `<DIRECTORY>/<content hex>/image.json` for one content ID. The directory
/// component is the image's own digest, so a record can never be read for a
/// different image than the one being admitted.
pub(crate) fn path(content_id: &str) -> Result<PathBuf> {
    let hex = content_id
        .strip_prefix("sha256:")
        .filter(|hex| super::spec::digest(hex))
        .ok_or(Error::InvalidSpec)?;
    Ok(Path::new(DIRECTORY).join(hex).join(NAME))
}

/// Install-time writer. Exclusive create only, so a record is written once and
/// never updated: a second write of the same bytes is accepted as idempotent,
/// and a second write of *different* bytes is a hard failure rather than an
/// overwrite. The parent directory must already exist and be root-owned, and
/// `storage::write_plan` creates the file 0600.
pub(crate) fn write(content_id: &str, record: &PinRecord) -> Result<PathBuf> {
    let bytes = record.encode()?;
    let path = path(content_id)?;
    if record.image_id != content_id {
        return Err(Error::ImageMismatch);
    }
    match storage::write_plan(&path, &bytes) {
        Ok(()) => Ok(path),
        Err(vprouter_linux::Error::OutputExistsOrUnsafe) => {
            // Parse before comparing, so an existing file that is not a record
            // at all is refused as malformed rather than as a mismatch.
            let found = read_bytes(&path)?;
            PinRecord::parse(&found)?;
            if found != bytes {
                return Err(Error::ImageMismatch);
            }
            Ok(path)
        }
        Err(_) => Err(Error::UnsafeInput),
    }
}

fn read_bytes(path: &Path) -> Result<Vec<u8>> {
    // SecretFile: root-owned, no group or other bits, regular file. The record
    // is not secret, but it must be exactly as privileged as the admission
    // that depends on it.
    storage::read(path, Kind::SecretFile, LIMIT).map_err(|_| Error::UnsafeInput)
}

/// Re-verify the local pin for one admission. This runs on every admission and
/// not once at install: the record is read fresh from disk, the live image is
/// compared with it field by field, and the reviewed bundle is recomputed from
/// the embedded manifest.
pub(crate) fn verify_local_pin(
    spec: &LaunchSpec,
    stage: &StagingEvidence,
    image: &LaunchImage,
) -> Result<LocalPin> {
    let path = path(&stage.content_id)?;
    let record = PinRecord::parse(&read_bytes(&path)?)?;
    verify(spec, stage, image, &record)?;
    Ok(LocalPin {
        record_path: path,
        config_digest: record.config_digest,
    })
}

/// The same comparison as `verify_local_pin`, with a record the caller has
/// already read through `read_record`. The confined inspect child cannot open
/// a file (its filter admits only its Docker sockets and its channel), so the
/// owner reads the record before the fork and the child applies this pure
/// policy to the live image it fetched.
pub(crate) fn verify_record(
    spec: &LaunchSpec,
    stage: &StagingEvidence,
    image: &LaunchImage,
    record: &PinRecord,
) -> Result<()> {
    verify(spec, stage, image, record)
}

/// The root-owned record for `content_id`, read and validated. `NotFound` is
/// kept apart so a host with no local pin refuses as such, not as unsafe.
pub(crate) fn read_record(content_id: &str) -> Result<Option<PinRecord>> {
    let path = path(content_id)?;
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(Error::UnsafeInput),
        Ok(_) => PinRecord::parse(&read_bytes(&path)?).map(Some),
    }
}

/// The whole comparison, with the record supplied by the caller. Separated so
/// that the policy is testable without a root-owned filesystem.
fn verify(
    spec: &LaunchSpec,
    stage: &StagingEvidence,
    image: &LaunchImage,
    record: &PinRecord,
) -> Result<()> {
    record.validate()?;
    spec.bind_staging(stage)?;
    let bundle = super::programs::ReviewedBundle::current()?;
    let (init_sha256, init_bytes) = bundle.init()?;
    if record.image_id != stage.content_id || image.id != stage.content_id {
        return Err(Error::ImageMismatch);
    }
    // Field for field, in order: a pushed or retagged image reports a
    // different list and is refused rather than accepted as "also this image".
    if record.repo_digests.len() != image.repo_digests.len()
        || !record
            .repo_digests
            .iter()
            .zip(&image.repo_digests)
            .all(|(pinned, live)| live == pinned)
    {
        return Err(Error::ImageMismatch);
    }
    // The spec's reference must name this pinned image. A repo digest names
    // the *manifest*, which under the classic image store is not the `Id`
    // being compared above, so the reference is matched against the pinned
    // list; only an image store that synthesizes no repo digest at all falls
    // back to the content ID itself.
    let named = record
        .repo_digests
        .iter()
        .filter(|r| *r == &spec.image_ref)
        .count();
    if named != 1
        && !(record.repo_digests.is_empty()
            && spec.image_ref.ends_with(&format!("@{}", stage.content_id)))
    {
        return Err(Error::ImageMismatch);
    }
    // The image is pinned to the reviewed bundle, and the staged artifact is
    // the reviewed gateway pid 1 out of that same bundle.
    if record.bundle_sha256 != bundle.digest()
        || stage.artifact_sha256 != init_sha256
        || stage.artifact_size != init_bytes
    {
        return Err(Error::ExecutableMismatch);
    }
    if image.os != "linux" || image.architecture != stage.architecture {
        return Err(Error::UnsupportedPlatform);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::programs::ReviewedBundle;
    use super::*;

    const CONFIG: &str = "sha256:c1aab72df6fbb2735fff64be3f254b23d264702f73098a2f62e460d9fca1f270";

    fn bundle_digest() -> String {
        ReviewedBundle::current().unwrap().digest().to_owned()
    }
    /// A gateway admission as the staging producer mints it: the staged
    /// artifact is the reviewed gateway pid 1 and the spec names the image by
    /// its locally synthesized repo digest.
    fn fixture() -> (LaunchSpec, StagingEvidence, LaunchImage, PinRecord) {
        let bundle = ReviewedBundle::current().unwrap();
        let (sha256, bytes) = bundle.init().unwrap();
        let (mut spec, mut stage) = super::super::tests::fixture();
        spec.image_ref = format!("vprouter-v2-local/gateway@sha256:{}", "b".repeat(64));
        spec.worker_sha256 = sha256.to_owned();
        stage.image_ref = spec.image_ref.clone();
        stage.artifact_kind = "vprouter_gateway_v1".into();
        stage.artifact_sha256 = sha256.to_owned();
        stage.artifact_size = bytes;
        let image = LaunchImage {
            id: stage.content_id.clone().into(),
            repo_digests: vec![spec.image_ref.clone().into()],
            os: "linux".into(),
            architecture: stage.architecture.clone().into(),
        };
        let record = PinRecord::new(
            &stage.content_id,
            CONFIG,
            &[&spec.image_ref],
            bundle.digest(),
        )
        .unwrap();
        (spec, stage, image, record)
    }
    #[test]
    fn a_record_round_trips_through_its_own_canonical_bytes() {
        let (.., record) = fixture();
        let bytes = record.encode().unwrap();
        assert_eq!(PinRecord::parse(&bytes).unwrap(), record);
        assert!(bytes.ends_with(b"}\n"));
        assert!(PinRecord::parse(br#"{"schema":1,"extra":1}"#).is_err());
        let mut wrong = record.clone();
        wrong.schema = 2;
        assert!(PinRecord::parse(&serde_json::to_vec(&wrong).unwrap()).is_err());
        assert_eq!(
            PinRecord::parse(&vec![b'x'; LIMIT + 1]),
            Err(Error::TooLarge)
        );
    }
    #[test]
    fn identifiers_must_be_complete_digests_and_well_formed_references() {
        let (spec, stage, ..) = fixture();
        let id = stage.content_id.clone();
        let repo = spec.image_ref.clone();
        let short = &id[..id.len() - 1];
        for (image_id, config, repo_digest, bundle) in [
            (short, CONFIG, repo.as_str(), bundle_digest()),
            (id.as_str(), short, repo.as_str(), bundle_digest()),
            (&id[7..], CONFIG, repo.as_str(), bundle_digest()),
            (id.as_str(), CONFIG, "gateway:latest", bundle_digest()),
            (
                id.as_str(),
                CONFIG,
                repo.as_str(),
                "not-a-digest".to_owned(),
            ),
        ] {
            assert!(PinRecord::new(image_id, config, &[repo_digest], &bundle).is_err());
        }
        let many = [repo.as_str(); MAX_REPO_DIGESTS + 1];
        assert!(PinRecord::new(&id, CONFIG, &many, &bundle_digest()).is_err());
        // No repo digest at all is a legal image-store shape.
        assert!(PinRecord::new(&id, CONFIG, &[], &bundle_digest()).is_ok());
    }
    #[test]
    fn the_record_path_is_derived_from_the_content_id_alone() {
        let id = "sha256:".to_owned() + &"a".repeat(64);
        assert_eq!(
            path(&id).unwrap(),
            Path::new(DIRECTORY).join("a".repeat(64)).join(NAME)
        );
        for bad in [
            String::new(),
            "sha256:".to_owned(),
            "a".repeat(64),
            "sha512:".to_owned() + &"a".repeat(64),
            "sha256:".to_owned() + &"A".repeat(64),
            "sha256:".to_owned() + &"a".repeat(63) + "/..",
        ] {
            assert!(path(&bad).is_err());
        }
    }
    #[test]
    fn a_pin_binds_the_live_image_the_spec_and_the_reviewed_bundle() {
        let (spec, stage, image, record) = fixture();
        verify(&spec, &stage, &image, &record).unwrap();

        // The record must name the admitted content, not another image.
        let mut other = record.clone();
        other.image_id = "sha256:".to_owned() + &"b".repeat(64);
        assert_eq!(
            verify(&spec, &stage, &image, &other),
            Err(Error::ImageMismatch)
        );
        // The live image's own id must agree as well.
        let mut live = LaunchImage {
            id: ("sha256:".to_owned() + &"b".repeat(64)).into(),
            repo_digests: image.repo_digests.clone(),
            os: "linux".into(),
            architecture: stage.architecture.clone().into(),
        };
        assert_eq!(
            verify(&spec, &stage, &live, &record),
            Err(Error::ImageMismatch)
        );
        // An extra repo digest on either side is a widened identity.
        live.id = stage.content_id.clone().into();
        live.repo_digests.push(spec.image_ref.clone().into());
        assert_eq!(
            verify(&spec, &stage, &live, &record),
            Err(Error::ImageMismatch)
        );
        let mut pushed = record.clone();
        pushed
            .repo_digests
            .push("registry.example/gateway@sha256:".to_owned() + &"c".repeat(64));
        assert_eq!(
            verify(&spec, &stage, &image, &pushed),
            Err(Error::ImageMismatch)
        );
        // A record pinned to another reviewed bundle cannot admit this image.
        let mut stale = record.clone();
        stale.bundle_sha256 = "d".repeat(64);
        assert_eq!(
            verify(&spec, &stage, &image, &stale),
            Err(Error::ExecutableMismatch)
        );
        // Platform mismatch is reported as such, not as an identity mismatch.
        let foreign = LaunchImage {
            id: stage.content_id.clone().into(),
            repo_digests: image.repo_digests.clone(),
            os: "windows".into(),
            architecture: stage.architecture.clone().into(),
        };
        assert_eq!(
            verify(&spec, &stage, &foreign, &record),
            Err(Error::UnsupportedPlatform)
        );
    }
    #[test]
    fn a_store_without_repo_digests_still_has_to_name_this_content() {
        let (mut spec, mut stage, mut image, _) = fixture();
        spec.image_ref = format!("vprouter-v2-local/gateway@{}", stage.content_id);
        stage.image_ref = spec.image_ref.clone();
        image.repo_digests.clear();
        let record = PinRecord::new(
            &stage.content_id,
            CONFIG,
            &[],
            ReviewedBundle::current().unwrap().digest(),
        )
        .unwrap();
        verify(&spec, &stage, &image, &record).unwrap();
        // Any other name, even a well formed one, is not this image.
        let (mut elsewhere, mut staged, ..) = fixture();
        elsewhere.image_ref = format!("vprouter-v2-local/gateway@sha256:{}", "e".repeat(64));
        staged.image_ref = elsewhere.image_ref.clone();
        assert_eq!(
            verify(&elsewhere, &staged, &image, &record),
            Err(Error::ImageMismatch)
        );
    }
}
