//! The product custody chain (W4-C, D8): [`ProductChain`] implements the
//! frozen [`Chain`] over the guard-side [`Spine`].
//!
//! * **Bootstrap** runs the spine for real: journal binding, the protected
//!   configuration (re-read here, bound to the deployment digest and the
//!   spec's allocation), the protected profiles, and the allocation store
//!   lock the guard takes and keeps (P55 §2.3). The custody entry itself
//!   (`PendingValidation::initial` → `PendingBootstrap`) needs the owner's
//!   `Rc<OwnerDomain>`, so the step ends `Unavailable(OwnerCustody)` with the
//!   lock HELD (request G1 in guard-lifecycle.md, "W4-C requests").
//! * **Activation** needs a `BootstrappedOwner`, which only the custody entry
//!   creates: `Unavailable(Custody)`. Its RetainedCustody inputs exist
//!   (`Verified::take_move` in `kernel::{host_link, wireguard_role}`,
//!   `Enforcement::adopt`, `HostAuthority::admit_member`) and are exercised
//!   by `activation_lab`; handing them to the guard is requests G2-G3.
//! * **Operation** needs an `ActivatedOwner` and an `OperationalBundle`
//!   whose `&'g mut Enforcement` the activated custody owns: request G4.
//! * **enroll_image** is the reviewed image, unchanged.
//! * **stop**: before a ladder exists the chain holds only the store lock,
//!   released at `DaemonStop` (the last chain stage before the
//!   container). Everything else is `Absent`: the chain created nothing.
use super::super::programs::ReviewedBundle;
use super::super::{LaunchSpec, Result, StagingEvidence, audit::AuditAuthority};
use super::engine::{Advance, Seam, Step, StepError, StopStage, Stopped};
use super::product::{Chain, EnrollImage, Ladder, Owner, reviewed_enroll_image};
use super::spine::Spine;
use std::path::{Path, PathBuf};

pub(crate) struct ProductChain<'g> {
    owner: &'g dyn Owner,
    deployment: [u8; 32],
    exit_id: String,
    config: PathBuf,
    /// Unit tests only: bytes standing in for the root-owned configuration.
    #[cfg(test)]
    config_bytes: Option<Vec<u8>>,
    spine: Spine,
}
impl<'g> ProductChain<'g> {
    pub(crate) fn new(
        owner: &'g dyn Owner,
        deployment: [u8; 32],
        exit_id: &str,
        config: PathBuf,
    ) -> Self {
        Self {
            owner,
            deployment,
            exit_id: exit_id.to_owned(),
            config,
            #[cfg(test)]
            config_bytes: None,
            spine: Spine::default(),
        }
    }
    #[cfg(test)]
    pub(crate) fn configured(mut self, bytes: Vec<u8>) -> Self {
        self.config_bytes = Some(bytes);
        self
    }
    #[cfg(test)]
    pub(crate) fn spine(&self) -> &Spine {
        &self.spine
    }
}
impl<'g> Chain<'g> for ProductChain<'g> {
    fn bootstrap(&mut self, spec: &'g LaunchSpec, staging: &StagingEvidence) -> Step<Advance> {
        let owner = self.owner;
        let config = &self.config;
        #[cfg(test)]
        let test_bytes = self.config_bytes.as_ref();
        #[cfg(not(test))]
        let test_bytes: Option<&Vec<u8>> = None;
        self.spine.enter(
            |spec| owner.binds(spec),
            || read_config(config, test_bytes),
            &self.deployment,
            &self.exit_id,
            spec,
            staging,
        )?;
        // `Spine::enter` has no success path until request G1 lands.
        Err(StepError::Unavailable(Seam::OwnerCustody))
    }
    fn activation(&mut self) -> Step<Advance> {
        Err(StepError::Unavailable(Seam::Custody))
    }
    fn operation(
        &mut self,
        _spec: &'g LaunchSpec,
        _bundle: &'g ReviewedBundle,
        _authority: AuditAuthority,
    ) -> Step<Box<dyn Ladder + 'g>> {
        Err(StepError::Unavailable(Seam::Custody))
    }
    fn enroll_image(&self, bundle: &ReviewedBundle) -> Result<EnrollImage> {
        reviewed_enroll_image(bundle, None)
    }
    fn stop(&mut self, stage: StopStage) -> Step<Stopped> {
        match stage {
            StopStage::DaemonStop => Ok(self.spine.stop()),
            _ => Ok(Stopped::Absent),
        }
    }
}

/// The protected public configuration, read the way the product reads it
/// (`Kind::PublicFile`, bounded). Absent or unreadable is BLOCKED. Only unit
/// tests pass `bytes`, for the root-owned file they cannot create.
fn read_config(config: &Path, bytes: Option<&Vec<u8>>) -> Step<Vec<u8>> {
    if let Some(bytes) = bytes {
        return Ok(bytes.clone());
    }
    vprouter_linux::storage::read(
        config,
        vprouter_linux::storage::Kind::PublicFile,
        vprouter_core::config::MAX_PUBLIC_CONFIGURATION_BYTES,
    )
    .map_err(|_| StepError::Unavailable(Seam::Configuration))
}

/// The `runtime::status` fixture configuration (deployment `lab`; Mullvad
/// `a`, disabled Mullvad `b`, direct `c`) re-rooted under `root`: profiles
/// in `root/profiles/<id>.conf`, state in `root/state/<id>`. With its
/// deployment digest. `operational_lab` writes it as a protected file.
#[cfg(test)]
pub(crate) fn lab_configuration(root: &Path) -> (Vec<u8>, [u8; 32]) {
    use sha2::Digest;
    let config = super::super::runtime::status::tests::config();
    let mut value = serde_json::to_value(&config).unwrap_or_default();
    if let Some(exits) = value["exits"].as_array_mut() {
        for exit in exits {
            let id = exit["id"].as_str().unwrap_or_default().to_owned();
            exit["state_dir"] = root.join("state").join(&id).to_string_lossy().into();
            if exit["mode"]["kind"] == "mullvad" {
                exit["mode"]["profile"] = root
                    .join("profiles")
                    .join(format!("{id}.conf"))
                    .to_string_lossy()
                    .into();
            }
        }
    }
    let digest: [u8; 32] = sha2::Sha256::digest(
        format!("vprouter-v2-deployment-owner-v1:{}", config.deployment_id).as_bytes(),
    )
    .into();
    (serde_json::to_vec(&value).unwrap_or_default(), digest)
}

#[cfg(test)]
mod tests {
    use super::super::super::{Error, tests::fixture};
    use super::*;
    use std::cell::Cell;

    struct Journal {
        binds: Result<()>,
        calls: Cell<u32>,
    }
    impl Owner for Journal {
        fn launch_spec(&self) -> Result<LaunchSpec> {
            Err(Error::LaunchUnavailable)
        }
        fn binds(&self, _spec: &LaunchSpec) -> Result<()> {
            self.calls.set(self.calls.get() + 1);
            self.binds
        }
        fn staging(&self, _spec: &LaunchSpec) -> Result<StagingEvidence> {
            Err(Error::LaunchUnavailable)
        }
        fn authority(&self, _spec: &LaunchSpec) -> Result<AuditAuthority> {
            Err(Error::LaunchUnavailable)
        }
    }
    fn journal(binds: Result<()>) -> Journal {
        Journal {
            binds,
            calls: Cell::new(0),
        }
    }
    fn chain<'g>(owner: &'g Journal) -> ProductChain<'g> {
        ProductChain::new(
            owner,
            [0; 32],
            "a",
            PathBuf::from("/nonexistent/vprouter-w4c/config.json"),
        )
    }

    #[test]
    fn bootstrap_dispatches_to_the_spine_and_its_journal_first() {
        let (spec, staging) = fixture();
        let owner = journal(Err(Error::AllocationMismatch));
        let mut c = chain(&owner);
        assert_eq!(
            c.bootstrap(&spec, &staging),
            Err(StepError::Failed(Error::AllocationMismatch))
        );
        assert_eq!(owner.calls.get(), 1);
        assert!(c.spine().held().is_none());
    }

    #[test]
    fn bootstrap_blocks_on_an_absent_configuration_file() {
        let (spec, staging) = fixture();
        let owner = journal(Ok(()));
        let mut c = chain(&owner);
        assert_eq!(
            c.bootstrap(&spec, &staging),
            Err(StepError::Unavailable(Seam::Configuration))
        );
        // A configuration for another deployment is not this guard's.
        let mut c = chain(&owner).configured(
            serde_json::to_vec(&super::super::super::runtime::status::tests::config()).unwrap(),
        );
        assert_eq!(
            c.bootstrap(&spec, &staging),
            Err(StepError::Failed(Error::OwnershipMismatch))
        );
        assert!(c.spine().held().is_none());
    }

    #[test]
    fn activation_and_operation_need_custody_and_stop_holds_nothing_unentered() {
        let owner = journal(Ok(()));
        let mut c = chain(&owner);
        assert_eq!(c.activation(), Err(StepError::Unavailable(Seam::Custody)));
        for stage in super::super::engine::STOP_ORDER {
            assert_eq!(c.stop(stage), Ok(Stopped::Absent), "{stage:?}");
        }
    }

    #[test]
    fn the_lab_configuration_validates_and_is_rooted_where_the_lab_writes() {
        let root = Path::new("/run/vprouter-v2-test-x/spine");
        let (bytes, digest) = lab_configuration(root);
        let structured = vprouter_core::config::Configuration::parse(&bytes)
            .unwrap()
            .validate_structure()
            .unwrap();
        let record =
            vprouter_core::allocation::AllocationRecord::from_structure(&structured, 1).unwrap();
        assert_eq!(record.exits[0].exit_id, "a");
        assert_eq!(record.exits[0].state_dir, root.join("state/a"));
        assert!(super::super::product::exit_facts(&bytes, &digest, "a").is_ok());
    }
}
