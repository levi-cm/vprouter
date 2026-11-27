//! D11 guard handoff. The owner runs the preparation spine.
use super::super::programs::ReviewedBundle;
use super::super::supervision::Domains;
use super::super::{Error, LaunchSpec, Result, StagingEvidence, audit::AuditAuthority};
use super::engine::{Advance, Seam, Step, StepError, StopStage, Stopped};
use super::product::{Chain, EnrollImage, Ladder, reviewed_enroll_image};
use super::{GuardStart, InheritedCustody};

pub(crate) struct ProductChain<'g> {
    start: GuardStart,
    domains: &'g Domains,
    inherited: Option<InheritedCustody>,
}
impl<'g> ProductChain<'g> {
    pub(crate) fn new(start: GuardStart, domains: &'g Domains) -> Self {
        Self {
            start,
            domains,
            inherited: None,
        }
    }
}
impl<'g> Chain<'g> for ProductChain<'g> {
    fn bootstrap(&mut self, spec: &'g LaunchSpec, staging: &StagingEvidence) -> Step<Advance> {
        let Some(custody) = self.start.take_custody() else {
            return Err(StepError::Unavailable(Seam::OwnerCustody));
        };
        let inherited = self.inherited.insert(custody);
        inherited
            .owner
            .verify_inherited_namespaces(spec, staging, self.domains)?;
        // The original move receipts bind the owner PID and the original
        // deadlines. A namespace identity check cannot re-mint them.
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
        // The owner reached Bootstrap before offering this custody. Without
        // live enforcement the guard cannot prove those scopes went Offline.
        if stage == StopStage::ScopesOffline
            && (self.start.custody.is_some() || self.inherited.is_some())
        {
            return Err(StepError::Failed(Error::NetworkPolicy));
        }
        Ok(Stopped::Absent)
    }
}

/// The `runtime::status` fixture configuration (deployment `lab`; Mullvad
/// `a`, disabled Mullvad `b`, direct `c`) re-rooted under `root`: profiles
/// in `root/profiles/<id>.conf`, state in `root/state/<id>`. With its
/// deployment digest. `operational_lab` writes it as a protected file.
#[cfg(test)]
pub(crate) fn lab_configuration(root: &std::path::Path) -> (Vec<u8>, [u8; 32]) {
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
    use super::super::super::tests::fixture;
    use super::*;

    #[test]
    fn missing_custody_parks_without_an_offline_obligation() {
        let (spec, staging) = fixture();
        let domains = Domains::new(&spec, &"1".repeat(64)).unwrap();
        let mut chain = ProductChain::new(GuardStart::new([0; 32]), &domains);
        for _ in 0..2 {
            assert_eq!(
                chain.bootstrap(&spec, &staging),
                Err(StepError::Unavailable(Seam::OwnerCustody))
            );
        }
        assert_eq!(
            chain.activation(),
            Err(StepError::Unavailable(Seam::Custody))
        );
        assert_eq!(chain.stop(StopStage::ScopesOffline), Ok(Stopped::Absent));
    }

    #[test]
    fn custody_is_taken_once_and_a_refusal_cannot_claim_offline() {
        use super::super::super::attachment::operational::bootstrap::BootstrappedOwner;
        let (spec, staging) = fixture();
        let domains = Domains::new(&spec, &"1".repeat(64)).unwrap();
        let custody = InheritedCustody::new(BootstrappedOwner::empty_for_test());
        let mut chain = ProductChain::new(GuardStart::with_custody([0; 32], custody), &domains);
        let offline = Err(StepError::Failed(Error::NetworkPolicy));
        assert_eq!(chain.stop(StopStage::ScopesOffline), offline);
        assert_eq!(
            chain.bootstrap(&spec, &staging),
            Err(StepError::Failed(Error::Interrupted))
        );
        assert!(chain.start.take_custody().is_none());
        assert_eq!(chain.stop(StopStage::ScopesOffline), offline);
    }
}
