//! D11 guard handoff. The owner runs the preparation spine.
use super::super::programs::ReviewedBundle;
use super::super::supervision::Domains;
use super::super::{Error, LaunchSpec, Result, StagingEvidence, audit::AuditAuthority};
use super::engine::{Advance, Seam, Step, StepError, StopStage, Stopped};
use super::product::{Chain, EnrollImage, Ladder, reviewed_enroll_image};
use super::{GuardStart, InheritedCustody};

use super::super::{
    Admission,
    attachment::operational::{
        activation::{ActivatedOwner, PendingActivation},
        bootstrap::ReboundCustody,
        running::{OperationalBundle, stop::StopVerb},
    },
    enrollment::AuthorizedEnrollment,
    owned::{OwnedNamespaces, Transaction},
    owner::GuardOwner,
    producer::ProducerGroup,
};
use super::product::{Loaded, Running};
use std::{
    cell::{OnceCell, RefCell},
    net::Ipv4Addr,
    rc::Rc,
    time::Instant,
};
use vprouter_core::health::Binding;

pub(super) struct OperationFrame {
    admission: Rc<Admission>,
    producer: Rc<ProducerGroup>,
    transaction: Transaction,
    namespaces: Rc<OwnedNamespaces>,
    plan: vprouter_network::Plan,
    resolver: Ipv4Addr,
    health: Binding,
    enrollment: RefCell<Option<AuthorizedEnrollment>>,
    authority: OnceCell<AuditAuthority>,
}

pub(crate) struct ProductChain<'g> {
    start: GuardStart,
    domains: &'g Domains,
    inherited: Option<InheritedCustody>,
    guard: Option<(&'g GuardOwner, &'g Loaded)>,
    pending: Option<PendingActivation>,
    activated: Option<ActivatedOwner>,
}
impl<'g> ProductChain<'g> {
    pub(crate) fn new(start: GuardStart, domains: &'g Domains) -> Self {
        Self {
            start,
            domains,
            inherited: None,
            guard: None,
            pending: None,
            activated: None,
        }
    }

    pub(super) fn for_guard(start: GuardStart, owner: &'g GuardOwner, loaded: &'g Loaded) -> Self {
        let mut chain = Self::new(start, owner.domains());
        chain.guard = Some((owner, loaded));
        chain
    }
}

fn missing_as(error: Error, seam: Seam) -> StepError {
    match error {
        Error::LaunchUnavailable => StepError::Unavailable(seam),
        error => StepError::Failed(error),
    }
}

impl<'g> Chain<'g> for ProductChain<'g> {
    fn bootstrap(&mut self, spec: &'g LaunchSpec, staging: &StagingEvidence) -> Step<Advance> {
        let Some(custody) = self.start.take_custody() else {
            return Err(StepError::Unavailable(Seam::OwnerCustody));
        };
        let inherited = self.inherited.insert(custody);
        let (Some((owner, loaded)), Some(inputs)) = (self.guard, inherited.inputs.take()) else {
            inherited
                .owner
                .verify_inherited_namespaces(spec, staging, self.domains)?;
            return Err(StepError::Unavailable(Seam::OwnerCustody));
        };
        let (sockets, operation) = inputs.into_guard()?;
        let ReboundCustody {
            activation,
            admission,
            namespaces,
            plan,
        } = inherited
            .owner
            .rebind_guard(spec, staging, owner, sockets)
            .map_err(|error| missing_as(error, Seam::OwnerCustody))?;
        self.pending = Some(PendingActivation::from_guard(activation, owner.journal()));
        if let Some(super::GuardOperationPins {
            transaction,
            producer,
            resolver,
            health,
            enrollment,
        }) = operation
        {
            let transaction = transaction.fork_remote(spec, owner)?;
            let frame = OperationFrame {
                admission,
                producer,
                transaction,
                namespaces,
                plan,
                resolver,
                health,
                enrollment: RefCell::new(enrollment),
                authority: OnceCell::new(),
            };
            loaded
                .operation
                .set(frame)
                .map_err(|_| Error::Interrupted)?;
        }
        Ok(Advance::Done)
    }
    fn activation(&mut self) -> Step<Advance> {
        let pending = self
            .pending
            .as_mut()
            .ok_or(StepError::Unavailable(Seam::Custody))?;
        match pending
            .poll()
            .map_err(|error| missing_as(error.launch(), Seam::Custody))?
        {
            None => Ok(Advance::Pending),
            Some(activated) => {
                self.pending = None;
                self.activated = Some(activated);
                Ok(Advance::Done)
            }
        }
    }
    fn operation(
        &mut self,
        _spec: &'g LaunchSpec,
        programs: &'g ReviewedBundle,
        authority: AuditAuthority,
    ) -> Step<Box<dyn Ladder + 'g>> {
        let frame = self
            .guard
            .and_then(|(_, loaded)| loaded.operation.get())
            .ok_or(StepError::Unavailable(Seam::Custody))?;
        let authority = frame.authority.get_or_init(|| authority);
        let bundle = OperationalBundle {
            admission: &frame.admission,
            programs,
            producer: &frame.producer,
            transaction: &frame.transaction,
            namespaces: &frame.namespaces,
            authority,
            plan: &frame.plan,
            resolver: frame.resolver,
            enrollment: frame.enrollment.borrow_mut().take(),
        };
        Ok(Box::new(Running::new(
            &mut self.activated,
            bundle,
            frame.health.clone(),
        )?))
    }
    fn enroll_image(&self, bundle: &ReviewedBundle) -> Result<EnrollImage> {
        reviewed_enroll_image(bundle, None)
    }
    fn stop(&mut self, stage: StopStage) -> Step<Stopped> {
        if stage == StopStage::ScopesOffline {
            let end = Instant::now() + StopVerb::Offline.bound();
            if let Some(pending) = &mut self.pending {
                pending.stop_offline_until(end)?;
                return Ok(Stopped::Done);
            }
            if let Some(activated) = &mut self.activated {
                activated.stop_offline_until(end)?;
                return Ok(Stopped::Done);
            }
            if self.start.custody.is_some() || self.inherited.is_some() {
                return Err(StepError::Failed(Error::NetworkPolicy));
            }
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
