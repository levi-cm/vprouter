//! Original, scope-specific Bootstrap request. Its Source and exact20 owner are
//! native custody; public histories alone cannot construct this request.
use super::super::super::{
    kernel,
    owned::{
        Identity,
        preparation::{Server, quarantine::Binding},
    },
};
use super::super::{Error, Result, quarantine::Scope};
#[cfg(test)]
use super::lab_phase;
use super::{OperationalOwner, producer::Pins};
use std::rc::Rc;
pub(crate) struct Request {
    creator: u32,
    binding: Rc<Binding>,
    source: Rc<kernel::producer_creation::Source>,
    query: Rc<kernel::docker_query::Accepted>,
    pins: Pins,
    identities: [(u64, u64, u32); 8],
    group: Identity,
    namespace: Identity,
    scope: Scope,
    policy: [u8; 32],
    digest: [u8; 32],
}
impl Request {
    #[cfg(test)]
    pub(super) fn lab_pending_history_refusals(&self) -> Result<usize> {
        if !matches!(
            self.source.verify_acknowledged_history(),
            Err(Error::OwnershipMismatch)
        ) || !matches!(self.verify(), Err(Error::OwnershipMismatch))
            || !matches!(self.pins.verify_retained(), Err(Error::OwnershipMismatch))
        {
            return Err(Error::OwnershipMismatch);
        }
        Ok(3)
    }
    #[cfg(test)]
    pub(crate) fn lab_registered_slots(&self) -> Result<usize> {
        self.pins.lab_registered_slots()
    }

    pub(super) fn new(
        input: &OperationalOwner,
        query: Rc<kernel::docker_query::Accepted>,
    ) -> Result<Rc<Self>> {
        input.require_complete()?;
        let context = input.context()?;
        query.verify_bootstrap_service(context.service)?;
        let index = query
            .request()
            .kind()
            .bootstrap_index()
            .ok_or(Error::OwnershipMismatch)?;
        if query
            .request()
            .quarantine
            .as_ref()
            .is_none_or(|b| !Rc::ptr_eq(b, &context.binding))
            || !Rc::ptr_eq(context.source.request().binding(), &context.binding)
        {
            return Err(Error::OwnershipMismatch);
        }
        query.request().revalidate_quarantine_process_pins()?;
        let scope = *[Scope::Host, Scope::Transport, Scope::Data]
            .get(index)
            .ok_or(Error::OwnershipMismatch)?;
        let namespace = match scope {
            Scope::Host => context.binding.host(),
            Scope::Transport => context.binding.transport().request().source_identity(),
            Scope::Data => context.binding.data().request().source_identity(),
        };
        let pins = Pins::new(context.source.clone(), query.request().requested_at())?;
        let identities = pins.identities()?;
        let group = context.source.identity()?;
        let policy = context.service.bootstrap_policy(&context.source, scope)?;
        use sha2::Digest;
        let digest = sha2::Sha256::digest(
            serde_json::to_vec(&(
                "original_producer_scope_bootstrap_v1",
                context.binding.configuration_digest(),
                context.binding.public_result(),
                context.source.request().digest(),
                context.source.birth()?,
                context.source.verified_at(),
                context.source.request().parent_identity(),
                context.source.request().name(),
                group,
                scope,
                namespace,
                policy,
                identities,
                query.request().digest(),
                query.request().requested_at(),
            ))
            .map_err(|_| Error::InvalidSpec)?,
        )
        .into();
        let value = Rc::new(Self {
            creator: std::process::id(),
            binding: context.binding,
            source: context.source,
            query,
            pins,
            identities,
            group,
            namespace,
            scope,
            policy,
            digest,
        });
        value.verify()?;
        Ok(value)
    }
    pub(crate) fn require_query_origin(
        &self,
        query: &Rc<kernel::docker_query::Accepted>,
    ) -> Result<()> {
        self.verify_retained()?;
        if !Rc::ptr_eq(query, &self.query) {
            return Err(Error::OwnershipMismatch);
        }
        Ok(())
    }
    pub(crate) fn check(&self) -> Result<()> {
        if self.creator != std::process::id()
            || self.query.request().kind().bootstrap_index() != Some(self.index())
            || self
                .query
                .request()
                .quarantine
                .as_ref()
                .is_none_or(|b| !Rc::ptr_eq(b, &self.binding))
        {
            return Err(Error::OwnershipMismatch);
        }
        kernel::owner_admission_permitted()?;
        self.query.require()
    }
    pub(crate) fn verify_retained(&self) -> Result<()> {
        if self.creator != std::process::id()
            || !Rc::ptr_eq(self.source.request().binding(), &self.binding)
            || !self.pins.matches_source(&self.source)
        {
            return Err(Error::OwnershipMismatch);
        }
        self.source.verify_acknowledged_history()?;
        self.pins.verify_retained()?;
        if self.source.identity()? != self.group {
            return Err(Error::OwnershipMismatch);
        }
        Ok(())
    }
    pub(crate) fn verify(&self) -> Result<()> {
        self.check()?;
        self.verify_retained()?;
        self.check()
    }
    pub(crate) fn verify_write(
        &self,
        proof: &super::super::super::owned::preparation::OriginalWrite<'_>,
    ) -> Result<()> {
        proof.require_bootstrap(self)?;
        self.check()?;
        if self.creator != std::process::id()
            || !Rc::ptr_eq(self.source.request().binding(), &self.binding)
            || !self.pins.matches_source(&self.source)
        {
            return Err(Error::OwnershipMismatch);
        }
        self.source.verify_acknowledged_write(proof)?;
        self.pins.verify_write(proof)?;
        if self.source.identity()? != self.group {
            return Err(Error::OwnershipMismatch);
        }
        self.check()
    }
    pub(crate) fn verify_service(&self, s: &Server) -> Result<()> {
        self.verify()?;
        self.source.bind_service(s)?;
        self.binding.verify(s)?;
        self.query.verify_bootstrap_service(s)
    }
    pub(crate) fn index(&self) -> usize {
        match self.scope {
            Scope::Host => 0,
            Scope::Transport => 1,
            Scope::Data => 2,
        }
    }
    pub(crate) fn scope(&self) -> Scope {
        self.scope
    }
    pub(crate) fn namespace(&self) -> Identity {
        self.namespace
    }
    pub(crate) fn binding(&self) -> &Rc<Binding> {
        &self.binding
    }
    pub(crate) fn source(&self) -> &Rc<kernel::producer_creation::Source> {
        &self.source
    }
    pub(crate) fn digest(&self) -> [u8; 32] {
        self.digest
    }
    pub(crate) fn query_digest(&self) -> [u8; 32] {
        self.query.request().digest()
    }
    pub(crate) fn policy_digest(&self) -> [u8; 32] {
        self.policy
    }
    pub(crate) fn identities(&self) -> [(u64, u64, u32); 8] {
        self.identities
    }
    pub(crate) fn group(&self) -> Identity {
        self.group
    }
    pub(crate) fn requested_at(&self) -> f64 {
        self.query.request().requested_at()
    }
    pub(crate) fn deadline(&self) -> f64 {
        self.query.request().deadline()
    }
    pub(crate) fn descriptors(&self) -> Result<vprouter_native_role::ProducerDescriptors<'_>> {
        self.pins.selected()
    }
    pub(crate) fn ancestry(&self) -> Result<vprouter_native_role::ProducerAncestryDescriptors<'_>> {
        self.pins.ancestry()
    }
}

use super::super::super::owned::preparation::{
    bootstrap::Progress, inspection::QuarantineProgress,
};
use super::super::{InspectionRequest, QueryKind};
use std::cell::RefCell;
#[derive(Clone, Copy)]
enum Step {
    QueryIntent,
    QueryBirth,
    QueryReading,
    QueryResult,
    Intent,
    Birth,
    Reading,
    Result,
    Next,
    Complete,
}
struct Native {
    creator: u32,
    input: OperationalOwner,
    binding: Rc<Binding>,
    query: Rc<InspectionRequest>,
    completed: Vec<(
        Rc<kernel::docker_query::Accepted>,
        kernel::bootstrap::Verified,
    )>,
    query_child: Option<kernel::docker_query::Child>,
    query_verified: Option<kernel::docker_query::Verified>,
    query_accepted: Option<Rc<kernel::docker_query::Accepted>>,
    request: Option<Rc<Request>>,
    child: Option<kernel::bootstrap::Child>,
    verified: Option<kernel::bootstrap::Verified>,
    step: Step,
    failure: Option<Error>,
    #[cfg(test)]
    anchor: Rc<()>,
    #[cfg(test)]
    final_verified_at: Option<f64>,
    #[cfg(test)]
    process_verified_at: Vec<f64>,
}
pub(crate) struct PendingBootstrap {
    native: Option<Box<Native>>,
}
pub(crate) struct BootstrappedOwner {
    native: Option<Box<Native>>,
}
pub(in super::super::super) struct ReboundCustody {
    pub(in super::super::super) activation: super::custody::RetainedCustody,
    pub(in super::super::super) admission: Rc<super::super::super::Admission>,
    pub(in super::super::super) namespaces: Rc<super::super::super::owned::OwnedNamespaces>,
    pub(in super::super::super) plan: vprouter_network::Plan,
}
// Keep the same heap-owned bundle on retention; never move its pointee onto the stack.
thread_local! {#[allow(clippy::vec_box)] static RETAINED:RefCell<Vec<Box<Native>>>=const{RefCell::new(Vec::new())};}
impl Native {
    fn fail(&mut self, e: Error) {
        if self.creator != std::process::id() {
            return;
        }
        self.failure.get_or_insert(e);
        self.input.fail(e);
        if let Some(c) = &mut self.query_child {
            c.cancel(e);
        }
        if let Some(c) = &mut self.child {
            c.cancel(e);
        }
    }
    fn collect(&mut self) {
        if self.creator != std::process::id() {
            return;
        }
        self.input.collect();
        if let Some(c) = &mut self.query_child {
            c.collect();
        }
        if let Some(c) = &mut self.child {
            c.collect();
        }
    }
    fn reaped(&self) -> bool {
        self.input.reaped()
            && self
                .query_child
                .as_ref()
                .is_none_or(kernel::docker_query::Child::reaped)
            && self
                .child
                .as_ref()
                .is_none_or(kernel::bootstrap::Child::reaped)
    }
    fn advance(&mut self) -> Result<()> {
        if matches!(self.step, Step::Next) {
            if self.completed.len() == 3 {
                self.input.require_complete()?;
                self.input
                    .context()?
                    .service
                    .verify_bootstrap_chain(&self.completed)?;
                self.step = Step::Complete;
                return Ok(());
            }
            let kind = *[
                QueryKind::BootstrapHostRecheck,
                QueryKind::BootstrapTransportRecheck,
                QueryKind::BootstrapDataRecheck,
            ]
            .get(self.completed.len())
            .ok_or(Error::OwnershipMismatch)?;
            self.query = InspectionRequest::for_bootstrap(&self.input, kind)?;
            #[cfg(test)]
            {
                self.final_verified_at = None;
            }
            self.query_child = None;
            self.query_verified = None;
            self.request = None;
            self.child = None;
            self.input.service_mut()?.start_inspection(&self.query)?;
            self.step = Step::QueryIntent;
        }
        self.query.check_deadline()?;
        match self.step {
            Step::QueryIntent => self
                .input
                .verify_query_progress(&self.query, QuarantineProgress::Intent)?,
            Step::QueryBirth => self.input.verify_query_progress(
                &self.query,
                QuarantineProgress::Birth(self.query_child.as_ref().ok_or(Error::Interrupted)?),
            )?,
            Step::QueryResult => self.input.verify_query_progress(
                &self.query,
                QuarantineProgress::Result(self.query_verified.as_ref().ok_or(Error::Interrupted)?),
            )?,
            Step::Intent => self.input.verify_policy_progress(
                self.request.as_ref().ok_or(Error::Interrupted)?,
                Progress::Intent,
            )?,
            Step::Birth => self.input.verify_policy_progress(
                self.request.as_ref().ok_or(Error::Interrupted)?,
                Progress::Birth(self.child.as_ref().ok_or(Error::Interrupted)?),
            )?,
            Step::Result => self.input.verify_policy_progress(
                self.request.as_ref().ok_or(Error::Interrupted)?,
                Progress::Result(self.verified.as_ref().ok_or(Error::Interrupted)?),
            )?,
            _ => self.binding.verify(self.input.context()?.service)?,
        }
        match self.step {
            Step::QueryIntent => {
                if let Some(i) = self.input.poll_query_intent(&self.query)? {
                    #[cfg(test)]
                    lab_phase("bootstrap.query_intent", true);
                    #[cfg(test)]
                    lab_phase("bootstrap.query_spawn", false);
                    self.query_child = Some(kernel::docker_query::spawn(self.query.clone(), i)?);
                    #[cfg(test)]
                    lab_phase("bootstrap.query_spawn", true);
                    #[cfg(test)]
                    lab_phase("bootstrap.query_birth_queue", false);
                    self.input.service_mut()?.start_inspection_birth(
                        self.query_child.as_ref().ok_or(Error::Interrupted)?,
                    )?;
                    #[cfg(test)]
                    lab_phase("bootstrap.query_birth_queue", true);
                    self.step = Step::QueryBirth;
                }
            }
            Step::QueryBirth => {
                let c = self.query_child.as_mut().ok_or(Error::Interrupted)?;
                if let Some(g) = self.input.poll_query_birth(&self.query, c)? {
                    c.release(g)?;
                    self.step = Step::QueryReading;
                }
            }
            Step::QueryReading => {
                if let Some(v) = self
                    .query_child
                    .as_mut()
                    .ok_or(Error::Interrupted)?
                    .poll()?
                {
                    self.query_verified = Some(v);
                    self.input.service_mut()?.start_inspection_result(
                        self.query_verified.as_ref().ok_or(Error::Interrupted)?,
                    )?;
                    self.step = Step::QueryResult;
                }
            }
            Step::QueryResult => {
                if let Some(r) = self.input.poll_query_result(
                    &self.query,
                    self.query_verified.as_ref().ok_or(Error::Interrupted)?,
                )? {
                    self.query_accepted = Some(Rc::new(kernel::docker_query::Verified::accept(
                        &mut self.query_verified,
                        r,
                    )?));
                    self.request = Some(Request::new(
                        &self.input,
                        self.query_accepted
                            .as_ref()
                            .ok_or(Error::Interrupted)?
                            .clone(),
                    )?);
                    self.input
                        .service_mut()?
                        .start_bootstrap(self.request.as_ref().ok_or(Error::Interrupted)?)?;
                    self.step = Step::Intent;
                }
            }
            Step::Intent => {
                let r = self.request.as_ref().ok_or(Error::Interrupted)?;
                if let Some(i) = self.input.poll_policy_intent(r)? {
                    self.child = Some(kernel::bootstrap::spawn(
                        r.clone(),
                        i,
                        self.input.bootstrap_previous(r.scope())?,
                    )?);
                    self.input
                        .service_mut()?
                        .start_bootstrap_birth(self.child.as_ref().ok_or(Error::Interrupted)?)?;
                    self.step = Step::Birth;
                }
            }
            Step::Birth => {
                let c = self.child.as_mut().ok_or(Error::Interrupted)?;
                if let Some(g) = self
                    .input
                    .poll_policy_birth(self.request.as_ref().ok_or(Error::Interrupted)?, c)?
                {
                    c.release(g)?;
                    self.step = Step::Reading;
                }
            }
            Step::Reading => {
                if let Some(v) = self.child.as_mut().ok_or(Error::Interrupted)?.poll()? {
                    self.verified = Some(v);
                    self.input.service_mut()?.start_bootstrap_source(
                        self.verified.as_ref().ok_or(Error::Interrupted)?,
                    )?;
                    self.step = Step::Result;
                }
            }
            Step::Result => {
                let v = self.verified.as_mut().ok_or(Error::Interrupted)?;
                if let Some(r) = self
                    .input
                    .poll_policy_result(self.request.as_ref().ok_or(Error::Interrupted)?, v)?
                {
                    v.accept(r)?;
                    self.request.as_ref().ok_or(Error::Interrupted)?.verify()?;
                    self.query.revalidate_quarantine_process_pins()?;
                    self.query.check_deadline()?;
                    #[cfg(test)]
                    {
                        let at = vprouter_core::health::boot_seconds();
                        self.final_verified_at = Some(at);
                        self.process_verified_at.push(at);
                    }
                    self.completed.push((
                        self.query_accepted.take().ok_or(Error::Interrupted)?,
                        self.verified.take().ok_or(Error::Interrupted)?,
                    ));
                    self.step = Step::Next;
                }
            }
            Step::Next | Step::Complete => (),
        }
        self.query.check_deadline()
    }
}
impl PendingBootstrap {
    pub(crate) fn new(slot: &mut Option<OperationalOwner>) -> Result<Self> {
        #[cfg(test)]
        lab_phase("bootstrap.complete", false);
        let input = slot.as_ref().ok_or(Error::Interrupted)?;
        input.require_complete()?;
        #[cfg(test)]
        lab_phase("bootstrap.complete", true);
        #[cfg(test)]
        lab_phase("bootstrap.context", false);
        let binding = input.context()?.binding;
        #[cfg(test)]
        lab_phase("bootstrap.context", true);
        #[cfg(test)]
        lab_phase("bootstrap.query", false);
        let query = InspectionRequest::for_bootstrap(input, QueryKind::BootstrapHostRecheck)?;
        #[cfg(test)]
        lab_phase("bootstrap.query", true);
        #[cfg(test)]
        lab_phase("bootstrap.retain", false);
        let mut value = Self {
            native: Some(Box::new(Native {
                creator: std::process::id(),
                input: slot.take().ok_or(Error::Interrupted)?,
                binding,
                query,
                completed: Vec::with_capacity(3),
                query_child: None,
                query_verified: None,
                query_accepted: None,
                request: None,
                child: None,
                verified: None,
                step: Step::QueryIntent,
                failure: None,
                #[cfg(test)]
                anchor: Rc::new(()),
                #[cfg(test)]
                final_verified_at: None,
                #[cfg(test)]
                process_verified_at: Vec::with_capacity(3),
            })),
        };
        let n = value.native.as_mut().ok_or(Error::Interrupted)?;
        #[cfg(test)]
        lab_phase("bootstrap.retain", true);
        #[cfg(test)]
        lab_phase("bootstrap.service", false);
        let service = n.input.service_mut()?;
        #[cfg(test)]
        lab_phase("bootstrap.service", true);
        #[cfg(test)]
        lab_phase("bootstrap.queue", false);
        if let Err(e) = service.start_inspection(&n.query) {
            n.fail(e);
            return Err(e);
        }
        #[cfg(test)]
        lab_phase("bootstrap.queue", true);
        #[cfg(test)]
        lab_phase("bootstrap.return", true);
        Ok(value)
    }
    pub(crate) fn poll(&mut self) -> Result<Option<BootstrappedOwner>> {
        let n = self.native.as_mut().ok_or(Error::Interrupted)?;
        if n.creator != std::process::id() {
            return Err(Error::OwnershipMismatch);
        }
        if let Some(e) = n.failure {
            n.collect();
            return Err(e);
        }
        match n.advance() {
            Ok(()) if matches!(n.step, Step::Complete) => Ok(Some(BootstrappedOwner {
                native: self.native.take(),
            })),
            Ok(()) => Ok(None),
            Err(e) => {
                n.fail(e);
                n.collect();
                Err(e)
            }
        }
    }
}
/// Delegating custody accessors for the activation continuation
/// (P55 §1.3). They grant no new authority: the completed chain stays inside
/// this one-pointer owner and is retained with it.
impl BootstrappedOwner {
    pub(in super::super::super) fn select_guard_custody(
        &self,
        inputs: &mut super::super::super::inventory::GuardInputs,
    ) -> Result<()> {
        self.require_complete()?;
        let binding = &self.native()?.binding;
        binding.select_guard_namespaces(inputs)?;
        binding
            .data()
            .request()
            .guard_admission()
            .process
            .select_guard(inputs)
    }

    pub(in super::super::super) fn rebind_guard(
        &mut self,
        spec: &super::super::super::LaunchSpec,
        staging: &super::super::super::StagingEvidence,
        owner: &super::super::super::owner::GuardOwner,
        sockets: super::super::super::guard_lifecycle::ScopeSockets,
    ) -> Result<ReboundCustody> {
        use super::super::super::{guard_lifecycle::ScopeSockets, owned::JournalRequest};
        self.verify_inherited_namespaces(spec, staging, owner.domains())?;
        let n = self.native.as_deref_mut().ok_or(Error::Interrupted)?;
        let binding = n.binding.guard_binding()?;
        let receipts = binding.receipts;
        let [host_ns, transport_ns, data_ns] = receipts.namespaces;
        let [host_index, transport_index, wg_index] = receipts.links;
        let journal = owner.journal();
        journal.binds(spec)?;
        journal.request(JournalRequest::Revalidate)?;
        journal.request(JournalRequest::VerifyLinks {
            host: host_ns,
            indices: (host_index, transport_index, wg_index),
            transport: transport_ns,
            data: data_ns,
        })?;
        journal.request(JournalRequest::VerifyProducer {
            parent: binding.producer_parent,
            group: binding.producer_group,
        })?;
        let namespaces = n.binding.guard_namespaces(spec)?;
        let admission = n.binding.data().request().guard_admission();
        admission.process.revalidate(spec, staging)?;
        let moves = n.input.inherited_moves(n.creator)?;
        let ScopeSockets {
            registration,
            networks: [mut host, mut transport, mut data],
            actuators: [host_policy, transport_policy, data_policy],
        } = sockets;
        let [host_digest, transport_digest, data_digest] = binding.policy;
        let group = binding.producer_group;
        host_policy
            .verify_guard_policy(host_digest, None)
            .and_then(|()| transport_policy.verify_guard_policy(transport_digest, None))
            .and_then(|()| {
                data_policy.verify_guard_policy(data_digest, Some((group.dev, group.ino)))
            })
            .map_err(|_| Error::NetworkPolicy)?;
        let identities = receipts.namespaces.map(|id| (id.dev, id.ino));
        let end = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let baseline = moves
            .veth
            .guard_host_baseline(end)
            .map_err(guard_network_error)?;
        let (host_link, transport_link) = moves
            .veth
            .take_guard_links(
                &mut host,
                &mut transport,
                [
                    (identities[0], host_index),
                    (identities[1], transport_index),
                ],
                end,
            )
            .map_err(guard_network_error)?;
        let wireguard = moves
            .wireguard
            .take_guard_link(&mut data, (identities[2], wg_index), end)
            .map_err(guard_network_error)?;
        let authority = vprouter_network::HostAuthority::admit_member(
            &mut host,
            &spec.allocation,
            baseline,
            &host_link,
        )
        .map_err(guard_network_error)?;
        let plan = moves.plan;
        let enforcement = vprouter_netfilter::Enforcement::adopt_bound(
            host_policy,
            transport_policy,
            data_policy,
            plan.ownership_alias(),
            plan.endpoint(),
            identities,
        )
        .map_err(|_| Error::NetworkPolicy)?;
        let activation = super::custody::RetainedCustody::new(
            [host_link, transport_link, wireguard],
            registration,
            host,
            transport,
            data,
            namespaces.clone(),
            enforcement,
            &plan,
            authority,
        )
        .map_err(|error| error.launch())?;
        Ok(ReboundCustody {
            activation,
            admission,
            namespaces,
            plan,
        })
    }

    /// Read-only prefix of the D11 handoff. This reads the frozen staged
    /// pair and checks namespace pins without re-homing any owner native.
    pub(in super::super::super) fn verify_inherited_namespaces(
        &self,
        spec: &super::super::super::LaunchSpec,
        staging: &super::super::super::StagingEvidence,
        domains: &super::super::super::supervision::Domains,
    ) -> Result<()> {
        let n = self.native.as_deref().ok_or(Error::Interrupted)?;
        if n.creator == std::process::id()
            || n.failure.is_some()
            || !matches!(n.step, Step::Complete)
            || n.completed.len() != 3
        {
            return Err(Error::OwnershipMismatch);
        }
        spec.bind_staging(staging)?;
        let bytes = |spec: &super::super::super::LaunchSpec,
                     staging: &super::super::super::StagingEvidence| {
            serde_json::to_vec(&(spec, staging)).map_err(|_| Error::InvalidSpec)
        };
        if bytes(spec, staging)? != bytes(&n.query.spec, &n.query.staging)? {
            return Err(Error::OwnershipMismatch);
        }
        n.binding
            .verify_inherited_namespaces(n.creator, domains, spec)
    }

    #[cfg(test)]
    pub(crate) fn empty_for_test() -> Self {
        Self { native: None }
    }

    fn native(&self) -> Result<&Native> {
        let n = self.native.as_deref().ok_or(Error::Interrupted)?;
        if n.creator != std::process::id() {
            return Err(Error::OwnershipMismatch);
        }
        Ok(n)
    }
    fn native_mut(&mut self) -> Result<&mut Native> {
        let n = self.native.as_deref_mut().ok_or(Error::Interrupted)?;
        if n.creator != std::process::id() {
            return Err(Error::OwnershipMismatch);
        }
        Ok(n)
    }
    pub(super) fn require_complete(&self) -> Result<()> {
        let n = self.native()?;
        if let Some(e) = n.failure {
            return Err(e);
        }
        if !matches!(n.step, Step::Complete) || n.completed.len() != 3 {
            return Err(Error::OwnershipMismatch);
        }
        n.input.require_complete()
    }
    pub(super) fn service_mut(&mut self) -> Result<&mut Server> {
        self.require_complete()?;
        self.native_mut()?.input.service_mut()
    }
    pub(super) fn fail(&mut self, e: Error) {
        if let Some(n) = self.native.as_deref_mut() {
            n.fail(e);
        }
    }
    pub(super) fn collect(&mut self) {
        if let Some(n) = self.native.as_deref_mut() {
            n.collect();
        }
    }
    pub(super) fn reaped(&self) -> bool {
        self.native.as_deref().is_none_or(Native::reaped)
    }
}

fn guard_network_error(error: vprouter_network::Error) -> Error {
    match error {
        vprouter_network::Error::Deadline => Error::Deadline,
        vprouter_network::Error::Foreign | vprouter_network::Error::NamespaceUnverified => {
            Error::OwnershipMismatch
        }
        _ => Error::NetworkOperation,
    }
}
fn retain(mut n: Box<Native>) {
    if n.creator != std::process::id() {
        std::mem::forget(n);
        return;
    }
    n.fail(Error::Interrupted);
    RETAINED.with(|r| r.borrow_mut().push(n));
}
impl Drop for PendingBootstrap {
    fn drop(&mut self) {
        if let Some(n) = self.native.take() {
            retain(n);
        }
    }
}
impl Drop for BootstrappedOwner {
    fn drop(&mut self) {
        if let Some(n) = self.native.take() {
            retain(n);
        }
    }
}
pub(super) fn poll_retained() {
    RETAINED.with(|r| {
        for n in r.borrow_mut().iter_mut() {
            n.collect();
        }
    });
}
pub(super) fn children_reaped() -> bool {
    RETAINED.with(|r| {
        r.borrow()
            .iter()
            .all(|n| n.creator != std::process::id() || n.reaped())
    })
}

#[cfg(test)]
const LAB_LABELS: [&str; 7] = [
    "actual_original_three_scope_bootstrap_after_exact_twenty_handoff",
    "actual_bootstrap_postbirth_failure_retains_original_twenty_owners",
    "actual_bootstrap_result_failure_retains_unacknowledged_data_policy",
    "actual_bootstrap_registration_failure_retains_original_data_policy",
    "actual_twenty_handoff_fence_refuses_all_suffix_retirements",
    "actual_twenty_handoff_partial_fence_retains_original_suffix",
    "actual_twenty_duplicate_reservation_refused_before_bootstrap",
];
#[cfg(test)]
pub(crate) fn lab_run(fault: u8) -> Result<()> {
    use lab_diagnostics::{Counters, Helper, Measurements};
    use std::time::Duration;
    let label = *LAB_LABELS.get(fault as usize).ok_or(Error::InvalidSpec)?;
    let mut handoff = super::lab_handoff(fault)?;
    let mut pending = None;
    let mut complete = None;
    let mut bootstrap_anchor = None;
    let mut armed = false;
    let mut result_held = false;
    let mut original_charge: Option<kernel::LabJournalCharge> = None;
    let mut retained_result_writer = None;
    let mut failed_constructor = None;
    let mut retry = None;
    let mut own_intent = None;
    let mut own_query_intent = None;
    let mut query_source = None;
    let mut query_queued = false;
    let mut query_held = 0usize;
    let mut query_negatives = 0usize;
    let mut query_released = false;
    let mut query_writer = None;
    let mut own_queued = false;
    let mut own_held = 0usize;
    let mut own_negatives = 0usize;
    let mut own_released = false;
    let mut measurements = Measurements::new();
    let _nested_cost = super::super::super::owned::preparation::lab_cost::arm(
        super::super::super::owned::preparation::lab_cost::Family::Other,
    );
    macro_rules! measured {
        ($helper:ident, $native:expr, $call:expr) => {{
            let cpu_started = lab_diagnostics::thread_cpu();
            let started = std::time::Instant::now();
            let result = $call;
            measurements.record(Helper::$helper, started.elapsed());
            let cpu_finished = lab_diagnostics::thread_cpu();
            measurements
                .driver
                .cpu(Helper::$helper, cpu_started, cpu_finished);
            if let Err(error) = &result {
                measurements.failure(
                    Helper::$helper,
                    *error,
                    $native,
                    Counters {
                        query_queued,
                        query_held,
                        query_negatives,
                        query_released,
                        own_queued,
                        own_held,
                        own_negatives,
                        own_released,
                    },
                );
            }
            result
        }};
    }
    if !matches!(fault, 4 | 5) {
        pending = Some(PendingBootstrap::new(&mut handoff.owner)?);
        bootstrap_anchor = Some(Rc::downgrade(
            &pending
                .as_ref()
                .ok_or(Error::Interrupted)?
                .native
                .as_ref()
                .ok_or(Error::Interrupted)?
                .anchor,
        ));
        let outcome = loop {
            let n = pending
                .as_mut()
                .ok_or(Error::Interrupted)?
                .native
                .as_mut()
                .ok_or(Error::Interrupted)?;
            super::super::super::owned::preparation::lab_cost::set_family(match n.step {
                Step::QueryIntent | Step::QueryBirth | Step::QueryReading | Step::QueryResult => {
                    super::super::super::owned::preparation::lab_cost::Family::Query
                }
                Step::Intent | Step::Birth | Step::Reading | Step::Result => {
                    super::super::super::owned::preparation::lab_cost::Family::Policy
                }
                Step::Next | Step::Complete => {
                    super::super::super::owned::preparation::lab_cost::Family::Other
                }
            });
            if n.completed.is_empty() && matches!(n.step, Step::QueryIntent) && !query_released {
                if query_source.is_none() {
                    measurements
                        .driver
                        .constructor(|| (lab_diagnostics::boot_time(), n.query.requested_at()));
                    query_source = Some(measured!(
                        QuerySource,
                        Some(&*n),
                        n.input.context().map(|context| context.source.clone())
                    )?);
                    measured!(
                        QueryHold,
                        Some(&*n),
                        n.input.lab_hold_query_intent(&n.query)
                    )?;
                    query_queued = true;
                }
                if measured!(
                    QueryCheckpoint,
                    Some(&*n),
                    n.input.lab_query_intent_checkpoint(&n.query)
                )? {
                    let writer = measured!(
                        QueryIdentity,
                        Some(&*n),
                        (|| {
                            n.input
                                .lab_query_intent_writer(&n.query)?
                                .ok_or(Error::OwnershipMismatch)
                        })()
                    )?;
                    measured!(
                        QueryHeldNegatives,
                        Some(&*n),
                        (|| {
                            if query_writer.is_some_and(|original| original != writer)
                                || !matches!(n.input.context(), Err(Error::OwnershipMismatch))
                                || !matches!(
                                    query_source
                                        .as_ref()
                                        .ok_or(Error::Interrupted)?
                                        .verify_acknowledged_history(),
                                    Err(Error::OwnershipMismatch)
                                )
                            {
                                return Err(Error::OwnershipMismatch);
                            }
                            Ok(())
                        })()
                    )?;
                    query_writer = Some(writer);
                    query_negatives += 2;
                    if query_held >= 2 {
                        measured!(
                            QueryRelease,
                            Some(&*n),
                            n.input.lab_release_query_intent(&n.query)
                        )?;
                        query_released = true;
                        own_query_intent = Some(
                            serde_json::json!({"index":writer.0,"pid":writer.1,"start":writer.2,"queued_polls":1,"held_pending_polls":query_held,"negative_checks":query_negatives,"released":true}),
                        );
                    } else {
                        query_held += 1;
                    }
                }
            }
            if n.completed.is_empty() && matches!(n.step, Step::Intent) && !own_released {
                let r = n.request.as_ref().ok_or(Error::Interrupted)?.clone();
                if !own_queued {
                    measured!(PolicyHold, Some(&*n), n.input.lab_hold_policy_intent(&r))?;
                    own_negatives += measured!(
                        PolicyQueuedNegatives,
                        Some(&*n),
                        n.input.lab_policy_intent_negatives(&r)
                    )?;
                    own_queued = true;
                }
                if measured!(
                    PolicyCheckpoint,
                    Some(&*n),
                    n.input.lab_policy_intent_checkpoint(&r)
                )? {
                    if own_held == 0 {
                        own_negatives += measured!(
                            PolicyHeldNegatives,
                            Some(&*n),
                            n.input.lab_policy_intent_negatives(&r)
                        )?;
                    }
                    let writer = measured!(
                        PolicyIdentity,
                        Some(&*n),
                        (|| {
                            n.input
                                .lab_policy_intent_writer(&r)?
                                .ok_or(Error::OwnershipMismatch)
                        })()
                    )?;
                    if own_held >= 2 {
                        measured!(
                            PolicyRelease,
                            Some(&*n),
                            n.input.lab_release_policy_intent(&r)
                        )?;
                        own_released = true;
                        own_intent = Some(
                            serde_json::json!({"index":writer.0,"pid":writer.1,"start":writer.2,"queued_polls":1,"held_pending_polls":own_held,"negative_checks":own_negatives,"released":true}),
                        );
                    } else {
                        own_held += 1;
                    }
                }
            }
            if n.completed.len() == 2 && matches!(n.step, Step::Intent) && !armed {
                let r = n.request.as_ref().ok_or(Error::Interrupted)?;
                match fault {
                    1 | 3 => kernel::bootstrap::lab_arm(r, fault),
                    2 => n.input.service_mut()?.lab_hold_bootstrap_result()?,
                    _ => (),
                }
                armed = true;
            }
            if fault == 2
                && n.completed.len() == 2
                && matches!(n.step, Step::Result)
                && n.input.lab_policy_result_checkpoint(
                    n.request.as_ref().ok_or(Error::Interrupted)?,
                    n.verified.as_ref().ok_or(Error::Interrupted)?,
                )?
            {
                original_charge = Some(n.input.lab_bootstrap_result_charge(false)?.0);
                result_held = true;
                n.fail(Error::ChildFailed);
            }
            match measured!(
                NativePoll,
                pending.as_ref().and_then(|p| p.native.as_deref()),
                (|| pending.as_mut().ok_or(Error::Interrupted)?.poll())()
            ) {
                Ok(Some(value)) => break Ok(value),
                Ok(None) => {
                    let sleep_started = std::time::Instant::now();
                    std::thread::sleep(Duration::from_millis(1));
                    measurements.driver.sleep(sleep_started.elapsed());
                }
                Err(error) => break Err(error),
            }
        };
        match outcome {
            Ok(value) => {
                if !matches!(fault, 0 | 6) {
                    return Err(Error::OwnershipMismatch);
                }
                complete = Some(value);
            }
            Err(error) => {
                let n = pending
                    .as_mut()
                    .ok_or(Error::Interrupted)?
                    .native
                    .as_mut()
                    .ok_or(Error::Interrupted)?;
                let step = match n.step {
                    Step::QueryIntent => "query_intent",
                    Step::QueryBirth => "query_birth",
                    Step::QueryReading => "query_reading",
                    Step::QueryResult => "query_result",
                    Step::Intent => "intent",
                    Step::Birth => "birth",
                    Step::Reading => "reading",
                    Step::Result => "result",
                    Step::Next => "next",
                    Step::Complete => "complete",
                };
                eprintln!(
                    "LAB_SECRET_BOOTSTRAP_POLL_FAILURE step={step} reason={error:?} request_present={} query_child_present={}",
                    n.request.is_some(),
                    n.query_child.is_some()
                );
                let Some(request) = n.request.as_ref() else {
                    return Err(error);
                };
                let request = request.clone();
                eprintln!(
                    "LAB_SECRET_BOOTSTRAP_FAILURE scope={:?} reason={error:?} requested_at={} deadline={} now={}",
                    request.scope(),
                    request.requested_at(),
                    request.deadline(),
                    vprouter_core::health::boot_seconds()
                );
                if !armed
                    || !(matches!(fault, 1 | 3) && error == Error::DescriptorInventory
                        || fault == 2 && result_held && error == Error::ChildFailed)
                {
                    return Err(error);
                }
                let collect_end = vprouter_core::health::boot_seconds() + 2.;
                loop {
                    n.collect();
                    if matches!(fault, 1 | 3) {
                        failed_constructor = kernel::bootstrap::lab_failed_context(&request)?;
                    }
                    if n.reaped() && (fault == 2 || failed_constructor.is_some()) {
                        break;
                    }
                    if vprouter_core::health::boot_seconds() >= collect_end {
                        return Err(Error::Deadline);
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
                if fault == 2 {
                    let (charge, mut evidence) = n.input.lab_bootstrap_result_charge(true)?;
                    original_charge
                        .as_ref()
                        .ok_or(Error::Interrupted)?
                        .same_original(&charge)?;
                    evidence["charge_retained_before_cancel"] = serde_json::json!(true);
                    evidence["charge_retained_after_collection"] = serde_json::json!(true);
                    evidence["charge_retained_after_retries"] = serde_json::json!(false);
                    evidence["charge_retained_after_drop"] = serde_json::json!(false);
                    retained_result_writer = Some(evidence);
                }
                let step = std::mem::discriminant(&n.step);
                let before = super::lab_charges();
                let births = kernel::lab_native_births();
                for _ in 0..2 {
                    if !matches!(pending.as_mut().ok_or(Error::Interrupted)?.poll(), Err(e) if e == error)
                    {
                        return Err(Error::OwnershipMismatch);
                    }
                    let n = pending
                        .as_mut()
                        .ok_or(Error::Interrupted)?
                        .native
                        .as_mut()
                        .ok_or(Error::Interrupted)?;
                    if n.failure != Some(error)
                        || std::mem::discriminant(&n.step) != step
                        || !Rc::ptr_eq(n.request.as_ref().ok_or(Error::Interrupted)?, &request)
                        || n.input.context().is_ok()
                        || n.input.require_complete().is_ok()
                    {
                        return Err(Error::OwnershipMismatch);
                    }
                }
                if before != super::lab_charges() || births != kernel::lab_native_births() {
                    return Err(Error::OwnershipMismatch);
                }
                if fault == 2 {
                    let n = pending
                        .as_mut()
                        .ok_or(Error::Interrupted)?
                        .native
                        .as_mut()
                        .ok_or(Error::Interrupted)?;
                    original_charge
                        .as_ref()
                        .ok_or(Error::Interrupted)?
                        .same_original(&n.input.lab_bootstrap_result_charge(true)?.0)?;
                    retained_result_writer.as_mut().ok_or(Error::Interrupted)?["charge_retained_after_retries"] =
                        serde_json::json!(true);
                }
                retry = Some(
                    serde_json::json!({"polls":2,"native_births_before":births,"native_births_after":kernel::lab_native_births(),"charges_before":before,"charges_after":super::lab_charges(),"same_original_request":true,"same_step":true,"original_error_retained":true,"operational_owner_reuse_refused":true}),
                );
            }
        }
    }
    let mut operations = Vec::new();
    let mut queries = Vec::new();
    let mut final_process_at = None;
    let mut process_verified_at = Vec::new();
    let preparation = if let Some(owner) = handoff.owner.as_mut() {
        owner.lab_preparation()?
    } else {
        let n = if let Some(v) = &mut complete {
            v.native.as_mut()
        } else {
            pending.as_mut().and_then(|p| p.native.as_mut())
        }
        .ok_or(Error::Interrupted)?;
        for (q, v) in &mut n.completed {
            queries.push(q.lab_evidence()?);
            operations.push(v.lab_evidence()?);
        }
        if let Some(q) = &n.query_accepted {
            queries.push(q.lab_evidence()?);
        }
        if let Some(v) = &mut n.verified {
            operations.push(v.lab_evidence()?);
        }
        final_process_at = n.final_verified_at;
        process_verified_at = n.process_verified_at.clone();
        n.input.lab_preparation()?
    };
    let writer_count = if matches!(fault, 4 | 5) {
        87
    } else if matches!(fault, 1 | 3) {
        103
    } else {
        105
    };
    let writers = preparation["writers"]
        .as_array()
        .ok_or(Error::OwnershipMismatch)?;
    let prefix = handoff.host["preparation"]["writers"]
        .as_array()
        .ok_or(Error::OwnershipMismatch)?;
    if writers.len() != writer_count
        || writers.get(..87) != Some(prefix.as_slice())
        || preparation["native_children_reaped"] != true
        || preparation["member_native_jobs_collected"] != false
        || preparation["service_reserved"] != true
        || preparation["canonical_pending"] != (fault == 2)
        || preparation["mutation_fenced"] != matches!(fault, 2 | 4 | 5)
        || preparation["entry_phase"] != "creating"
        || preparation["entry_links_absent"] != true
        || preparation["entry_attempt_absent"] != true
        || preparation["entry_terminal_absent"] != true
        || preparation["entry_producer"] != handoff.host["preparation"]["entry_producer"]
    {
        return Err(Error::OwnershipMismatch);
    }
    for key in [
        "wireguard",
        "netfilter",
        "producer_creation",
        "producer_binding",
        "producer_binding_query",
        "producer_query",
        "quarantine_query",
        "movement_query",
        "inspection",
        "attachment",
        "fresh_transport",
        "host_link",
        "base_network",
        "data_network",
        "transport_network",
        "canonical_owner_epoch",
    ] {
        if preparation[key] != handoff.host["preparation"][key] {
            return Err(Error::OwnershipMismatch);
        }
    }
    if !matches!(fault, 4 | 5) {
        let own = own_intent.as_ref().ok_or(Error::OwnershipMismatch)?;
        let query = own_query_intent.as_ref().ok_or(Error::OwnershipMismatch)?;
        if query["index"] != 87
            || writers[87]["pid"] != query["pid"]
            || writers[87]["start"] != query["start"]
            || writers[87]["actual_wait_status"] != 0
            || writers[87]["verified_at"].is_null()
        {
            return Err(Error::OwnershipMismatch);
        }
        if own["index"] != 90
            || writers[90]["pid"] != own["pid"]
            || writers[90]["start"] != own["start"]
            || writers[90]["actual_wait_status"] != 0
            || writers[90]["verified_at"].is_null()
        {
            return Err(Error::OwnershipMismatch);
        }
        let names = ["host", "transport", "data"];
        for (i, writer) in writers.iter().enumerate().skip(87) {
            let scope = (i - 87) / 6;
            let stage = (i - 87) % 6;
            let phase = format!(
                "bootstrap_{}_{}{}",
                names[scope],
                if stage < 3 { "query_" } else { "" },
                ["intent", "birth", "result"][stage % 3]
            );
            let end = queries[scope]["deadline"]
                .as_f64()
                .ok_or(Error::OwnershipMismatch)?;
            let queued = writer["queued_at"]
                .as_f64()
                .ok_or(Error::OwnershipMismatch)?;
            let failed = fault == 2 && i == 104;
            if writer["phase"] != phase
                || !queued.is_finite()
                || queued < end - 2.
                || queued >= end
                || writer["io_deadline"] != end
                || writer["parent_deadline"] != end
                || writer["actual_wait_status"] != if failed { 9 } else { 0 }
                || if failed {
                    !writer["verified_at"].is_null()
                } else {
                    writer["verified_at"]
                        .as_f64()
                        .is_none_or(|at| !at.is_finite() || at < queued || at >= end)
                }
            {
                return Err(Error::OwnershipMismatch);
            }
        }
    }
    if !matches!(fault, 4 | 5) {
        if queries.len() != 3 || operations.len() != if matches!(fault, 1 | 3) { 2 } else { 3 } {
            return Err(Error::OwnershipMismatch);
        }
        for (index, query) in queries.iter().enumerate() {
            let history = &preparation["bootstrap_queries"][index];
            if query["actual_wait_status"] != 0
                || query["birth"] != history["birth"]
                || query["facts"] != history["facts"]
                || query["verified_at"] != history["verified_at"]
            {
                return Err(Error::OwnershipMismatch);
            }
        }
        for (index, op) in operations.iter().enumerate() {
            let history = &preparation["bootstrap"][index];
            if op["actual_wait_status"] != 0
                || op["eof"] != true
                || op["request"] != history["request"]
                || op["birth"] != history["birth"]
                || op["query"] != history["query"]
                || op["requested_at"] != queries[index]["requested_at"]
                || op["deadline"] != queries[index]["deadline"]
                || op["acknowledged"] != !(fault == 2 && index == 2)
            {
                return Err(Error::OwnershipMismatch);
            }
            if fault == 2 && index == 2 {
                if !history["result"].is_null() || !history["verified_at"].is_null() {
                    return Err(Error::OwnershipMismatch);
                }
                let proposal = &preparation["pending_bootstrap"][index];
                if proposal["request"] != history["request"]
                    || proposal["birth"] != history["birth"]
                    || proposal["result"] != op["result"]
                    || proposal["verified_at"] != op["accepted_at"]
                {
                    return Err(Error::OwnershipMismatch);
                }
            } else if op["result"] != history["result"]
                || op["accepted_at"] != history["verified_at"]
            {
                return Err(Error::OwnershipMismatch);
            }
        }
    }
    let completed_scopes = if matches!(fault, 4 | 5) {
        0
    } else if matches!(fault, 0 | 6) {
        3
    } else {
        2
    };
    if process_verified_at.len() != completed_scopes {
        return Err(Error::OwnershipMismatch);
    }
    for (index, at) in process_verified_at.iter().enumerate() {
        let end = queries[index]["deadline"]
            .as_f64()
            .ok_or(Error::OwnershipMismatch)?;
        let ack = writers[87 + index * 6 + 5]["verified_at"]
            .as_f64()
            .ok_or(Error::OwnershipMismatch)?;
        if !at.is_finite() || *at < ack || *at >= end {
            return Err(Error::OwnershipMismatch);
        }
    }
    if matches!(fault, 1..=5) && final_process_at.is_some() {
        return Err(Error::OwnershipMismatch);
    }
    if let Some(c) = &failed_constructor
        && (c["native_born"] != (fault == 1)
            || c["durable_birth_released"] != false
            || c["borrowed_registration_count"] != 2
            || !c["original_start"].is_null()
            || !c["birth"].is_null()
            || c["complete_native_registration"] != false
            || !c["result"].is_null()
            || c["actual_wait_status"]
                != if fault == 1 {
                    serde_json::json!(9)
                } else {
                    serde_json::Value::Null
                })
    {
        return Err(Error::OwnershipMismatch);
    }
    let before_drop = super::lab_charges();
    let expected = match fault {
        2 => [4, 3],
        3 => [2, 2],
        4 => [5, 5],
        5 => [4, 4],
        _ => [3, 3],
    };
    if before_drop != expected {
        return Err(Error::OwnershipMismatch);
    }
    let canonical_negative_checks = if matches!(fault, 0 | 6) {
        complete
            .as_ref()
            .ok_or(Error::Interrupted)?
            .native
            .as_ref()
            .ok_or(Error::Interrupted)?
            .input
            .context()?
            .service
            .lab_bootstrap_schema_checks()?
    } else {
        0
    };
    if !matches!(fault, 4 | 5)
        && (!own_released
            || own_held != 2
            || own_negatives != 12
            || !query_released
            || query_held != 2
            || query_negatives != 6)
    {
        return Err(Error::OwnershipMismatch);
    }
    let mut witness = serde_json::json!({"schema":1,"fault":fault,"own_intent_polling":own_intent,"own_query_intent_polling":own_query_intent,"canonical_negative_checks":canonical_negative_checks,"host_addition":handoff.host,"handoff":handoff.evidence,"preparation":preparation,
        "operations":operations,"queries":queries,"failed_constructor":failed_constructor,"failure_retry":retry,"retained_result_writer":retained_result_writer,
        "charges_before_drop":before_drop,"charges_after_drop":serde_json::Value::Null,"final_process_verified_at":final_process_at,"scope_process_verified_at":process_verified_at,
        "result_writer_held":result_held,"whole_chain_retained_after_drop":false,"original_nine_contexts_retained_after_drop":false,
        "operational_context_retained_after_drop":false,"bootstrap_context_retained_after_drop":false,
        "bootstrap_context_created":bootstrap_anchor.is_some(),"bootstrap_all_scopes_acknowledged":matches!(fault,0|6),
        "parent_pristine":vprouter_core::secret_boundary::pristine(),"placement_authorized":false,"up_authorized":false,"health_ready_authorized":false,
        "resource_cleanup_authorized":false,"multi_exit_runtime_proven":false,"requirement8_complete":false});
    drop(complete);
    drop(pending);
    drop(handoff.owner);
    handoff.original_anchors.require_retained()?;
    if handoff.anchor.upgrade().is_none()
        || bootstrap_anchor
            .as_ref()
            .is_some_and(|w| w.upgrade().is_none())
        || super::lab_charges() != before_drop
    {
        return Err(Error::OwnershipMismatch);
    }
    if let Some(charge) = &original_charge {
        let (pid, start, status) = charge.facts()?;
        if witness["retained_result_writer"]["pid"] != pid
            || witness["retained_result_writer"]["start"] != start
            || status != Some(9)
        {
            return Err(Error::OwnershipMismatch);
        }
        witness["retained_result_writer"]["charge_retained_after_drop"] = serde_json::json!(true);
    }
    for key in [
        "whole_chain_retained_after_drop",
        "original_nine_contexts_retained_after_drop",
        "operational_context_retained_after_drop",
    ] {
        witness[key] = serde_json::json!(true);
    }
    witness["bootstrap_context_retained_after_drop"] =
        serde_json::json!(bootstrap_anchor.is_some());
    witness["charges_after_drop"] = serde_json::json!(super::lab_charges());
    println!("{}", serde_json::json!({"case":label,"result":"PASS"}));
    println!("LAB_SECRET_BOOTSTRAP {witness}");
    Ok(())
}

#[cfg(test)]
mod lab_diagnostics {
    use super::{Error, Native, Step};
    use std::io::Write;
    use std::time::Duration;

    #[derive(Clone, Copy)]
    pub(super) enum Helper {
        QuerySource,
        QueryHold,
        QueryCheckpoint,
        QueryIdentity,
        QueryHeldNegatives,
        QueryRelease,
        PolicyHold,
        PolicyQueuedNegatives,
        PolicyCheckpoint,
        PolicyHeldNegatives,
        PolicyIdentity,
        PolicyRelease,
        NativePoll,
    }
    const HELPERS: [Helper; 13] = [
        Helper::QuerySource,
        Helper::QueryHold,
        Helper::QueryCheckpoint,
        Helper::QueryIdentity,
        Helper::QueryHeldNegatives,
        Helper::QueryRelease,
        Helper::PolicyHold,
        Helper::PolicyQueuedNegatives,
        Helper::PolicyCheckpoint,
        Helper::PolicyHeldNegatives,
        Helper::PolicyIdentity,
        Helper::PolicyRelease,
        Helper::NativePoll,
    ];
    impl Helper {
        fn label(self) -> &'static str {
            match self {
                Self::QuerySource => "query_source",
                Self::QueryHold => "query_hold",
                Self::QueryCheckpoint => "query_checkpoint",
                Self::QueryIdentity => "query_identity",
                Self::QueryHeldNegatives => "query_held_negatives",
                Self::QueryRelease => "query_release",
                Self::PolicyHold => "policy_hold",
                Self::PolicyQueuedNegatives => "policy_queued_negatives",
                Self::PolicyCheckpoint => "policy_checkpoint",
                Self::PolicyHeldNegatives => "policy_held_negatives",
                Self::PolicyIdentity => "policy_identity",
                Self::PolicyRelease => "policy_release",
                Self::NativePoll => "native_poll",
            }
        }
    }
    // Optional clocks grant no deadline authority and never carry OS error text.
    fn clock(id: rustix::time::DynamicClockId<'_>) -> Option<u128> {
        rustix::time::clock_gettime_dynamic(id)
            .ok()
            .and_then(timespec_ns)
    }
    fn timespec_ns(value: rustix::time::Timespec) -> Option<u128> {
        let seconds = u128::try_from(value.tv_sec).ok()?;
        let nanos = u128::try_from(value.tv_nsec).ok()?;
        if nanos >= 1_000_000_000 {
            return None;
        }
        seconds.checked_mul(1_000_000_000)?.checked_add(nanos)
    }
    pub(super) fn thread_cpu() -> Option<u128> {
        clock(rustix::time::DynamicClockId::Known(
            rustix::time::ClockId::ThreadCPUTime,
        ))
    }
    pub(super) fn boot_time() -> Option<u128> {
        clock(rustix::time::DynamicClockId::Boottime)
    }
    // The retained f64 scalar already has clock/conversion precision limits.
    // Reject the exclusive u128 upper bound before Rust's saturating float cast.
    fn requested_ns(seconds: f64) -> Option<u128> {
        let nanos = seconds * 1_000_000_000.;
        if !seconds.is_finite() || seconds < 0. || !nanos.is_finite() || nanos >= 2_f64.powi(128) {
            return None;
        }
        Some(nanos as u128)
    }
    #[derive(Clone, Copy, Default)]
    struct Cpu {
        calls: u64,
        samples: u64,
        cpu_ns: u128,
        sample_errors: u64,
    }
    pub(super) struct Driver {
        cpu: [Cpu; 13],
        sleep_calls: u64,
        sleep_requested: u128,
        sleep_elapsed: u128,
        constructor_attempted: bool,
        constructor_elapsed: Option<u128>,
        creator: u32,
        stopped: bool,
        exportable: bool,
        // Neither Send nor Sync; fork copies remain private.
        _local: std::marker::PhantomData<std::rc::Rc<()>>,
    }
    impl Driver {
        fn new() -> Self {
            Self {
                cpu: [Cpu::default(); 13],
                sleep_calls: 0,
                sleep_requested: 0,
                sleep_elapsed: 0,
                constructor_attempted: false,
                constructor_elapsed: None,
                creator: std::process::id(),
                stopped: false,
                exportable: false,
                _local: std::marker::PhantomData,
            }
        }
        pub(super) fn cpu(&mut self, helper: Helper, start: Option<u128>, end: Option<u128>) {
            if self.stopped {
                return;
            }
            let row = &mut self.cpu[helper as usize];
            row.calls = row.calls.saturating_add(1);
            if let Some(delta) = start.zip(end).and_then(|(a, b)| b.checked_sub(a)) {
                row.samples = row.samples.saturating_add(1);
                row.cpu_ns = row.cpu_ns.saturating_add(delta);
            } else {
                row.sample_errors = row.sample_errors.saturating_add(1);
            }
        }
        pub(super) fn sleep(&mut self, elapsed: Duration) {
            if self.stopped {
                return;
            }
            self.sleep_calls = self.sleep_calls.saturating_add(1);
            self.sleep_requested = self.sleep_requested.saturating_add(1_000_000);
            self.sleep_elapsed = self.sleep_elapsed.saturating_add(elapsed.as_nanos());
        }
        pub(super) fn constructor(&mut self, sample: impl FnOnce() -> (Option<u128>, f64)) {
            if self.stopped || self.constructor_attempted {
                return;
            }
            self.constructor_attempted = true;
            let (now, requested) = sample();
            self.constructor_elapsed = now
                .zip(requested_ns(requested))
                .and_then(|(now, requested)| now.checked_sub(requested));
        }
        fn stop(&mut self, creator: u32) {
            if !self.stopped {
                self.stopped = true;
                self.exportable = self.creator == creator;
            }
        }
        fn emit(&self, out: &mut impl Write) -> std::io::Result<()> {
            if !self.stopped || !self.exportable {
                return Ok(());
            }
            for helper in HELPERS {
                let Cpu {
                    calls,
                    samples,
                    cpu_ns,
                    sample_errors,
                } = self.cpu[helper as usize];
                writeln!(
                    out,
                    "LAB_SECRET_BOOTSTRAP_DRIVER_CPU helper={} calls={calls} samples={samples} cpu_ns={cpu_ns} sample_errors={sample_errors} measurement=bracketing_parent_thread_cpu grouping=wrapper_helper",
                    helper.label()
                )?;
            }
            writeln!(
                out,
                "LAB_SECRET_BOOTSTRAP_DRIVER_SLEEP calls={} requested_ns={} elapsed_ns={} measurement=existing_sleep_elapsed grouping=driver_loop",
                self.sleep_calls, self.sleep_requested, self.sleep_elapsed
            )?;
            writeln!(
                out,
                "LAB_SECRET_BOOTSTRAP_DRIVER_CONSTRUCTOR samples={} elapsed_ns={} sample_errors={} measurement=original_request_to_first_wrapper grouping=driver_once",
                u8::from(self.constructor_elapsed.is_some()),
                self.constructor_elapsed.unwrap_or(0),
                u8::from(self.constructor_attempted && self.constructor_elapsed.is_none())
            )
        }
    }
    pub(super) struct Counters {
        pub query_queued: bool,
        pub query_held: usize,
        pub query_negatives: usize,
        pub query_released: bool,
        pub own_queued: bool,
        pub own_held: usize,
        pub own_negatives: usize,
        pub own_released: bool,
    }
    pub(super) struct Measurements {
        totals: [(u64, Duration); HELPERS.len()],
        emitted: bool,
        pub(super) driver: Driver,
    }
    impl Measurements {
        pub(super) fn new() -> Self {
            Self {
                totals: [(0, Duration::ZERO); HELPERS.len()],
                emitted: false,
                driver: Driver::new(),
            }
        }
        pub(super) fn record(&mut self, helper: Helper, elapsed: Duration) {
            let (calls, duration) = &mut self.totals[helper as usize];
            *calls = calls.saturating_add(1);
            *duration = duration.saturating_add(elapsed);
        }
        pub(super) fn failure(
            &mut self,
            helper: Helper,
            error: Error,
            native: Option<&Native>,
            counters: Counters,
        ) {
            if self.emitted {
                return;
            }
            self.emitted = true;
            let nested = super::super::super::super::owned::preparation::lab_cost::stop_snapshot();
            self.driver.stop(std::process::id());
            // Read only retained scalars: logging must not revalidate or mask the error.
            let step = native.map_or("absent", |n| match n.step {
                Step::QueryIntent => "query_intent",
                Step::QueryBirth => "query_birth",
                Step::QueryReading => "query_reading",
                Step::QueryResult => "query_result",
                Step::Intent => "intent",
                Step::Birth => "birth",
                Step::Reading => "reading",
                Step::Result => "result",
                Step::Next => "next",
                Step::Complete => "complete",
            });
            let requested_at = native.map(|n| n.query.requested_at());
            let deadline = native.map(|n| n.query.deadline());
            let now = vprouter_core::health::boot_seconds();
            // Best-effort output cannot replace the original error with an IO error/panic.
            let mut stderr = std::io::stderr().lock();
            let _ = writeln!(
                stderr,
                "LAB_SECRET_BOOTSTRAP_BOUNDARY_FAILURE helper={} step={step} reason={error:?} query_present={} query_child_present={} query_accepted_present={} policy_present={} query_queued={} query_held={} query_negatives={} query_released={} own_queued={} own_held={} own_negatives={} own_released={} original_requested_at={requested_at:?} original_deadline={deadline:?} observed_boot_now={now}",
                helper.label(),
                native.is_some(),
                native.is_some_and(|n| n.query_child.is_some()),
                native.is_some_and(|n| n.query_accepted.is_some()),
                native.is_some_and(|n| n.request.is_some()),
                counters.query_queued,
                counters.query_held,
                counters.query_negatives,
                counters.query_released,
                counters.own_queued,
                counters.own_held,
                counters.own_negatives,
                counters.own_released,
            );
            // Fixed-size, first-error prefix totals, including nested validation/IO.
            // Instant measures elapsed wrapper time only; it grants no deadline authority.
            for helper in HELPERS {
                let (calls, duration) = self.totals[helper as usize];
                let _ = writeln!(
                    stderr,
                    "LAB_SECRET_BOOTSTRAP_WRAPPER_TOTAL helper={} calls={calls} elapsed_ns={} measurement=wrapper_elapsed_including_nested_validation",
                    helper.label(),
                    duration.as_nanos(),
                );
            }
            if let Some(snapshot) = nested {
                snapshot.emit(&mut stderr);
            }
            let _ = self.driver.emit(&mut stderr);
        }
    }
    #[cfg(test)]
    mod driver_tests {
        use super::*;
        #[test]
        fn pairs_and_helper_attribution() {
            let mut d = Driver::new();
            for helper in HELPERS {
                d.cpu(helper, Some(7), Some(12));
                d.cpu(helper, Some(12), Some(12));
                for pair in [
                    (None, Some(1)),
                    (Some(1), None),
                    (None, None),
                    (Some(2), Some(1)),
                ] {
                    d.cpu(helper, pair.0, pair.1);
                }
            }
            for row in d.cpu {
                assert_eq!(
                    (row.calls, row.samples, row.cpu_ns, row.sample_errors),
                    (6, 2, 5, 4)
                );
            }
        }
        #[test]
        fn distinct_helper_counts_are_not_merged() {
            let mut d = Driver::new();
            for (index, helper) in HELPERS.into_iter().enumerate() {
                for _ in 0..=index {
                    d.cpu(helper, Some(10), Some(10 + index as u128));
                }
            }
            for (index, row) in d.cpu.into_iter().enumerate() {
                assert_eq!(row.calls, index as u64 + 1);
                assert_eq!(row.samples, row.calls);
                assert_eq!(row.cpu_ns, index as u128 * (index as u128 + 1));
                assert_eq!(row.sample_errors, 0);
            }
        }
        #[test]
        fn clock_conversion_rejects_malformed_values() {
            use rustix::time::Timespec;
            assert_eq!(
                timespec_ns(Timespec {
                    tv_sec: 2,
                    tv_nsec: 3
                }),
                Some(2_000_000_003)
            );
            for (tv_sec, tv_nsec) in [(-1, 0), (0, -1), (0, 1_000_000_000)] {
                assert_eq!(timespec_ns(Timespec { tv_sec, tv_nsec }), None);
            }
            assert_eq!(requested_ns(1.5), Some(1_500_000_000));
            for value in [
                -1.,
                f64::NAN,
                f64::INFINITY,
                f64::NEG_INFINITY,
                f64::MAX,
                2_f64.powi(128) / 1e9,
            ] {
                assert_eq!(requested_ns(value), None);
            }
        }
        #[test]
        fn constructor_attempts_once_including_errors() {
            for (now, requested, expected) in [
                (Some(1_500_000_007), 1.5, Some(7)),
                (Some(1_500_000_000), 1.5, Some(0)),
                (None, 1., None),
                (Some(0), 1., None),
                (Some(10), f64::NAN, None),
                (Some(10), -1., None),
                (Some(10), f64::MAX, None),
            ] {
                let mut d = Driver::new();
                d.constructor(|| (now, requested));
                d.constructor(|| panic!("constructor retried"));
                assert!(d.constructor_attempted);
                assert_eq!(d.constructor_elapsed, expected);
            }
        }
        #[test]
        fn counters_and_durations_saturate_independently() {
            let mut d = Driver::new();
            d.cpu[0] = Cpu {
                calls: u64::MAX,
                samples: u64::MAX,
                cpu_ns: u128::MAX - 1,
                sample_errors: u64::MAX,
            };
            d.cpu(Helper::QuerySource, Some(0), Some(2));
            d.cpu(Helper::QuerySource, None, None);
            let row = d.cpu[0];
            assert_eq!(
                (row.calls, row.samples, row.cpu_ns, row.sample_errors),
                (u64::MAX, u64::MAX, u128::MAX, u64::MAX)
            );
            d.sleep(Duration::from_nanos(9));
            assert_eq!(
                (d.sleep_calls, d.sleep_requested, d.sleep_elapsed),
                (1, 1_000_000, 9)
            );
            d.sleep_calls = u64::MAX;
            d.sleep_requested = u128::MAX - 1;
            d.sleep_elapsed = u128::MAX - 1;
            d.sleep(Duration::from_nanos(2));
            assert_eq!(
                (d.sleep_calls, d.sleep_requested, d.sleep_elapsed),
                (u64::MAX, u128::MAX, u128::MAX)
            );
        }
        #[test]
        fn export_requires_stop_and_creator_and_freezes_collection() {
            let mut d = Driver::new();
            let mut out = Vec::new();
            d.emit(&mut out).unwrap();
            assert!(out.is_empty());
            d.stop(d.creator);
            d.cpu(Helper::QuerySource, Some(0), Some(10));
            d.sleep(Duration::from_nanos(10));
            d.constructor(|| panic!("sample after stop"));
            assert_eq!(d.cpu[0].calls, 0);
            assert_eq!(d.sleep_calls, 0);
            assert!(!d.constructor_attempted);
            d.emit(&mut out).unwrap();
            assert_eq!(out.iter().filter(|&&b| b == b'\n').count(), 15);
            let mut foreign = Driver::new();
            foreign.stop(foreign.creator.wrapping_add(1));
            foreign.stop(foreign.creator);
            let mut out = Vec::new();
            foreign.emit(&mut out).unwrap();
            assert!(out.is_empty());
        }
        #[test]
        fn output_bound_and_writer_errors() {
            let mut d = Driver::new();
            d.cpu.fill(Cpu {
                calls: u64::MAX,
                samples: u64::MAX,
                cpu_ns: u128::MAX,
                sample_errors: u64::MAX,
            });
            d.sleep_calls = u64::MAX;
            d.sleep_requested = u128::MAX;
            d.sleep_elapsed = u128::MAX;
            d.constructor_attempted = true;
            d.constructor_elapsed = Some(u128::MAX);
            d.stop(d.creator);
            let mut out = Vec::new();
            d.emit(&mut out).unwrap();
            assert_eq!(out.len(), 3761);
            assert_eq!(
                out.split_inclusive(|&b| b == b'\n')
                    .map(|line| line.len())
                    .max(),
                Some(266)
            );
            struct Broken;
            impl Write for Broken {
                fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                    Err(std::io::ErrorKind::BrokenPipe.into())
                }
                fn flush(&mut self) -> std::io::Result<()> {
                    Ok(())
                }
            }
            assert_eq!(
                d.emit(&mut Broken).unwrap_err().kind(),
                std::io::ErrorKind::BrokenPipe
            );
            assert_eq!(d.cpu[0].calls, u64::MAX);
        }
    }
}
