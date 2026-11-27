//! Exact owner-prepared handles selected for the D11 guard boundary.
use super::super::{
    Error, Result,
    attachment::operational::bootstrap::BootstrappedOwner,
    inventory::{GuardAuthority, GuardInputs, Registration},
    owned::Transaction,
    producer::ProducerGroup,
};
use std::{net::Ipv4Addr, os::fd::BorrowedFd, rc::Rc};
use vprouter_core::health::Binding;
use vprouter_netfilter::Actuator;
use vprouter_network::NativeNetwork;

pub(in super::super) struct GuardOperationPins {
    pub(in super::super) transaction: Transaction,
    pub(in super::super) producer: Rc<ProducerGroup>,
    pub(in super::super) resolver: Ipv4Addr,
    pub(in super::super) health: Binding,
    pub(in super::super) enrollment: Option<super::super::enrollment::AuthorizedEnrollment>,
}

pub(in super::super) struct GuardCustodyInputs {
    creator: u32,
    registration: Registration,
    networks: [NativeNetwork; 3],
    actuators: [Actuator; 3],
    operation: Option<GuardOperationPins>,
}

pub(in super::super) struct ScopeSockets {
    pub(in super::super) registration: Registration,
    pub(in super::super) networks: [NativeNetwork; 3],
    pub(in super::super) actuators: [Actuator; 3],
}

fn descriptors<'a>(
    networks: &'a [NativeNetwork; 3],
    actuators: &'a [Actuator; 3],
) -> Result<Vec<BorrowedFd<'a>>> {
    let mut fds: Vec<_> = networks
        .iter()
        .flat_map(NativeNetwork::descriptors)
        .chain(actuators.iter().flat_map(Actuator::guard_descriptors))
        .collect();
    for actuator in actuators {
        fds.extend(
            actuator
                .guard_producer_descriptor()
                .map_err(|_| Error::DescriptorPolicy)?,
        );
    }
    Ok(fds)
}

impl GuardCustodyInputs {
    /// HOST, TRANSPORT and DATA, in that order. Each role must have
    /// completed a fresh socket-only operation.
    pub(in super::super) fn new(
        networks: [NativeNetwork; 3],
        actuators: [Actuator; 3],
        operation: Option<GuardOperationPins>,
    ) -> Result<Self> {
        let registration = Registration::owned(&descriptors(&networks, &actuators)?)?;
        Ok(Self {
            creator: std::process::id(),
            registration,
            networks,
            actuators,
            operation,
        })
    }

    /// Select the scope socket pairs, the original namespace pins and the
    /// admitted container process. The caller selects the producer's
    /// read-only custody separately when it includes operational pins.
    pub(in super::super) fn select_guard(
        &self,
        original: &BootstrappedOwner,
        inputs: &mut GuardInputs,
    ) -> Result<()> {
        if self.creator != std::process::id() {
            return Err(Error::OwnershipMismatch);
        }
        original.select_guard_custody(inputs)?;
        self.select_scope_sockets(inputs)
    }

    fn select_scope_sockets(&self, inputs: &mut GuardInputs) -> Result<()> {
        inputs.include(&self.registration, GuardAuthority::SelectedMember)
    }

    #[cfg(test)]
    pub(in super::super) fn lab_scope_boundary(
        &self,
    ) -> Result<super::super::inventory::GuardBoundary> {
        let mut selected = GuardInputs::empty();
        self.select_scope_sockets(&mut selected)?;
        selected.seal()
    }

    pub(in super::super) fn into_guard(self) -> Result<(ScopeSockets, Option<GuardOperationPins>)> {
        if self.creator == std::process::id()
            || rustix::process::getppid().map(|pid| pid.as_raw_nonzero().get() as u32)
                != Some(self.creator)
            || !vprouter_core::secret_boundary::pristine()
        {
            return Err(Error::OwnershipMismatch);
        }
        let fds = descriptors(&self.networks, &self.actuators)?;
        if self.registration.retained_slots()? != fds.len()
            || fds.into_iter().any(|fd| !self.registration.contains(fd))
        {
            return Err(Error::DescriptorInventory);
        }
        Ok((
            ScopeSockets {
                registration: self.registration,
                networks: self.networks,
                actuators: self.actuators,
            },
            self.operation,
        ))
    }
}
