//! Owner start step 5: the endpoint-free host-scope quarantine.
//!
//! Installed in the caller's current network namespace (the host netns,
//! inside the owner's confined `CAP_NET_ADMIN` child) from a
//! [`Policy::host_quarantine`]. Both tables are the exact identities the full
//! attachment later expects (`<nft_table>_hq` and its emergency twin
//! `<nft_table>_hq_e`), so a retained pair from an earlier owner is accepted as
//! `Matching` and never rewritten.
//!
//! There is deliberately no removal here: host quarantine is retained across
//! stop and owner death, and a `finish` verifier only reads it back.
use crate::{
    Error, Policy, Reconciliation, Result, Scope, actuator::inspect_table_from, policy::Table,
    socket::Socket,
};
use std::time::{Duration, Instant};

const BOUND: Duration = Duration::from_secs(5);

fn tables(policy: &Policy) -> Result<[Table; 2]> {
    if !policy.quarantine_only || policy.scope != Scope::Host || policy.producer.is_some() {
        return Err(Error::InvalidInput);
    }
    Ok([policy.emergency_table(), policy.table(true)])
}

/// What one readback saw for (emergency, quarantine).
fn observe(
    socket: &mut Socket,
    wanted: &[Table; 2],
    end: Instant,
) -> Result<(u32, [Reconciliation; 2])> {
    let generation = socket.generation(end)?;
    let dump = socket.dump(1, &[], end)?;
    let emergency = inspect_table_from(socket, &wanted[0], &dump, end)?;
    let quarantine = inspect_table_from(socket, &wanted[1], &dump, end)?;
    if socket.generation(end)? != generation {
        return Err(Error::GenerationChanged);
    }
    Ok((generation, [emergency, quarantine]))
}

/// The pure install decision: which of the two tables to create, or a
/// refusal. A foreign or drifted table is never overwritten or deleted.
pub(crate) fn plan(observed: [Reconciliation; 2]) -> Result<[bool; 2]> {
    let mut create = [false; 2];
    for (slot, state) in observed.into_iter().enumerate() {
        match state {
            Reconciliation::Absent => create[slot] = true,
            Reconciliation::Matching => {}
            Reconciliation::Foreign => return Err(Error::Foreign),
            _ => return Err(Error::Drifted),
        }
    }
    Ok(create)
}

/// Install what is absent in ONE atomic batch, then read both back.
pub fn install_host_quarantine(policy: &Policy) -> Result<()> {
    let wanted = tables(policy)?;
    let end = Instant::now() + BOUND;
    let mut socket = Socket::open()?;
    let (generation, observed) = observe(&mut socket, &wanted, end)?;
    let create = plan(observed)?;
    let ops: Vec<_> = wanted
        .iter()
        .zip(create)
        .filter(|(_, create)| *create)
        .flat_map(|(table, _)| table.operations())
        .collect();
    if !ops.is_empty() {
        socket.batch(&ops, generation, end)?;
    }
    readback(&mut socket, &wanted, end)
}

/// Read-only: both tables must be present and exact.
pub fn verify_host_quarantine(policy: &Policy) -> Result<()> {
    let wanted = tables(policy)?;
    let end = Instant::now() + BOUND;
    readback(&mut Socket::open()?, &wanted, end)
}

fn readback(socket: &mut Socket, wanted: &[Table; 2], end: Instant) -> Result<()> {
    let (_, observed) = observe(socket, wanted, end)?;
    match observed {
        [Reconciliation::Matching, Reconciliation::Matching] => Ok(()),
        [a, b] if a == Reconciliation::Foreign || b == Reconciliation::Foreign => {
            Err(Error::Foreign)
        }
        _ => Err(Error::Drifted),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::fixture;
    use vprouter_core::allocation::AllocationRecord;

    fn record() -> (AllocationRecord, Policy) {
        let full = fixture(Scope::Host);
        let record = {
            use vprouter_core::{config::Configuration, profile::Profile};
            // Same public configuration as `fixture`; the quarantine-only
            // constructor never sees the profile it was validated against.
            let config = Configuration::parse(format!(r#"{{"schema_version":2,"deployment_id":"lab","site":"debdev","gateway_image":"sha256:{}","exits":[{{"id":"primary","enabled":true,"state_dir":"/lab/primary","mode":{{"kind":"mullvad","profile":"/lab/profile.conf","expected_server":"de-fra-wg-404"}}}}],"dependency_adapters":[],"client_policies":[]}}"#,"a".repeat(64)).as_bytes()).unwrap().validate_with(|_,server|Profile::parse(b"[Interface]\nPrivateKey=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nAddress=10.64.0.2/32\n[Peer]\nPublicKey=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\nAllowedIPs=0.0.0.0/0\nEndpoint=185.65.134.88:51820\n",server,None)).unwrap();
            AllocationRecord::from_configuration(&config, 1).unwrap()
        };
        (record, full)
    }

    #[test]
    fn the_endpoint_free_deny_tables_equal_the_full_policy_ones_in_every_scope() {
        let (record, _) = record();
        for scope in [Scope::Host, Scope::Transport, Scope::Data] {
            let full = fixture(scope);
            let bare = Policy::quarantine_only(&record, "lab", &record.exits[0], scope).unwrap();
            for (a, b) in [
                (full.table(true), bare.table(true)),
                (full.emergency_table(), bare.emergency_table()),
                (
                    crate::terminal::terminal_table(&full, &"c".repeat(64)).unwrap(),
                    crate::terminal::terminal_table(&bare, &"c".repeat(64)).unwrap(),
                ),
            ] {
                assert_eq!(a.name, b.name);
                assert_eq!(a.marker, b.marker);
                assert_eq!(a.operations(), b.operations());
            }
            assert!(bare.is_quarantine_only() && !full.is_quarantine_only());
            assert!(!full.compatible(&bare));
        }
    }

    #[test]
    fn a_quarantine_only_policy_has_no_native_or_permit_authority() {
        let (record, _) = record();
        let host = Policy::host_quarantine(&record, "lab", &record.exits[0]).unwrap();
        assert_eq!(host.scope(), Scope::Host);
        assert_eq!(
            host.quarantine_table_name(),
            fixture(Scope::Host).quarantine_table_name()
        );
        assert_eq!(host.initial_digest().err(), Some(Error::InvalidInput));
        assert_eq!(
            crate::Actuator::open(host.clone()).err(),
            Some(Error::InvalidInput)
        );
        assert_eq!(
            crate::Actuator::preflight_socket_cgroup(&host).err(),
            Some(Error::InvalidInput)
        );
        // The installer itself only takes a quarantine-only HOST policy.
        assert_eq!(
            tables(&fixture(Scope::Host)).err(),
            Some(Error::InvalidInput)
        );
        let data = Policy::quarantine_only(&record, "lab", &record.exits[0], Scope::Data).unwrap();
        assert_eq!(tables(&data).err(), Some(Error::InvalidInput));
        assert!(tables(&host).is_ok());
        // A foreign allocation is refused before anything is built.
        assert_eq!(
            Policy::host_quarantine(&record, "other", &record.exits[0]).err(),
            Some(Error::InvalidAllocation)
        );
    }

    #[test]
    fn install_creates_only_absent_tables_and_never_overwrites_foreign_or_drifted_ones() {
        use Reconciliation::*;
        assert_eq!(plan([Absent, Absent]), Ok([true, true]));
        assert_eq!(plan([Matching, Absent]), Ok([false, true]));
        assert_eq!(plan([Absent, Matching]), Ok([true, false]));
        assert_eq!(plan([Matching, Matching]), Ok([false, false]));
        for bad in [Foreign, Drifted, Owned, Unknown] {
            for pair in [[bad, Absent], [Absent, bad], [Matching, bad]] {
                assert!(plan(pair).is_err(), "{pair:?}");
            }
        }
        assert_eq!(plan([Foreign, Matching]), Err(Error::Foreign));
        assert_eq!(plan([Matching, Drifted]), Err(Error::Drifted));
    }
}
