//! A4 tests. The `#[ignore]` kernel tests run ONLY inside an unprivileged user
//! namespace (`unshare -Urn`): every namespace is a disposable child created
//! there, so no host link, route, rule, sysctl or nft table is reachable.
//!
//! cargo test -p vprouter-network --lib guarded::activation --no-run, then:
//! unshare -Urn <test-binary> guarded::activation --ignored --test-threads=1
use super::*;
use std::{
    cell::RefCell,
    collections::BTreeMap,
    fs::File,
    io::Write,
    os::fd::AsFd,
    process::{Child, Command, Stdio},
    rc::Rc,
    time::Duration,
};

/// Public-only fixture: the same record and plan as `crate::tests::fixture`,
/// without `Profile::parse` (which marks secret ingress for the process).
/// `public_fixture_matches_the_parsed_synthetic_fixture` pins it.
const PUBLIC_FIXTURE: &str = include_str!("public_fixture.json");
fn public() -> (vprouter_core::allocation::AllocationRecord, crate::Plan) {
    let (record, profile): (
        vprouter_core::allocation::AllocationRecord,
        vprouter_core::profile::PublicProfile,
    ) = serde_json::from_str(PUBLIC_FIXTURE).expect("fixture");
    let plan = crate::Plan::from_public(&record, &record.deployment_id, &record.exits[0], &profile)
        .expect("public plan");
    (record, plan)
}
fn plan() -> crate::Plan {
    public().1
}
fn owner() -> String {
    plan().ownership_alias().to_owned()
}
#[test]
fn public_fixture_matches_the_parsed_synthetic_fixture() {
    let (record, profile) = crate::tests::fixture();
    let expected = serde_json::to_value((&record, profile.public_metadata())).unwrap();
    if std::env::var_os("VPROUTER_PRINT_PUBLIC_FIXTURE").is_some() {
        println!("{expected}");
    }
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(PUBLIC_FIXTURE).unwrap(),
        expected
    );
    assert_eq!(plan(), crate::tests::plan());
}
fn down_member(index: u32) -> Snapshot {
    let mut link = crate::tests::snapshot(&plan()).links[1].clone();
    link.index = index;
    link.name = "vh-down".into();
    link.kind = "veth".into();
    link.up = false;
    link.peer_index = Some(9);
    link.alias = owner();
    Snapshot {
        links: vec![link],
        ..Snapshot::default()
    }
}
fn baseline() -> Snapshot {
    let mut s = crate::tests::snapshot(&plan());
    s.links.truncate(1);
    s.addresses.clear();
    s.routes.clear();
    s.wireguard = None;
    s
}
fn model_with_down(index: u32) -> HostModel {
    let (record, _) = public();
    let mut model = HostModel::new(
        record.deployment_id.clone(),
        record.generation,
        (4, 99),
        baseline(),
    );
    model.members.insert(owner(), down_member(index));
    model
}
fn active(index: u32) -> Snapshot {
    let (hip, tip) = plan().transport_addresses();
    host_delta(&down_member(index).links[0], hip, tip)
}
fn with(model: &HostModel, delta: &Snapshot) -> Snapshot {
    model.expected(Some(&owner()), Some(delta))
}

#[test]
fn promote_replaces_only_the_declared_down_member_with_its_exact_active_delta() {
    let mut model = model_with_down(1_000_001);
    let delta = active(1_000_001);
    let actual = with(&model, &delta);
    // Drift in the observed host is refused and nothing is learned.
    let mut drift = actual.clone();
    drift.routes.pop();
    assert_eq!(
        model.promote(&owner(), delta.clone(), &drift),
        Err(Error::HostDrift)
    );
    assert_eq!(model.members[&owner()], down_member(1_000_001));
    // Any link change other than `up` is a foreign resource.
    for mutate in [
        (|l: &mut Link| l.index += 1) as fn(&mut Link),
        |l| l.name = "other".into(),
        |l| l.mtu += 1,
        |l| l.peer_index = Some(10),
        |l| l.up = false,
    ] {
        let mut wrong = delta.clone();
        mutate(&mut wrong.links[0]);
        let observed = with(&model, &wrong);
        assert_eq!(
            model.promote(&owner(), wrong, &observed),
            Err(Error::Foreign)
        );
    }
    let mut stray = delta.clone();
    stray.routes[0].output += 1;
    let observed = with(&model, &stray);
    assert_eq!(
        model.promote(&owner(), stray, &observed),
        Err(Error::Foreign)
    );
    // Non-member and undeclared owners are refused.
    let other = format!("{}x", owner());
    assert_eq!(
        model.promote(&other, delta.clone(), &actual),
        Err(Error::Foreign)
    );
    assert_eq!(
        model.promote("vprouter-v2:other:7:primary", delta.clone(), &actual),
        Err(Error::Foreign)
    );
    let revision = model.revision;
    model.promote(&owner(), delta.clone(), &actual).unwrap();
    assert_eq!(model.revision, revision + 1);
    assert_eq!(model.members[&owner()], delta);
    model.audit_member(&owner(), &actual).unwrap();
    // Promotion happens exactly once; an active member is not DOWN.
    assert_eq!(
        model.promote(&owner(), delta.clone(), &actual),
        Err(Error::Foreign)
    );
}

#[test]
fn promote_refuses_while_another_member_is_being_added_or_removed() {
    let mut model = model_with_down(1_000_001);
    let delta = active(1_000_001);
    let actual = with(&model, &delta);
    model.removing = Some(owner());
    assert_eq!(
        model.promote(&owner(), delta.clone(), &actual),
        Err(Error::Foreign)
    );
    model.removing = None;
    model.adding = Some((owner(), Snapshot::default()));
    assert_eq!(model.promote(&owner(), delta, &actual), Err(Error::Foreign));
}

#[test]
fn data_shape_is_ipv4_only_exact_and_never_needs_a_wireguard_read() {
    let plan = plan();
    let mut s = crate::tests::snapshot(&plan);
    s.wireguard = None;
    s.addresses.retain(|a| a.address.is_ipv4());
    s.routes.retain(|r| r.destination.is_ipv4());
    let lo = s.links[0].index;
    let mut token = s.links[1].clone();
    token.up = false;
    data_shape(&s, &plan, &token, lo).unwrap();
    let mut wrong = s.clone();
    wrong.routes.pop();
    assert!(data_shape(&wrong, &plan, &token, lo).is_err());
    let mut wrong = s.clone();
    wrong.addresses.push(Address {
        broadcast: None,
        route_priority: None,
        flags: 0x80,
        index: lo,
        address: std::net::Ipv6Addr::LOCALHOST.into(),
        prefix: 128,
        scope: 254,
    });
    assert!(data_shape(&wrong, &plan, &token, lo).is_err());
    let mut wrong = s.clone();
    wrong.links[1].mtu += 1;
    assert!(data_shape(&wrong, &plan, &token, lo).is_err());
    let mut wrong = s.clone();
    wrong.links[1].up = false;
    assert!(data_shape(&wrong, &plan, &token, lo).is_err());
    let mut wrong = s.clone();
    wrong.wireguard = crate::tests::snapshot(&plan).wireguard;
    assert!(data_shape(&wrong, &plan, &token, lo).is_err());
}

#[test]
fn steps_are_unique_ordered_and_named_like_activate_quarantined() {
    let names: std::collections::BTreeSet<_> =
        ActivationStep::ALL.iter().map(|s| s.name()).collect();
    assert_eq!(names.len(), ActivationStep::ALL.len());
    assert!(ActivationStep::ALL.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(ActivationStep::ALL[0], ActivationStep::Baseline);
    assert_eq!(ActivationStep::ALL[16], ActivationStep::Final);
}

// ---- disposable-namespace kernel tests ---------------------------------

/// Admits only uid 0 inside a NON-initial user namespace. In such a namespace
/// no capability over the real host network exists, so nothing can leak.
fn disposable() -> bool {
    let map = std::fs::read_to_string("/proc/self/uid_map").unwrap_or_default();
    let full = map
        .split_whitespace()
        .collect::<Vec<_>>()
        .windows(3)
        .any(|w| w == ["0", "0", "4294967295"]);
    rustix::process::geteuid().as_raw() == 0 && !map.is_empty() && !full
}
fn identity(path: &str) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
}

struct Holder {
    child: Child,
    path: String,
}
impl Holder {
    fn spawn() -> Self {
        let child = Command::new("unshare")
            .args(["-n", "sleep", "600"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .expect("spawn namespace holder");
        let path = format!("/proc/{}/ns/net", child.id());
        // Constructed first so every exit path, including panic, reaps it.
        let holder = Self { child, path };
        let own = identity("/proc/self/ns/net");
        for _ in 0..500 {
            if identity(&holder.path).is_some_and(|i| Some(i) != own) {
                return holder;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("namespace holder never unshared");
    }
    fn run(&self, args: &[&str]) -> std::process::Output {
        Command::new("nsenter")
            .arg(format!("--net={}", self.path))
            .args(args)
            .output()
            .expect("nsenter")
    }
    fn ok(&self, args: &[&str]) {
        let out = self.run(args);
        assert!(out.status.success(), "{args:?}: {:?}", out.status);
    }
    fn open(&self) -> (NativeNetwork, File) {
        let file = File::open(&self.path).expect("namespace fd");
        let plan = plan();
        let network = std::thread::scope(|s| {
            s.spawn(|| {
                rustix::thread::move_into_link_name_space(
                    file.as_fd(),
                    Some(rustix::thread::LinkNameSpaceType::Network),
                )
                .expect("setns");
                NativeNetwork::open(plan).expect("open sockets")
            })
            .join()
            .expect("namespace thread")
        });
        (network, file)
    }
}
impl Drop for Holder {
    fn drop(&mut self) {
        // Only the PID this test spawned; its namespace dies with it.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Lab {
    host: NativeNetwork,
    transport: NativeNetwork,
    data: NativeNetwork,
    pair: VethPair,
    wg: DownLink,
    authority: HostAuthority,
    holders: [Holder; 3],
    _files: [File; 3],
}
impl Lab {
    fn new() -> Self {
        let (record, _) = public();
        let plan = plan();
        let holders = [Holder::spawn(), Holder::spawn(), Holder::spawn()];
        let (mut host, hf) = holders[0].open();
        let (mut transport, tf) = holders[1].open();
        let (mut data, df) = holders[2].open();
        // A3 precondition owned by launch: DATA IPv6 disabled before activation.
        holders[2].ok(&[
            "sysctl",
            "-qw",
            "net.ipv6.conf.all.disable_ipv6=1",
            "net.ipv6.conf.default.disable_ipv6=1",
        ]);
        let baseline = metadata(&mut host).unwrap();
        let target = crate::NamespaceTarget::from_trusted_network_namespace(tf.as_fd()).unwrap();
        let pair = host.create_veth_pair_down(&mut transport, &target).unwrap();
        // WG is born in TRANSPORT with a synthetic in-test key, then moved to
        // DATA. The key travels only over a pipe: never argv, env or a file.
        let wg_name = plan.wireguard_name();
        holders[1].ok(&[
            "ip",
            "link",
            "add",
            "name",
            wg_name,
            "mtu",
            "1420",
            "type",
            "wireguard",
        ]);
        holders[1].ok(&[
            "ip",
            "link",
            "set",
            "dev",
            wg_name,
            "alias",
            plan.ownership_alias(),
        ]);
        let key = Command::new("wg")
            .arg("genkey")
            .output()
            .expect("wg genkey");
        assert!(key.status.success());
        let mut set = Command::new("nsenter")
            .arg(format!("--net={}", holders[1].path))
            .args(["wg", "set", wg_name, "private-key", "/dev/stdin"])
            .stdin(Stdio::piped())
            .spawn()
            .expect("wg set");
        set.stdin.take().unwrap().write_all(&key.stdout).unwrap();
        assert!(set.wait().unwrap().success());
        drop(key);
        let data_pid = holders[2].child.id().to_string();
        holders[1].ok(&["ip", "link", "set", "dev", wg_name, "netns", &data_pid]);
        assert!(!links(&holders[1]).contains(&wg_name.to_owned()));
        let wg = data.new_token(wg_name, "wireguard", deadline()).unwrap();
        let mut model = HostModel::new(
            record.deployment_id.clone(),
            record.generation,
            host.namespace,
            baseline.clone(),
        );
        model.members.insert(
            plan.ownership_alias().into(),
            Snapshot {
                links: vec![pair.host.link.clone()],
                ..Snapshot::default()
            },
        );
        let authority = HostAuthority {
            model: Rc::new(RefCell::new(model)),
            allowed: Rc::new(record.exits.clone()),
            record: Rc::new(record),
            creator: std::process::id(),
        };
        Self {
            host,
            transport,
            data,
            pair,
            wg,
            authority,
            holders,
            _files: [hf, tf, df],
        }
    }
    fn activate(&mut self, witness: &mut Witness) -> Result<BoundLinks> {
        NativeNetwork::activate_bound(
            &mut self.host,
            &mut self.transport,
            &mut self.data,
            BoundReceipts {
                host: &self.pair.host,
                transport: &self.pair.transport,
                wireguard: &self.wg,
            },
            witness,
            &self.authority,
        )
    }
    fn link(&mut self, scope: usize, index: u32) -> Link {
        let n = match scope {
            0 => &mut self.host,
            1 => &mut self.transport,
            _ => &mut self.data,
        };
        let s = metadata(n).unwrap();
        s.links
            .into_iter()
            .find(|l| l.index == index)
            .expect("retained")
    }
    fn counts(&mut self) -> [usize; 3] {
        [&mut self.host, &mut self.transport, &mut self.data]
            .map(|n| metadata(n).unwrap().links.len())
    }
}
fn links(h: &Holder) -> Vec<String> {
    let out = h.run(&["ip", "-o", "link", "show"]);
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| l.split(": ").nth(1))
        .map(|n| n.split('@').next().unwrap_or(n).to_owned())
        .collect()
}

type Hook = Box<dyn FnMut(ActivationStep)>;
#[derive(Default)]
struct Witness {
    fail_at: Option<ActivationStep>,
    restore_fails: bool,
    verified: Vec<ActivationStep>,
    restored: usize,
    hook: Option<Hook>,
}
impl OfflineWitness for Witness {
    fn verify_offline(&mut self, step: ActivationStep) -> Result<()> {
        self.verified.push(step);
        if let Some(hook) = &mut self.hook {
            hook(step);
        }
        if self.fail_at == Some(step) {
            return Err(Error::Drifted);
        }
        Ok(())
    }
    fn restore_offline(&mut self) -> Result<()> {
        self.restored += 1;
        if self.restore_fails {
            return Err(Error::Interrupted);
        }
        Ok(())
    }
}

#[test]
#[ignore = "run inside `unshare -Urn` only; see module docs"]
fn bound_activation_orders_every_mutation_behind_offline_and_stays_pristine() {
    assert!(
        disposable(),
        "refusing: not inside a disposable user namespace"
    );
    assert!(vprouter_core::secret_boundary::pristine());
    let mut lab = Lab::new();
    let mut witness = Witness::default();
    let bound = lab.activate(&mut witness).expect("activation");
    assert_eq!(witness.verified, ActivationStep::ALL);
    assert_eq!(witness.restored, 0);
    assert_eq!(
        bound.indices(),
        (
            lab.pair.host.index(),
            lab.pair.transport.index(),
            lab.wg.index()
        )
    );
    assert_eq!(
        bound.namespaces(),
        [
            lab.host.namespace,
            lab.transport.namespace,
            lab.data.namespace
        ]
    );
    // WG lives only in DATA; nothing in the parent ever read its config.
    let wg_name = plan().wireguard_name().to_owned();
    assert!(links(&lab.holders[2]).contains(&wg_name));
    assert!(!links(&lab.holders[1]).contains(&wg_name));
    assert!(vprouter_core::secret_boundary::pristine());
    bound
        .audit_metadata(&mut lab.host, &mut lab.transport, &mut lab.data)
        .unwrap();
    assert!(lab.authority.model.borrow().members[&owner()].links[0].up);
    // Drift in any scope is detected by the metadata audit.
    let address = format!("{}", plan().address());
    lab.holders[2].ok(&[
        "ip",
        "route",
        "add",
        "10.9.9.9/32",
        "dev",
        &wg_name,
        "src",
        &address,
    ]);
    assert_eq!(
        bound.audit_metadata(&mut lab.host, &mut lab.transport, &mut lab.data),
        Err(Error::DataDrift)
    );
    lab.holders[2].ok(&["ip", "route", "del", "10.9.9.9/32", "dev", &wg_name]);
    bound
        .audit_metadata(&mut lab.host, &mut lab.transport, &mut lab.data)
        .unwrap();
    lab.holders[0].ok(&["ip", "link", "add", "vrt-extra", "type", "dummy"]);
    assert_eq!(
        bound.audit_metadata(&mut lab.host, &mut lab.transport, &mut lab.data),
        Err(Error::HostDrift)
    );
    assert!(vprouter_core::secret_boundary::pristine());
    // A second activation of the same receipts is refused: links are UP.
    let mut again = Witness::default();
    assert!(lab.activate(&mut again).is_err());
    assert_eq!(again.restored, 1);
}

#[test]
#[ignore = "run inside `unshare -Urn` only; see module docs"]
fn bound_activation_fault_at_every_step_restores_offline_and_retains_resources() {
    use ActivationStep as S;
    assert!(
        disposable(),
        "refusing: not inside a disposable user namespace"
    );
    let mut results = BTreeMap::new();
    for fail in S::ALL {
        let mut lab = Lab::new();
        let before = lab.counts();
        let member = lab.authority.model.borrow().members[&owner()].clone();
        let mut witness = Witness {
            fail_at: Some(fail),
            ..Witness::default()
        };
        assert_eq!(lab.activate(&mut witness).unwrap_err(), Error::Drifted);
        assert_eq!(witness.restored, 1, "{fail:?}");
        assert_eq!(witness.verified.last(), Some(&fail));
        assert_eq!(witness.verified.len(), fail as usize + 1);
        // No link is created or deleted by activation, on any path.
        assert_eq!(lab.counts(), before, "{fail:?}");
        // The host model still holds the DOWN member: later audits fail closed.
        assert_eq!(lab.authority.model.borrow().members[&owner()], member);
        // Nothing after the faulting step was applied.
        let (h, t, w) = (
            lab.pair.host.index(),
            lab.pair.transport.index(),
            lab.wg.index(),
        );
        assert_eq!(lab.link(0, h).up, fail > S::HostVethUp, "{fail:?}");
        assert_eq!(lab.link(1, t).up, fail > S::TransportVethUp, "{fail:?}");
        assert_eq!(lab.link(2, w).up, fail > S::DataWireguardUp, "{fail:?}");
        let default = metadata(&mut lab.data)
            .unwrap()
            .routes
            .iter()
            .any(|r| r.table == 254 && r.prefix == 0);
        assert_eq!(default, fail > S::DataDefault, "{fail:?}");
        assert!(vprouter_core::secret_boundary::pristine());
        let pids = lab.holders.each_ref().map(|h| h.child.id());
        drop(lab);
        for pid in pids {
            assert!(identity(&format!("/proc/{pid}/ns/net")).is_none());
        }
        results.insert(fail.name(), "restored");
    }
    assert_eq!(results.len(), S::ALL.len());
}

#[test]
#[ignore = "run inside `unshare -Urn` only; see module docs"]
fn bound_activation_kernel_refusal_names_the_step_and_restores_offline() {
    assert!(
        disposable(),
        "refusing: not inside a disposable user namespace"
    );
    let mut lab = Lab::new();
    let plan = plan();
    let (hip, tip) = plan.transport_addresses();
    let path = lab.holders[1].path.clone();
    let transport_name = plan.transport_name().to_owned();
    // A concurrent writer installs the exact route just before its EXCL step.
    let mut witness = Witness {
        hook: Some(Box::new(move |step| {
            if step == ActivationStep::TransportHostRoute {
                let ok = Command::new("nsenter")
                    .arg(format!("--net={path}"))
                    .args(["ip", "route", "add", &format!("{hip}/32"), "dev"])
                    .arg(&transport_name)
                    .args(["src", &tip.to_string()])
                    .status()
                    .expect("nsenter");
                assert!(ok.success());
            }
        })),
        ..Witness::default()
    };
    assert_eq!(
        lab.activate(&mut witness).unwrap_err(),
        Error::ActivationKernel {
            step: "transport_host_route",
            errno: 17
        }
    );
    assert_eq!(witness.restored, 1);
    assert_eq!(
        witness.verified.last(),
        Some(&ActivationStep::TransportHostRoute)
    );
    // A failed restore is reported as Drifted, never as the original error.
    let mut lab = Lab::new();
    let mut witness = Witness {
        fail_at: Some(ActivationStep::DataAddress),
        restore_fails: true,
        ..Witness::default()
    };
    assert_eq!(lab.activate(&mut witness).unwrap_err(), Error::Drifted);
    assert_eq!(witness.restored, 1);
    // Receipts from another lab are refused before any mutation.
    let mut other = Lab::new();
    let mut witness = Witness::default();
    let err = NativeNetwork::activate_bound(
        &mut lab.host,
        &mut lab.transport,
        &mut lab.data,
        BoundReceipts {
            host: &lab.pair.host,
            transport: &lab.pair.transport,
            wireguard: &other.wg,
        },
        &mut witness,
        &lab.authority,
    )
    .unwrap_err();
    assert_eq!(err, Error::NamespaceUnverified);
    assert_eq!(witness.verified, [ActivationStep::Baseline]);
    assert!(other.activate(&mut Witness::default()).is_ok());
}

/// WP-K D request 2: every remaining tainting read in the guard is on the host
/// scope (the planned device never exists there), and no guard file issues a
/// device query itself. DATA is reached only through `ObservedData`.
#[test]
fn guard_product_reads_are_secret_free() {
    let call = format!(".observe{}()", "_with_wireguard");
    let guard = include_str!("../../guarded.rs");
    let mut receivers = Vec::new();
    for (at, _) in guard.match_indices(call.as_str()) {
        let head = guard[..at].trim_end();
        let start = head
            .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.'))
            .map_or(0, |i| i + 1);
        receivers.push(&head[start..]);
    }
    assert_eq!(
        receivers, ["host"; 7],
        "non-host tainting read in guarded.rs"
    );
    for (name, text) in [
        ("guarded.rs", guard),
        ("guarded/activation.rs", include_str!("../activation.rs")),
    ] {
        for needle in [
            format!(".config{}(", "uration"),
            format!(".checked{}(", "_wireguard"),
            format!(".wire{}(", "guard"),
        ] {
            assert!(!text.contains(needle.as_str()), "{name} issues {needle}");
        }
    }
    assert!(!include_str!("../activation.rs").contains(call.as_str()));
}
