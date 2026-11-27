//! Secret-free public observation.
//!
//! Nothing here can issue a WireGuard GetDevice. `PublicSnapshot` is built from
//! the ROUTE dump alone, and `PublicWireguard` is produced only inside the
//! confined child of `secret_role::observer`, which sanitizes the raw reply
//! before any typed decode and dies without returning to its parent. An owner
//! that holds only these values therefore stays `secret_boundary::pristine()`
//! for life, which `vprouter_native_role` preflight requires of every parent
//! that later forks a confined role.
use crate::{Address, Error, Link, Result, Route, Rule, Snapshot, Wireguard, project};
use netlink_packet_core::{NetlinkMessage, NetlinkPayload};
use netlink_packet_generic::GenlMessage;
use netlink_packet_wireguard::{
    WireguardAttribute as W, WireguardMessage, WireguardPeerAttribute as P,
};

/// This build plans one device with one peer. A bounded margin keeps a foreign
/// device from growing the projection, and keeps one sample inside MAX_REPORT.
pub const MAX_PUBLIC_PEERS: usize = 16;

/// Volatile per-peer byte counters. Deliberately NOT part of any identity: they
/// change on every packet, so drift comparison uses `PublicWireguard::device`
/// and liveness logic reads these separately.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicCounters {
    pub public_key: [u8; 32],
    pub rx: u64,
    pub tx: u64,
}

/// Public WireGuard facts projected inside the confined child: device and peer
/// public keys, endpoints, allowed IPs and last handshake (the audited stable
/// projection), plus the volatile byte counters.
///
/// The private key (device attribute 3) and every peer preshared key (peer
/// attribute 2) are zeroized in the child's `Zeroizing` copy before the typed
/// decoder sees a byte, so no key material can reach this value, the report
/// frame, or the parent.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicWireguard {
    pub device: Wireguard,
    /// One entry per `device.peers` entry, in the same order.
    pub counters: Vec<PublicCounters>,
}
impl PublicWireguard {
    pub fn index(&self) -> u32 {
        self.device.index
    }
    pub fn public_key(&self) -> [u8; 32] {
        self.device.public_key
    }
    pub fn peers(&self) -> &[crate::Peer] {
        &self.device.peers
    }
    /// The counters of the peer with this exact public key, if present.
    pub fn counters_of(&self, public_key: &[u8; 32]) -> Option<&PublicCounters> {
        self.counters.iter().find(|c| &c.public_key == public_key)
    }
    /// Bounded shape check. A reply from a nameless or split device, or one
    /// whose counter list does not line up with its peer list, is never
    /// accepted: a decoded report is still foreign input to its parent.
    pub(crate) fn validate(&self) -> Result<()> {
        if self.device.index == 0
            || self.device.name.is_empty()
            || self.device.name.len() > 15
            || self.device.peers.len() > MAX_PUBLIC_PEERS
            || self.counters.len() != self.device.peers.len()
            || self
                .device
                .peers
                .iter()
                .zip(&self.counters)
                .any(|(p, c)| p.public_key != c.public_key)
        {
            return Err(Error::Malformed);
        }
        Ok(())
    }
}

/// All link/address/route/rule metadata of one namespace, plus the planned
/// WireGuard link's public LINK facts.
///
/// Deliberately not a `Snapshot`: it carries no device or peer facts, so it can
/// never satisfy structural readiness on its own. `with_observed_wireguard`
/// joins it with a confined observer projection to produce the audit input that
/// the tainting read used to produce by itself.
#[derive(Clone, Debug, PartialEq)]
pub struct PublicSnapshot {
    pub links: Vec<Link>,
    pub addresses: Vec<Address>,
    pub routes: Vec<Route>,
    pub rules: Vec<Rule>,
    /// The planned WireGuard link as the ROUTE dump saw it, or None when the
    /// namespace carries no such link. Link metadata only: kind, index, MTU,
    /// flags and alias are public, and no GetDevice was issued.
    pub wireguard_link: Option<Link>,
}
impl PublicSnapshot {
    pub fn wireguard_index(&self) -> Option<u32> {
        self.wireguard_link.as_ref().map(|l| l.index)
    }
    /// Metadata-only view, for callers that must not see even the WG link.
    pub fn metadata(self) -> crate::MetadataSnapshot {
        crate::MetadataSnapshot {
            links: self.links,
            addresses: self.addresses,
            routes: self.routes,
            rules: self.rules,
        }
    }
    /// The observed device must be the exact link this read saw: same index and
    /// same name. Anything else is drift between the two reads, never a
    /// snapshot an audit may accept.
    pub fn with_observed_wireguard(self, observed: &PublicWireguard) -> Result<Snapshot> {
        observed.validate()?;
        let link = self.wireguard_link.as_ref().ok_or(Error::Absent)?;
        if link.index != observed.device.index || link.name != observed.device.name {
            return Err(Error::Drifted);
        }
        Ok(Snapshot {
            links: self.links,
            addresses: self.addresses,
            routes: self.routes,
            rules: self.rules,
            wireguard: Some(observed.device.clone()),
        })
    }
}

/// Confined-child projection of one GetDevice reply.
///
/// The strict grammar lives in exactly one place: `project::wireguard` performs
/// the sanitize-then-decode that erases the private and preshared keys first
/// and refuses every attribute this build does not type. This adds only the
/// public counters, read from a second sanitized copy, so there is no second
/// attribute policy to keep in step.
pub(crate) fn public_wireguard(bytes: &[u8]) -> Result<PublicWireguard> {
    let device = project::wireguard(bytes)?;
    let counters = counters(bytes, &device)?;
    let result = PublicWireguard { device, counters };
    result.validate()?;
    Ok(result)
}
fn counters(bytes: &[u8], device: &Wireguard) -> Result<Vec<PublicCounters>> {
    let clean = project::sanitized_wireguard(bytes)?;
    let msg = NetlinkMessage::<GenlMessage<WireguardMessage>>::deserialize(&clean)
        .map_err(|_| Error::Malformed)?;
    let NetlinkPayload::InnerMessage(ref m) = msg.payload else {
        return Err(Error::Malformed);
    };
    let mut out = Vec::with_capacity(device.peers.len());
    for a in &m.payload.attributes {
        let W::Peers(peers) = a else { continue };
        if peers.len() > MAX_PUBLIC_PEERS {
            return Err(Error::Oversized);
        }
        for p in peers {
            let mut public_key = None;
            let mut rx = 0;
            let mut tx = 0;
            for a in &p.0 {
                match a {
                    P::PublicKey(v) => public_key = Some(*v),
                    P::RxBytes(v) => rx = *v,
                    P::TxBytes(v) => tx = *v,
                    // Every other attribute, and every refusal, is the strict
                    // decoder's business; this pass only reads the counters.
                    _ => {}
                }
            }
            out.push(PublicCounters {
                public_key: public_key.ok_or(Error::Malformed)?,
                rx,
                tx,
            });
        }
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use netlink_packet_wireguard::{
        WireguardAddressFamily, WireguardAllowedIp, WireguardAllowedIpAttr as I, WireguardCmd,
        WireguardPeer, WireguardTimeSpec,
    };
    use std::net::Ipv4Addr;

    pub(crate) const PRIVATE: [u8; 32] = [77; 32];
    pub(crate) const PEER_PUBLIC: [u8; 32] = [3; 32];

    /// A synthetic GetDevice reply, emitted by the dependency's own serializer
    /// so the fixture cannot drift from the wire encoding it must survive.
    /// These are fixture bytes, never a live device: no key material exists.
    pub(crate) fn reply(preshared: [u8; 32]) -> Vec<u8> {
        reply_as(
            4,
            "wgsynthetic",
            [2; 32],
            PEER_PUBLIC,
            "198.51.100.7:51820".parse().unwrap(),
            1_700_000_000,
            preshared,
        )
    }
    /// The same fixture over a caller's device identity, so an audit test can
    /// drive the real child projector with a reply its plan accepts. The
    /// private key is always present in the frame: dropping it is the
    /// projector's job, never the fixture's.
    pub(crate) fn reply_as(
        index: u32,
        name: &str,
        device_public_key: [u8; 32],
        peer_public_key: [u8; 32],
        endpoint: std::net::SocketAddr,
        handshake_seconds: i64,
        preshared: [u8; 32],
    ) -> Vec<u8> {
        let mut message = GenlMessage::from_payload(WireguardMessage {
            cmd: WireguardCmd::GetDevice,
            attributes: vec![
                W::IfIndex(index),
                W::IfName(name.into()),
                W::PrivateKey(PRIVATE),
                W::PublicKey(device_public_key),
                W::ListenPort(51820),
                W::Fwmark(0),
                W::Peers(vec![WireguardPeer(vec![
                    P::PublicKey(peer_public_key),
                    P::PresharedKey(preshared),
                    P::Endpoint(endpoint),
                    P::AllowedIps(vec![WireguardAllowedIp(vec![
                        I::Family(WireguardAddressFamily::Ipv4),
                        I::IpAddr(Ipv4Addr::UNSPECIFIED.into()),
                        I::Cidr(0),
                    ])]),
                    P::LastHandshake(WireguardTimeSpec {
                        seconds: handshake_seconds,
                        nano_seconds: 262_671_874,
                    }),
                    P::RxBytes(4096),
                    P::TxBytes(8192),
                    P::PersistentKeepalive(0),
                    P::ProtocolVersion(1),
                ])]),
            ],
        });
        message.set_resolved_family_id(30);
        let mut n = NetlinkMessage::from(message);
        n.finalize();
        let mut bytes = vec![0; n.buffer_len()];
        n.serialize(&mut bytes);
        bytes
    }

    /// Fixture frames, not a live device: neither the private key nor a
    /// preshared key may appear in the public projection, its Debug output or
    /// its serialization, and a reply carrying a real preshared key is refused
    /// outright rather than projected without it.
    #[test]
    fn public_projection_keeps_counters_and_drops_key_attributes() {
        let bytes = reply([0; 32]);
        let projected = public_wireguard(&bytes).unwrap();
        let text = format!("{projected:?}");
        let json = serde_json::to_string(&projected).unwrap();
        for secret in [PRIVATE, [88; 32]] {
            let spaced = secret.map(|b| b.to_string()).join(", ");
            let dense = secret.map(|b| b.to_string()).join(",");
            assert!(!text.contains(&spaced), "key material in Debug");
            assert!(!json.contains(&dense), "key material in JSON");
        }
        assert!(!text.contains("Private") && !text.contains("reshared"));
        assert_eq!(projected.index(), 4);
        assert_eq!(projected.device.name, "wgsynthetic");
        assert_eq!(projected.public_key(), [2; 32]);
        assert_eq!(projected.peers().len(), 1);
        assert_eq!(projected.peers()[0].public_key, PEER_PUBLIC);
        assert_eq!(
            projected.peers()[0].endpoint,
            "198.51.100.7:51820"
                .parse::<std::net::SocketAddr>()
                .unwrap()
        );
        assert!(projected.peers()[0].handshake_unix.unwrap() > 1.7e9);
        let counters = projected.counters_of(&PEER_PUBLIC).unwrap();
        assert_eq!((counters.rx, counters.tx), (4096, 8192));
        assert_eq!(projected.counters.len(), 1);
        // The peer's real preshared key is a refusal, not a silent projection.
        assert_eq!(public_wireguard(&reply([88; 32])), Err(Error::Unsupported));
        // Round trip: the report frame decodes back to the same public value.
        let encoded = serde_json::to_vec(&projected).unwrap();
        let decoded: PublicWireguard = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded, projected);
        decoded.validate().unwrap();
    }

    /// A decoded report is foreign input: a counter list that does not line up
    /// with the peer list, or a nameless device, is refused by the parent, and
    /// the join refuses a device that is not the link the public read saw.
    #[test]
    fn report_validation_and_join_fail_closed() {
        let projected = public_wireguard(&reply([0; 32])).unwrap();
        let mut split = projected.clone();
        split.counters.clear();
        assert_eq!(split.validate(), Err(Error::Malformed));
        let mut renamed = projected.clone();
        renamed.counters[0].public_key = [9; 32];
        assert_eq!(renamed.validate(), Err(Error::Malformed));
        let mut nameless = projected.clone();
        nameless.device.name = String::new();
        assert_eq!(nameless.validate(), Err(Error::Malformed));

        let link = Link {
            name: "wgsynthetic".into(),
            index: 4,
            kind: "wireguard".into(),
            up: true,
            mtu: 1420,
            alias: String::new(),
            peer_index: None,
            hardware_type: 65534,
            controller: 0,
            port_kind: String::new(),
            promiscuity: 0,
            all_multicast: 0,
            alternate_names: Vec::new(),
            tun_info: Vec::new(),
            max_pacing_offload_horizon: None,
            headroom: None,
            tailroom: None,
        };
        let base = PublicSnapshot {
            links: vec![link.clone()],
            addresses: Vec::new(),
            routes: Vec::new(),
            rules: Vec::new(),
            wireguard_link: Some(link.clone()),
        };
        assert_eq!(base.wireguard_index(), Some(4));
        let joined = base.clone().with_observed_wireguard(&projected).unwrap();
        assert_eq!(joined.wireguard.as_ref(), Some(&projected.device));
        let mut absent = base.clone();
        absent.wireguard_link = None;
        assert_eq!(
            absent.clone().with_observed_wireguard(&projected).err(),
            Some(Error::Absent)
        );
        // A metadata view of the same read never carries the WG link at all.
        assert!(absent.metadata().links.len() == 1);
        let mut drifted = base.clone();
        drifted.wireguard_link = Some(Link {
            index: 5,
            ..link.clone()
        });
        assert_eq!(
            drifted.with_observed_wireguard(&projected).err(),
            Some(Error::Drifted)
        );
        let mut renamed = base;
        renamed.wireguard_link = Some(Link {
            name: "wgother".into(),
            ..link
        });
        assert_eq!(
            renamed.with_observed_wireguard(&projected).err(),
            Some(Error::Drifted)
        );
    }

    /// WP-D guard. Every tainting observation in the workspace is declared
    /// here with the namespace it reads, so a NEW one cannot appear unnoticed
    /// and a migrated one cannot be silently re-added. The classes:
    ///
    /// * `TEST_ONLY` - the call lives in a `#[cfg(test)]` module, so it is not
    ///   on any product path and its taint dies with the test binary.
    /// * `NO_WIREGUARD` - the host namespace, where the plan's device never
    ///   exists, so `observe_with_wireguard` issues no GetDevice there and
    ///   leaves its caller `pristine()`.
    /// * `PENDING_A5` - a product path that reads a namespace that does hold
    ///   the planned device. These are the WP-E A5 migration targets: each one
    ///   must become `observe_public` + `WireguardObserver`. WP-D owns none of
    ///   the files they live in, so this test records them instead of fixing
    ///   them, and fails if the set grows.
    const TEST_ONLY: &str = "test-only module, not a product path";
    const NO_WIREGUARD: &str = "host namespace: the planned device is never here";
    const PENDING_A5: &str = "WG-bearing product read, WP-E A5 migration target";
    const DECLARED: &[(&str, &str, usize, &str)] = &[
        (
            "crates/vprouter-launch/src/transport_lab.rs",
            "host",
            2,
            TEST_ONLY,
        ),
        ("crates/vprouter-network/src/lab.rs", "host", 1, TEST_ONLY),
        (
            "crates/vprouter-network/src/lab.rs",
            "transport",
            2,
            TEST_ONLY,
        ),
        ("crates/vprouter-network/src/lab.rs", "data", 4, TEST_ONLY),
        (
            "crates/vprouter-network/src/guarded.rs",
            "host",
            9, // +2: W4-C `HostAuthority::admit_member`
            NO_WIREGUARD,
        ),
    ];
    /// The `#[cfg(test)]` gating that makes every `TEST_ONLY` row true.
    const GATED: &[(&str, &str)] = &[
        (
            "crates/vprouter-launch/src/lib.rs",
            "#[cfg(test)]\npub mod transport_lab;",
        ),
        (
            "crates/vprouter-launch/src/lib.rs",
            "#[cfg(test)]\npub mod lab;",
        ),
        (
            "crates/vprouter-network/src/lib.rs",
            "#[cfg(test)]\nmod lab;",
        ),
    ];
    /// Files WP-D owns. Observation of a WG-bearing namespace from here is
    /// always the confined child's job, never the owner's.
    const SECRET_FREE: &[&str] = &[
        "crates/vprouter-network/src/public.rs",
        "crates/vprouter-network/src/secret_role/observer.rs",
        // WP-K: the A4/A5 activation product path.
        "crates/vprouter-network/src/guarded/activation.rs",
        // WP-N: the socket-free public identity grammar
        // (`Plan::check_public_wireguard`) the A5/O1/O3 audits apply to a
        // confined observer's projection. It must never grow a device read.
        "crates/vprouter-network/src/plan.rs",
        // WP-F (e9dd2a1): the worker engine now samples through its own
        // `WireguardObserver`; it must never regress to the tainting read.
        "crates/vprouter-worker/src/engine.rs",
    ];
    /// The needles are assembled at run time so that this guard's own text
    /// cannot satisfy the inventory it enforces.
    fn needles() -> [String; 4] {
        [
            format!(".observe{}()", "_with_wireguard"),
            format!("fn observe{}(", "_with_wireguard"),
            format!("secret_boundary::mark{}()", "_ingress"),
            format!("device{}(", "_reply"),
        ]
    }

    /// WP-N guard. The in-process WireGuard provisioning calls. None of them
    /// is an observation, so the needles above miss them, yet each one ends at
    /// `native.rs` `configuration` -> `checked_wireguard` -> `device_reply`,
    /// which marks ingress BEFORE the request. Their CALLER is therefore
    /// tainted for life: it can never adopt an `ObservedData`
    /// (`WireguardObserver::adopt` refuses a parent that is not `pristine()`)
    /// and can never fork a confined role again
    /// (`vprouter_native_role::linux::preflight`). A secret-free audit is
    /// impossible in such a process, so this inventory records exactly which
    /// files provision in their own process and why that is allowed there.
    fn provisioning_needles() -> [String; 3] {
        [
            format!("create_wireguard{}_down", ""),
            format!("move_wireguard{}_down", ""),
            format!("checked{}_wireguard(", ""),
        ]
    }
    const CREATE: usize = 0;
    const MOVE: usize = 1;
    const CHECK: usize = 2;
    /// `native.rs` defines all three; its own internal calls are part of the
    /// definition.
    const DEFINITION: &str = "native.rs: the definition and its internal calls";
    /// Inside a `ConfinedWireguard` role body (`run_provision`, `run_move`,
    /// `run_query`: diverging, one job, then the child dies). This is the
    /// product chain: the key work and the GetDevice happen in a child that
    /// never forks anything, and the parent receives only a public receipt.
    const ROLE_CHILD: &str = "confined role child: diverges, dies before any fork";
    /// A lab component that provisions WireGuard from a parsed private
    /// `Profile` in its own process (`GuardTransport::activate`). Correct for
    /// what it is - a component lab, callers only in `transport_lab.rs` - but
    /// it means that process can never run a secret-free audit, so its
    /// structural audits cannot be moved onto `ObservedData` without moving
    /// its WireGuard birth into the confined role first.
    const TAINTED_PARENT: &str = "provisions in its own process: tainted parent, lab only";
    const PROVISIONING: &[(&str, usize, usize, &str)] = &[
        (
            "crates/vprouter-launch/src/transport.rs",
            CREATE,
            1,
            TAINTED_PARENT,
        ),
        (
            "crates/vprouter-launch/src/transport.rs",
            MOVE,
            1,
            TAINTED_PARENT,
        ),
        ("crates/vprouter-network/src/lab.rs", CREATE, 2, TEST_ONLY),
        ("crates/vprouter-network/src/lab.rs", MOVE, 1, TEST_ONLY),
        (
            "crates/vprouter-network/src/native.rs",
            CREATE,
            7,
            DEFINITION,
        ),
        ("crates/vprouter-network/src/native.rs", MOVE, 2, DEFINITION),
        (
            "crates/vprouter-network/src/native.rs",
            CHECK,
            2,
            DEFINITION,
        ),
        (
            "crates/vprouter-network/src/secret_role.rs",
            CHECK,
            1,
            ROLE_CHILD,
        ),
        (
            "crates/vprouter-network/src/secret_role/movement.rs",
            MOVE,
            1,
            ROLE_CHILD,
        ),
        (
            "crates/vprouter-network/src/secret_role/movement.rs",
            CHECK,
            1,
            ROLE_CHILD,
        ),
        (
            "crates/vprouter-network/src/secret_role/provision.rs",
            CREATE,
            2,
            ROLE_CHILD,
        ),
        (
            "crates/vprouter-network/src/secret_role/provision.rs",
            CHECK,
            1,
            ROLE_CHILD,
        ),
    ];

    fn rust_sources(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("readable crate tree") {
            let path = entry.expect("readable entry").path();
            if path.is_dir() {
                rust_sources(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }
    /// The receiver of a call ending at `at`: the dotted path immediately
    /// before it, across the line breaks a multi-line builder introduces.
    fn receiver(text: &str, at: usize) -> String {
        let head = text[..at].trim_end();
        let start = head
            .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.'))
            .map_or(0, |i| i + 1);
        head[start..].to_owned()
    }
    #[test]
    fn declared_tainting_observations_stay_off_secret_free_paths() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("workspace root above crates/<crate>")
            .to_owned();
        let [call, definition, gate, primitive] = needles();
        let provisioning = provisioning_needles();
        let mut files = Vec::new();
        rust_sources(&root.join("crates"), &mut files);
        assert!(files.len() > 50, "crate tree not found: {files:?}");
        let mut found: Vec<(String, String)> = Vec::new();
        let mut provisioned: Vec<(String, usize, usize)> = Vec::new();
        let mut definitions = 0;
        let mut ingress = Vec::new();
        for file in &files {
            let text = std::fs::read_to_string(file).expect("readable source");
            let name = file
                .strip_prefix(&root)
                .expect("inside workspace")
                .to_string_lossy()
                .replace('\\', "/");
            definitions += text.matches(definition.as_str()).count();
            if name.starts_with("crates/vprouter-network/") {
                for _ in 0..text.matches(gate.as_str()).count() {
                    ingress.push(name.clone());
                }
            }
            for (which, needle) in provisioning.iter().enumerate() {
                let count = text.matches(needle.as_str()).count();
                if count > 0 {
                    provisioned.push((name.clone(), which, count));
                }
            }
            let mut rest = text.as_str();
            let mut base = 0;
            while let Some(hit) = rest.find(call.as_str()) {
                found.push((name.clone(), receiver(&text, base + hit)));
                base += hit + call.len();
                rest = &text[base..];
            }
        }
        // One tainting entry, one mark_ingress gate reached only through it.
        assert_eq!(definitions, 1, "observe_with_wireguard is not unique");
        assert_eq!(
            ingress,
            [
                "crates/vprouter-network/src/secret_role/profiles.rs".to_owned(),
                "crates/vprouter-network/src/native.rs".to_owned()
            ],
            "unexpected taint site in vprouter-network"
        );
        for (name, snippet) in GATED {
            let text = std::fs::read_to_string(root.join(name)).expect("readable root");
            assert!(text.contains(snippet), "{name} no longer gates {snippet:?}");
        }
        for name in SECRET_FREE {
            assert!(
                !found.iter().any(|(f, _)| f == name),
                "{name} must never issue the tainting read"
            );
            assert!(
                !std::fs::read_to_string(root.join(name))
                    .expect("readable source")
                    .contains(primitive.as_str()),
                "{name} must not reach the raw device reply"
            );
            // A secret-free path may not provision either: one such call and
            // every later sample in that process refuses.
            assert!(
                !provisioned.iter().any(|(f, _, _)| f == name),
                "{name} must never provision WireGuard in its own process"
            );
        }
        for (name, who) in &found {
            let row = DECLARED
                .iter()
                .find(|(f, r, _, _)| f == name && r == who)
                .unwrap_or_else(|| panic!("undeclared tainting read: {name} on `{who}`"));
            let actual = found.iter().filter(|f| (&f.0, &f.1) == (name, who)).count();
            assert_eq!(
                actual, row.2,
                "{name} on `{who}` drifted from its declaration"
            );
        }
        for (name, who, count, class) in DECLARED {
            assert_eq!(
                found.iter().filter(|(f, r)| f == name && r == who).count(),
                *count,
                "declared {name} on `{who}` is gone or changed"
            );
            assert!(
                *class == TEST_ONLY || *class == NO_WIREGUARD || *class == PENDING_A5,
                "unknown class"
            );
        }
        // The migration list itself is now empty: WP-K moved guarded.rs
        // transport/data onto `ObservedData` and WP-F moved the worker engine
        // onto `WireguardObserver`. Any new WG-bearing product read fails
        // above as undeclared.
        let pending: Vec<_> = DECLARED
            .iter()
            .filter(|(_, _, _, class)| *class == PENDING_A5)
            .map(|(f, r, c, _)| (*f, *r, *c))
            .collect();
        assert!(
            pending.is_empty(),
            "unexpected A5 migration rows: {pending:?}"
        );
        // WP-N: the same two-way inventory over in-process provisioning.
        for (name, which, count) in &provisioned {
            let row = PROVISIONING
                .iter()
                .find(|(f, w, _, _)| f == name && w == which)
                .unwrap_or_else(|| {
                    panic!(
                        "undeclared in-process WG provisioning: {name} uses `{}`",
                        provisioning[*which]
                    )
                });
            assert_eq!(
                *count, row.2,
                "{name} drifted from its declared `{}` count",
                provisioning[*which]
            );
        }
        for (name, which, count, class) in PROVISIONING {
            assert!(
                provisioned
                    .iter()
                    .any(|(f, w, c)| f == name && w == which && c == count),
                "declared provisioning {name} `{}` is gone or changed",
                provisioning[*which]
            );
            assert!(
                *class == DEFINITION
                    || *class == ROLE_CHILD
                    || *class == TEST_ONLY
                    || *class == TAINTED_PARENT,
                "unknown provisioning class"
            );
        }
        // The product chain provisions ONLY inside the confined role, and the
        // one tainted parent left is the component lab.
        let parents: Vec<_> = PROVISIONING
            .iter()
            .filter(|(_, _, _, class)| *class == TAINTED_PARENT)
            .map(|(f, _, _, _)| *f)
            .collect();
        assert_eq!(
            parents,
            [
                "crates/vprouter-launch/src/transport.rs",
                "crates/vprouter-launch/src/transport.rs"
            ],
            "a new process provisions WireGuard in its own parent"
        );
    }
}
