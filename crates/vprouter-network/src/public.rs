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
        let mut message = GenlMessage::from_payload(WireguardMessage {
            cmd: WireguardCmd::GetDevice,
            attributes: vec![
                W::IfIndex(4),
                W::IfName("wgsynthetic".into()),
                W::PrivateKey(PRIVATE),
                W::PublicKey([2; 32]),
                W::ListenPort(51820),
                W::Fwmark(0),
                W::Peers(vec![WireguardPeer(vec![
                    P::PublicKey(PEER_PUBLIC),
                    P::PresharedKey(preshared),
                    P::Endpoint(
                        "198.51.100.7:51820"
                            .parse::<std::net::SocketAddr>()
                            .unwrap(),
                    ),
                    P::AllowedIps(vec![WireguardAllowedIp(vec![
                        I::Family(WireguardAddressFamily::Ipv4),
                        I::IpAddr(Ipv4Addr::UNSPECIFIED.into()),
                        I::Cidr(0),
                    ])]),
                    P::LastHandshake(WireguardTimeSpec {
                        seconds: 1_700_000_000,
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
}
