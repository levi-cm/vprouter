//! Read-only host platform admission (runtime-plan.md §1 "Host firewall" and
//! "Host sysctls"; P55 §5 WP2). Every probe here is observational: it opens
//! procfs/sysfs read-only and performs nf_tables GET dumps with NLM_F_DUMP.
//! Nothing in this module writes a sysctl, table, chain, rule or set, and no
//! nf_tables batch (NFNL_MSG_BATCH_BEGIN) is ever constructed.
use serde::{Deserialize, Serialize};
use std::{
    io::Read,
    time::{Duration, Instant},
};

/// Typed platform refusals. The names are the stable contract reasons used by
/// the plan (`host_firewall_legacy_unsupported`, `host_ipv4_forwarding_disabled`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    /// iptables-legacy host: Docker's FORWARD drop is in the legacy xtables
    /// `filter` table, which `vprouter-netfilter::cooperation` cannot address.
    HostFirewallLegacyUnsupported,
    /// Docker >= 28 native nftables backend: the drop lives in Docker's own
    /// tables, not in `ip filter FORWARD`.
    HostFirewallDockerNftablesUnsupported,
    /// Ambiguous, unprobeable or absent firewall evidence. Never admitted.
    HostFirewallUnknown,
    HostIpv4ForwardingDisabled,
    HostIpv4ForwardingUnreadable,
}
impl Refusal {
    pub fn reason(self) -> &'static str {
        match self {
            Self::HostFirewallLegacyUnsupported => "host_firewall_legacy_unsupported",
            Self::HostFirewallDockerNftablesUnsupported => {
                "host_firewall_docker_nftables_unsupported"
            }
            Self::HostFirewallUnknown => "host_firewall_unknown",
            Self::HostIpv4ForwardingDisabled => "host_ipv4_forwarding_disabled",
            Self::HostIpv4ForwardingUnreadable => "host_ipv4_forwarding_unreadable",
        }
    }
    /// Redacted crate-level error for callers that only propagate `Error`. The
    /// typed reason stays available for the report/status document.
    pub fn error(self) -> crate::Error {
        crate::Error::InvalidPlatform
    }
}
pub type Admitted<T> = std::result::Result<T, Refusal>;

const LEGACY_TABLE_NAMES: &str = "/proc/net/ip_tables_names";
const IPV4_FORWARD: &str = "/proc/sys/net/ipv4/ip_forward";
/// Total budget for the whole read-only nf_tables dump pair.
const NFT_BUDGET: Duration = Duration::from_secs(2);

/// A bounded read whose failure mode is distinguished: a missing procfs entry
/// is evidence of absence, an unreadable one is not evidence of anything.
#[derive(Clone, Debug, Eq, PartialEq)]
enum Observation {
    Value(String),
    Absent,
    Unreadable,
}
fn observe(path: &str, limit: usize) -> Observation {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Observation::Absent,
        Err(_) => return Observation::Unreadable,
    };
    let mut bytes = Vec::new();
    if file
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .is_err_and(|_| true)
        || bytes.len() > limit
    {
        return Observation::Unreadable;
    }
    match String::from_utf8(bytes) {
        Ok(text) => Observation::Value(text),
        Err(_) => Observation::Unreadable,
    }
}

/// Read-only firewall facts. `None` always means "not observed", never "absent".
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub struct FirewallFacts {
    /// `Some(true)`: the legacy xtables `filter` table exists in this netns.
    /// `Some(false)`: `ip_tables` is not loaded, so no legacy table can exist.
    pub legacy_ip_filter: Option<bool>,
    pub nft: Option<NftFacts>,
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub struct NftFacts {
    /// The exact oracle `vprouter-netfilter::cooperation::identity` requires:
    /// family ip, table `filter`, base chain `FORWARD`, chain type `filter`,
    /// hook forward, priority 0, policy drop.
    pub ip_filter_forward_drop: bool,
    /// A Docker-owned nf_tables table (`docker*` in ip/ip6/inet). Docker >= 28
    /// with `firewall-backend=nftables` keeps its drop there instead.
    pub docker_tables: bool,
}
/// Which firewall stack owns the host's container FORWARD drop.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostFirewall {
    /// Supported: iptables-nft/nft host whose drop is in `ip filter FORWARD`.
    NftDockerForward,
    LegacyXtables,
    DockerNftables,
    Unknown,
}
impl HostFirewall {
    /// Pure classification. Ambiguity (both stacks present, or either side
    /// unobserved) is `Unknown`, which is refused: never guessed as supported.
    pub fn classify(facts: &FirewallFacts) -> Self {
        let Some(nft) = facts.nft else {
            return Self::Unknown;
        };
        if nft.docker_tables {
            return Self::DockerNftables;
        }
        match (facts.legacy_ip_filter, nft.ip_filter_forward_drop) {
            (Some(false), true) => Self::NftDockerForward,
            (Some(true), false) => Self::LegacyXtables,
            _ => Self::Unknown,
        }
    }
    pub fn admit(self) -> Admitted<Self> {
        match self {
            Self::NftDockerForward => Ok(self),
            Self::LegacyXtables => Err(Refusal::HostFirewallLegacyUnsupported),
            Self::DockerNftables => Err(Refusal::HostFirewallDockerNftablesUnsupported),
            Self::Unknown => Err(Refusal::HostFirewallUnknown),
        }
    }
    /// Read-only probe of the current network namespace.
    pub fn probe() -> Self {
        Self::classify(&probe_firewall_facts())
    }
}
fn legacy_ip_filter(text: &str) -> bool {
    text.lines().any(|line| line.trim() == "filter")
}
pub fn probe_firewall_facts() -> FirewallFacts {
    // /proc/net is per-netns; both halves describe the caller's namespace.
    let legacy = match observe(LEGACY_TABLE_NAMES, 4096) {
        Observation::Value(text) => Some(legacy_ip_filter(&text)),
        // Absent means the ip_tables module is not loaded in this namespace.
        Observation::Absent => Some(false),
        Observation::Unreadable => None,
    };
    FirewallFacts {
        legacy_ip_filter: legacy,
        nft: nft::observe(Instant::now() + NFT_BUDGET).ok(),
    }
}

/// Host IPv4 forwarding is read back, never written: the sysctl is shared with
/// everything else on the host (runtime-plan.md §1 "Host sysctls").
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct ForwardingAdmission {
    pub host_ipv4: bool,
}
impl ForwardingAdmission {
    /// Exactly `0` or `1`; anything else is unreadable evidence, not a default.
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim() {
            "1" => Some(Self { host_ipv4: true }),
            "0" => Some(Self { host_ipv4: false }),
            _ => None,
        }
    }
    pub fn probe() -> Admitted<Self> {
        match observe(IPV4_FORWARD, 64) {
            Observation::Value(text) => {
                Self::parse(&text).ok_or(Refusal::HostIpv4ForwardingUnreadable)
            }
            _ => Err(Refusal::HostIpv4ForwardingUnreadable),
        }
    }
    pub fn admit(self) -> Admitted<Self> {
        if self.host_ipv4 {
            Ok(self)
        } else {
            Err(Refusal::HostIpv4ForwardingDisabled)
        }
    }
}

/// The full read-only host admission in plan order: forwarding first, then the
/// firewall stack. This host admits forwarding and then refuses the firewall.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct HostAdmission {
    pub forwarding: ForwardingAdmission,
    pub firewall: HostFirewall,
}
pub fn admit_host() -> Admitted<HostAdmission> {
    let forwarding = ForwardingAdmission::probe()?.admit()?;
    let firewall = HostFirewall::probe().admit()?;
    Ok(HostAdmission {
        forwarding,
        firewall,
    })
}

/// Minimal read-only nf_tables inventory over NETLINK_NETFILTER. Only
/// NFT_MSG_GETTABLE and NFT_MSG_GETCHAIN dumps are issued; the module has no
/// encoder for any NEW*/DEL* message and no batch framing, so it cannot mutate
/// the ruleset even if a caller wanted it to.
mod nft {
    use super::NftFacts;
    use rustix::{
        event::{PollFd, PollFlags, Timespec, poll},
        io::Errno,
        net::{
            self, AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType,
            netlink::{self, SocketAddrNetlink},
        },
    };
    use std::{os::fd::AsFd, time::Instant};

    const NLMSG_DONE: u16 = 3;
    const NLM_F_REQUEST: u16 = 1;
    const NLM_F_DUMP: u16 = 0x300;
    const NFNL_SUBSYS_NFTABLES: u16 = 10 << 8;
    const NFT_MSG_NEWTABLE: u16 = 0;
    const NFT_MSG_GETTABLE: u16 = 1;
    const NFT_MSG_NEWCHAIN: u16 = 3;
    const NFT_MSG_GETCHAIN: u16 = 4;
    const NFPROTO_UNSPEC: u8 = 0;
    const NFPROTO_INET: u8 = 1;
    const NFPROTO_IPV4: u8 = 2;
    const NFPROTO_IPV6: u8 = 10;
    const NF_DROP: u32 = 0;
    const NF_INET_FORWARD: u32 = 2;
    const NFTA_TABLE_NAME: u16 = 1;
    const NFTA_CHAIN_TABLE: u16 = 1;
    const NFTA_CHAIN_NAME: u16 = 3;
    const NFTA_CHAIN_HOOK: u16 = 4;
    const NFTA_CHAIN_POLICY: u16 = 5;
    const NFTA_CHAIN_TYPE: u16 = 7;
    const NFTA_HOOK_HOOKNUM: u16 = 1;
    const NFTA_HOOK_PRIORITY: u16 = 2;
    const BUFFER: usize = 64 * 1024;
    const MAX_RECORDS: usize = 8192;
    const MAX_ATTRS: usize = 64;

    /// Any failure is "not observed": callers must not treat it as absence.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(super) struct Unobserved;
    type Result<T> = std::result::Result<T, Unobserved>;

    #[derive(Clone, Debug, Eq, PartialEq)]
    pub(super) struct Record {
        pub(super) family: u8,
        pub(super) attrs: Vec<(u16, Vec<u8>)>,
    }
    impl Record {
        fn get(&self, kind: u16) -> Option<&[u8]> {
            self.attrs
                .iter()
                .find(|(k, _)| *k == kind)
                .map(|(_, v)| v.as_slice())
        }
        fn text(&self, kind: u16) -> Option<&str> {
            text(self.get(kind)?)
        }
    }
    fn align(n: usize) -> usize {
        (n + 3) & !3
    }
    fn text(value: &[u8]) -> Option<&str> {
        let value = value.strip_suffix(&[0]).unwrap_or(value);
        let text = std::str::from_utf8(value).ok()?;
        (!text.is_empty() && !text.contains('\0')).then_some(text)
    }
    fn be32(value: &[u8]) -> Option<u32> {
        Some(u32::from_be_bytes(value.try_into().ok()?))
    }
    /// Bounded nlattr walk. Duplicate attribute kinds fail closed rather than
    /// letting a later copy shadow an earlier one.
    fn attrs(mut bytes: &[u8]) -> Result<Vec<(u16, Vec<u8>)>> {
        let mut out: Vec<(u16, Vec<u8>)> = Vec::new();
        while !bytes.is_empty() {
            if bytes.len() < 4 || out.len() >= MAX_ATTRS {
                return Err(Unobserved);
            }
            let len = u16::from_ne_bytes([bytes[0], bytes[1]]) as usize;
            if len < 4 || align(len) > bytes.len() {
                return Err(Unobserved);
            }
            let kind = u16::from_ne_bytes([bytes[2], bytes[3]]) & 0x3fff;
            if out.iter().any(|(k, _)| *k == kind) {
                return Err(Unobserved);
            }
            out.push((kind, bytes[4..len].to_vec()));
            bytes = &bytes[align(len)..];
        }
        Ok(out)
    }
    /// Parse one receive buffer. Returns whether NLMSG_DONE terminated the dump.
    /// NLMSG_ERROR, a foreign sequence and an unexpected message type all fail.
    pub(super) fn parse(
        mut bytes: &[u8],
        expected: u16,
        seq: u32,
        port: u32,
        out: &mut Vec<Record>,
    ) -> Result<bool> {
        while !bytes.is_empty() {
            if bytes.len() < 16 {
                return Err(Unobserved);
            }
            let len = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
            let kind = u16::from_ne_bytes([bytes[4], bytes[5]]);
            let sequence = u32::from_ne_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
            let pid = u32::from_ne_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
            if len < 16 || len > bytes.len() || sequence != seq || pid != port {
                return Err(Unobserved);
            }
            let payload = &bytes[16..len];
            match kind {
                NLMSG_DONE => return Ok(true),
                k if k == expected => {
                    if payload.len() < 4 || out.len() >= MAX_RECORDS {
                        return Err(Unobserved);
                    }
                    out.push(Record {
                        family: payload[0],
                        attrs: attrs(&payload[4..])?,
                    });
                }
                // NLMSG_ERROR (EPERM without CAP_NET_ADMIN) and anything else.
                _ => return Err(Unobserved),
            }
            bytes = &bytes[align(len).min(bytes.len())..];
        }
        Ok(false)
    }
    fn request(kind: u16, seq: u32) -> Vec<u8> {
        let mut out = Vec::with_capacity(20);
        out.extend_from_slice(&20u32.to_ne_bytes());
        out.extend_from_slice(&(NFNL_SUBSYS_NFTABLES | kind).to_ne_bytes());
        out.extend_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
        out.extend_from_slice(&seq.to_ne_bytes());
        out.extend_from_slice(&0u32.to_ne_bytes());
        // struct nfgenmsg { u8 family; u8 version; u16 res_id; }
        out.push(NFPROTO_UNSPEC);
        out.push(0);
        out.extend_from_slice(&0u16.to_ne_bytes());
        out
    }
    fn wait(fd: impl AsFd, flags: PollFlags, deadline: Instant) -> Result<()> {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Unobserved);
        }
        let mut fds = [PollFd::new(&fd, flags)];
        let timeout = Timespec {
            tv_sec: left.as_secs().min(i64::MAX as u64) as i64,
            tv_nsec: left.subsec_nanos() as i64,
        };
        if poll(&mut fds, Some(&timeout)).map_err(|_| Unobserved)? == 0 {
            return Err(Unobserved);
        }
        Ok(())
    }
    fn dump(op: u16, expected: u16, seq: u32, deadline: Instant) -> Result<Vec<Record>> {
        let fd = net::socket_with(
            AddressFamily::NETLINK,
            SocketType::RAW,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            Some(netlink::NETFILTER),
        )
        .map_err(|_| Unobserved)?;
        net::bind(&fd, &SocketAddrNetlink::new(0, 0)).map_err(|_| Unobserved)?;
        let port = SocketAddrNetlink::try_from(net::getsockname(&fd).map_err(|_| Unobserved)?)
            .map_err(|_| Unobserved)?
            .pid();
        let packet = request(op, seq);
        loop {
            wait(&fd, PollFlags::OUT, deadline)?;
            match net::sendto(
                &fd,
                &packet,
                SendFlags::DONTWAIT,
                &SocketAddrNetlink::new(0, 0),
            ) {
                Ok(n) if n == packet.len() => break,
                Err(Errno::AGAIN | Errno::INTR) => continue,
                _ => return Err(Unobserved),
            }
        }
        let mut records = Vec::new();
        let mut buffer = vec![0u8; BUFFER];
        loop {
            wait(&fd, PollFlags::IN, deadline)?;
            let (n, actual, from) = match net::recvfrom(
                &fd,
                buffer.as_mut_slice(),
                RecvFlags::TRUNC | RecvFlags::DONTWAIT,
            ) {
                Ok(v) => v,
                Err(Errno::AGAIN | Errno::INTR) => continue,
                Err(_) => return Err(Unobserved),
            };
            // Only the kernel (port 0, no multicast group) may answer.
            let from =
                SocketAddrNetlink::try_from(from.ok_or(Unobserved)?).map_err(|_| Unobserved)?;
            if n == 0 || actual > buffer.len() || from.pid() != 0 || from.groups() != 0 {
                return Err(Unobserved);
            }
            if parse(&buffer[..n], expected, seq, port, &mut records)? {
                return Ok(records);
            }
        }
    }
    pub(super) fn facts(tables: &[Record], chains: &[Record]) -> NftFacts {
        NftFacts {
            ip_filter_forward_drop: chains.iter().any(|c| {
                c.family == NFPROTO_IPV4
                    && c.text(NFTA_CHAIN_TABLE) == Some("filter")
                    && c.text(NFTA_CHAIN_NAME) == Some("FORWARD")
                    && c.text(NFTA_CHAIN_TYPE) == Some("filter")
                    && c.get(NFTA_CHAIN_POLICY).and_then(be32) == Some(NF_DROP)
                    && c.get(NFTA_CHAIN_HOOK).is_some_and(|hook| {
                        attrs(hook).is_ok_and(|hook| {
                            let get = |kind: u16| {
                                hook.iter()
                                    .find(|(k, _)| *k == kind)
                                    .and_then(|(_, v)| be32(v))
                            };
                            get(NFTA_HOOK_HOOKNUM) == Some(NF_INET_FORWARD)
                                && get(NFTA_HOOK_PRIORITY) == Some(0)
                        })
                    })
            }),
            // Heuristic by design: Docker's nftables backend owns `docker*`
            // tables. Matching one refuses the host; it never admits it.
            docker_tables: tables.iter().any(|t| {
                matches!(t.family, NFPROTO_IPV4 | NFPROTO_IPV6 | NFPROTO_INET)
                    && t.text(NFTA_TABLE_NAME)
                        .is_some_and(|name| name == "docker" || name.starts_with("docker-"))
            }),
        }
    }
    pub(super) fn observe(deadline: Instant) -> Result<NftFacts> {
        let tables = dump(
            NFT_MSG_GETTABLE,
            NFNL_SUBSYS_NFTABLES | NFT_MSG_NEWTABLE,
            1,
            deadline,
        )?;
        let chains = dump(
            NFT_MSG_GETCHAIN,
            NFNL_SUBSYS_NFTABLES | NFT_MSG_NEWCHAIN,
            2,
            deadline,
        )?;
        Ok(facts(&tables, &chains))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        /// Message types this module's parser must never accept as records.
        const NLMSG_ERROR: u16 = 2;
        const NLMSG_MIN_TYPE: u16 = 0x10;
        fn message(
            kind: u16,
            seq: u32,
            port: u32,
            family: u8,
            attrs: &[(u16, Vec<u8>)],
        ) -> Vec<u8> {
            let mut payload = vec![family, 0, 0, 0];
            for (k, v) in attrs {
                let len = 4 + v.len();
                payload.extend_from_slice(&(len as u16).to_ne_bytes());
                payload.extend_from_slice(&k.to_ne_bytes());
                payload.extend_from_slice(v);
                payload.resize(align(payload.len()), 0);
            }
            let mut out = Vec::new();
            out.extend_from_slice(&((16 + payload.len()) as u32).to_ne_bytes());
            out.extend_from_slice(&kind.to_ne_bytes());
            out.extend_from_slice(&0u16.to_ne_bytes());
            out.extend_from_slice(&seq.to_ne_bytes());
            out.extend_from_slice(&port.to_ne_bytes());
            out.extend(payload);
            out
        }
        fn done(seq: u32, port: u32) -> Vec<u8> {
            message(NLMSG_DONE, seq, port, 0, &[])
        }
        fn string(kind: u16, value: &str) -> (u16, Vec<u8>) {
            let mut bytes = value.as_bytes().to_vec();
            bytes.push(0);
            (kind, bytes)
        }
        fn nested(kind: u16, inner: &[(u16, Vec<u8>)]) -> (u16, Vec<u8>) {
            let mut bytes = Vec::new();
            for (k, v) in inner {
                let len = 4 + v.len();
                bytes.extend_from_slice(&(len as u16).to_ne_bytes());
                bytes.extend_from_slice(&k.to_ne_bytes());
                bytes.extend_from_slice(v);
                bytes.resize(align(bytes.len()), 0);
            }
            (kind | 0x8000, bytes)
        }
        fn forward_chain(
            family: u8,
            table: &str,
            policy: u32,
            hook: u32,
            priority: u32,
        ) -> Vec<u8> {
            message(
                NFNL_SUBSYS_NFTABLES | NFT_MSG_NEWCHAIN,
                2,
                7,
                family,
                &[
                    string(NFTA_CHAIN_TABLE, table),
                    string(NFTA_CHAIN_NAME, "FORWARD"),
                    string(NFTA_CHAIN_TYPE, "filter"),
                    (NFTA_CHAIN_POLICY, policy.to_be_bytes().to_vec()),
                    nested(
                        NFTA_CHAIN_HOOK,
                        &[
                            (NFTA_HOOK_HOOKNUM, hook.to_be_bytes().to_vec()),
                            (NFTA_HOOK_PRIORITY, priority.to_be_bytes().to_vec()),
                        ],
                    ),
                ],
            )
        }
        fn chains(bytes: &[u8]) -> Result<Vec<Record>> {
            let mut out = Vec::new();
            let mut stream = bytes.to_vec();
            stream.extend(done(2, 7));
            parse(
                &stream,
                NFNL_SUBSYS_NFTABLES | NFT_MSG_NEWCHAIN,
                2,
                7,
                &mut out,
            )?;
            Ok(out)
        }
        #[test]
        fn docker_forward_base_chain_is_matched_only_in_exact_ip_filter_shape() {
            let exact = chains(&forward_chain(
                NFPROTO_IPV4,
                "filter",
                NF_DROP,
                NF_INET_FORWARD,
                0,
            ))
            .unwrap();
            assert!(facts(&[], &exact).ip_filter_forward_drop);
            for wrong in [
                forward_chain(NFPROTO_INET, "filter", NF_DROP, NF_INET_FORWARD, 0),
                forward_chain(NFPROTO_IPV6, "filter", NF_DROP, NF_INET_FORWARD, 0),
                forward_chain(NFPROTO_IPV4, "foreign", NF_DROP, NF_INET_FORWARD, 0),
                forward_chain(NFPROTO_IPV4, "filter", 1, NF_INET_FORWARD, 0),
                forward_chain(NFPROTO_IPV4, "filter", NF_DROP, 3, 0),
                forward_chain(NFPROTO_IPV4, "filter", NF_DROP, NF_INET_FORWARD, 1),
            ] {
                assert!(!facts(&[], &chains(&wrong).unwrap()).ip_filter_forward_drop);
            }
            // A regular (non-base) chain has no hook and is never the oracle.
            let hookless = chains(&message(
                NFNL_SUBSYS_NFTABLES | NFT_MSG_NEWCHAIN,
                2,
                7,
                NFPROTO_IPV4,
                &[
                    string(NFTA_CHAIN_TABLE, "filter"),
                    string(NFTA_CHAIN_NAME, "FORWARD"),
                    string(NFTA_CHAIN_TYPE, "filter"),
                    (NFTA_CHAIN_POLICY, NF_DROP.to_be_bytes().to_vec()),
                ],
            ))
            .unwrap();
            assert!(!facts(&[], &hookless).ip_filter_forward_drop);
        }
        #[test]
        fn docker_owned_nftables_tables_are_detected_per_family_and_name() {
            let table = |family: u8, name: &str| {
                let mut out = Vec::new();
                let mut stream = message(
                    NFNL_SUBSYS_NFTABLES | NFT_MSG_NEWTABLE,
                    1,
                    7,
                    family,
                    &[string(NFTA_TABLE_NAME, name)],
                );
                stream.extend(message(NLMSG_DONE, 1, 7, 0, &[]));
                parse(
                    &stream,
                    NFNL_SUBSYS_NFTABLES | NFT_MSG_NEWTABLE,
                    1,
                    7,
                    &mut out,
                )
                .unwrap();
                out
            };
            for (family, name) in [
                (NFPROTO_IPV4, "docker"),
                (NFPROTO_IPV4, "docker-bridges"),
                (NFPROTO_IPV6, "docker-bridges"),
                (NFPROTO_INET, "docker-filter"),
            ] {
                assert!(facts(&table(family, name), &[]).docker_tables, "{name}");
            }
            for (family, name) in [
                (NFPROTO_IPV4, "filter"),
                (NFPROTO_IPV4, "dockerfoo"),
                (7, "docker"),
            ] {
                assert!(!facts(&table(family, name), &[]).docker_tables, "{name}");
            }
        }
        #[test]
        fn netlink_streams_fail_closed_on_error_sequence_port_and_truncation() {
            let good = forward_chain(NFPROTO_IPV4, "filter", NF_DROP, NF_INET_FORWARD, 0);
            assert!(chains(&good).is_ok());
            let mut out = Vec::new();
            // NLMSG_ERROR (what an unprivileged dump gets) is never "no tables".
            assert_eq!(
                parse(
                    &message(NLMSG_ERROR, 2, 7, 0, &[]),
                    NFNL_SUBSYS_NFTABLES | NFT_MSG_NEWCHAIN,
                    2,
                    7,
                    &mut out
                ),
                Err(Unobserved)
            );
            for (seq, port) in [(3, 7), (2, 8)] {
                assert_eq!(
                    parse(
                        &good,
                        NFNL_SUBSYS_NFTABLES | NFT_MSG_NEWCHAIN,
                        seq,
                        port,
                        &mut out
                    ),
                    Err(Unobserved)
                );
            }
            // A foreign subsystem/type must not be read as a chain record.
            assert_eq!(
                parse(
                    &message(NLMSG_MIN_TYPE, 2, 7, NFPROTO_IPV4, &[]),
                    NFNL_SUBSYS_NFTABLES | NFT_MSG_NEWCHAIN,
                    2,
                    7,
                    &mut out
                ),
                Err(Unobserved)
            );
            assert_eq!(
                parse(
                    &good[..good.len() - 4],
                    NFNL_SUBSYS_NFTABLES | NFT_MSG_NEWCHAIN,
                    2,
                    7,
                    &mut out
                ),
                Err(Unobserved)
            );
            // Duplicate attributes must not let a later copy shadow the first.
            let duplicate = message(
                NFNL_SUBSYS_NFTABLES | NFT_MSG_NEWCHAIN,
                2,
                7,
                NFPROTO_IPV4,
                &[
                    string(NFTA_CHAIN_TABLE, "filter"),
                    string(NFTA_CHAIN_NAME, "FORWARD"),
                    string(NFTA_CHAIN_NAME, "OTHER"),
                ],
            );
            assert_eq!(chains(&duplicate), Err(Unobserved));
            // A dump without NLMSG_DONE is incomplete, not empty.
            let mut records = Vec::new();
            assert_eq!(
                parse(
                    &good,
                    NFNL_SUBSYS_NFTABLES | NFT_MSG_NEWCHAIN,
                    2,
                    7,
                    &mut records
                ),
                Ok(false)
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const SUPPORTED: FirewallFacts = FirewallFacts {
        legacy_ip_filter: Some(false),
        nft: Some(NftFacts {
            ip_filter_forward_drop: true,
            docker_tables: false,
        }),
    };
    const LEGACY: FirewallFacts = FirewallFacts {
        legacy_ip_filter: Some(true),
        nft: Some(NftFacts {
            ip_filter_forward_drop: false,
            docker_tables: false,
        }),
    };
    #[test]
    fn only_an_nft_ip_filter_forward_host_is_admitted() {
        assert_eq!(
            HostFirewall::classify(&SUPPORTED),
            HostFirewall::NftDockerForward
        );
        assert_eq!(
            HostFirewall::classify(&SUPPORTED).admit(),
            Ok(HostFirewall::NftDockerForward)
        );
    }
    #[test]
    fn legacy_xtables_hosts_get_the_typed_refusal() {
        assert_eq!(HostFirewall::classify(&LEGACY), HostFirewall::LegacyXtables);
        let refusal = HostFirewall::classify(&LEGACY).admit().unwrap_err();
        assert_eq!(refusal, Refusal::HostFirewallLegacyUnsupported);
        assert_eq!(refusal.reason(), "host_firewall_legacy_unsupported");
        assert_eq!(
            serde_json::to_string(&refusal).unwrap(),
            "\"host_firewall_legacy_unsupported\""
        );
        assert_eq!(refusal.error(), crate::Error::InvalidPlatform);
    }
    #[test]
    fn docker_nftables_backend_and_every_ambiguity_are_refused() {
        let docker = FirewallFacts {
            legacy_ip_filter: Some(false),
            nft: Some(NftFacts {
                ip_filter_forward_drop: true,
                docker_tables: true,
            }),
        };
        assert_eq!(
            HostFirewall::classify(&docker).admit(),
            Err(Refusal::HostFirewallDockerNftablesUnsupported)
        );
        for facts in [
            // Both stacks present: which one holds the drop is not decidable.
            FirewallFacts {
                legacy_ip_filter: Some(true),
                nft: Some(NftFacts {
                    ip_filter_forward_drop: true,
                    docker_tables: false,
                }),
            },
            // Neither stack has a FORWARD drop we can cooperate with.
            FirewallFacts {
                legacy_ip_filter: Some(false),
                nft: Some(NftFacts::default()),
            },
            // nf_tables unprobeable (no CAP_NET_ADMIN) or procfs unreadable.
            FirewallFacts {
                legacy_ip_filter: Some(true),
                nft: None,
            },
            FirewallFacts {
                legacy_ip_filter: None,
                nft: Some(NftFacts {
                    ip_filter_forward_drop: true,
                    docker_tables: false,
                }),
            },
            FirewallFacts::default(),
        ] {
            assert_eq!(
                HostFirewall::classify(&facts).admit(),
                Err(Refusal::HostFirewallUnknown),
                "{facts:?}"
            );
        }
    }
    #[test]
    fn legacy_table_list_matches_whole_lines_only() {
        assert!(legacy_ip_filter("mangle\nnat\nfilter\n"));
        assert!(legacy_ip_filter("filter"));
        assert!(!legacy_ip_filter("mangle\nnat\n"));
        assert!(!legacy_ip_filter("filterfoo\nsecurity\n"));
        assert!(!legacy_ip_filter(""));
    }
    #[test]
    fn host_ipv4_forwarding_is_read_back_exactly_and_never_defaulted() {
        assert_eq!(
            ForwardingAdmission::parse("1\n"),
            Some(ForwardingAdmission { host_ipv4: true })
        );
        assert_eq!(
            ForwardingAdmission::parse("1\n").unwrap().admit(),
            Ok(ForwardingAdmission { host_ipv4: true })
        );
        assert_eq!(
            ForwardingAdmission::parse("0").unwrap().admit(),
            Err(Refusal::HostIpv4ForwardingDisabled)
        );
        assert_eq!(
            Refusal::HostIpv4ForwardingDisabled.reason(),
            "host_ipv4_forwarding_disabled"
        );
        for text in ["", "2", "1 1", "01", "true", "yes\n1"] {
            assert_eq!(ForwardingAdmission::parse(text), None, "{text}");
        }
    }
    #[test]
    fn missing_procfs_entries_are_absence_and_denied_ones_are_not() {
        assert_eq!(
            observe("/proc/sys/net/ipv4/vprouter_absent_entry", 64),
            Observation::Absent
        );
        assert!(matches!(observe(IPV4_FORWARD, 64), Observation::Value(_)));
        // 16 bytes is below every real table list, so the bound is exercised.
        assert_ne!(observe("/proc/self/status", 16), Observation::Absent);
    }
    /// Read-only probe of this host. Non-root cannot read the legacy table list
    /// or dump nf_tables, so it must classify `Unknown`; as root this host is
    /// `LegacyXtables` (iptables v1.8.11 legacy, `-P FORWARD DROP`, no nft
    /// tables) and `ip_forward` is already 1.
    #[test]
    fn this_host_classifies_as_legacy_xtables_when_probed_as_root() {
        let facts = probe_firewall_facts();
        let forwarding = ForwardingAdmission::probe();
        if rustix::process::geteuid().as_raw() != 0 {
            assert_eq!(facts.nft, None, "{facts:?}");
            assert_eq!(HostFirewall::classify(&facts), HostFirewall::Unknown);
            // The shared sysctl is world readable even unprivileged.
            assert_eq!(forwarding, Ok(ForwardingAdmission { host_ipv4: true }));
            return;
        }
        assert_eq!(facts.legacy_ip_filter, Some(true), "{facts:?}");
        assert_eq!(facts.nft, Some(NftFacts::default()), "{facts:?}");
        assert_eq!(HostFirewall::classify(&facts), HostFirewall::LegacyXtables);
        assert!(forwarding.unwrap().admit().unwrap().host_ipv4);
        assert_eq!(
            admit_host().unwrap_err(),
            Refusal::HostFirewallLegacyUnsupported
        );
    }
}
