use crate::{Error, Result, client, json, placement::Placed};
use serde::Deserialize;
use std::{net::IpAddr, path::PathBuf, rc::Rc};
const LIMIT: usize = 65536;
#[derive(Deserialize)]
pub(crate) struct DaemonStatus {
    #[serde(rename = "Version")]
    version: String,
    #[serde(rename = "BackendState")]
    pub backend_state: String,
    #[serde(rename = "Self")]
    pub self_node: Option<Node>,
    #[serde(rename = "TailscaleIPs", default)]
    ips: Vec<IpAddr>,
    #[serde(rename = "Peer", default)]
    peers: Option<std::collections::BTreeMap<String, PeerIdentity>>,
}
#[derive(Deserialize)]
struct PeerIdentity {
    #[serde(rename = "ID")]
    id: String,
    #[serde(rename = "TailscaleIPs")]
    ips: Vec<IpAddr>,
    #[serde(rename = "Expired", deserialize_with = "nullable_boolean")]
    expired: bool,
    #[serde(rename = "InNetworkMap")]
    in_network_map: bool,
}
fn nullable_boolean<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<bool, D::Error> {
    Ok(Option::<bool>::deserialize(d)?.unwrap_or(false))
}
#[derive(Deserialize)]
pub(crate) struct Node {
    #[serde(rename = "ID")]
    id: String,
    #[serde(rename = "Online")]
    pub online: bool,
    #[serde(rename = "ExitNodeOption")]
    approved: bool,
    #[serde(rename = "TailscaleIPs")]
    ips: Vec<IpAddr>,
}
impl DaemonStatus {
    pub fn version_pinned(&self) -> bool {
        self.version == "1.102.5" || self.version == "1.102.5-1-t5fb2a81b0"
    }
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct Prefs {
    want_running: bool,
    logged_out: bool,
    route_all: bool,
    #[serde(rename = "CorpDNS")]
    corp_dns: bool,
    #[serde(deserialize_with = "nullable_routes")]
    pub advertise_routes: Vec<String>,
    pub netfilter_mode: u8,
    #[serde(rename = "ExitNodeID")]
    exit_node_id: String,
    #[serde(rename = "ExitNodeIP")]
    exit_node_ip: String,
    no_stateful_filtering: bool,
    #[serde(rename = "RunSSH")]
    run_ssh: bool,
    #[serde(rename = "NoSNAT")]
    no_snat: bool,
}
fn nullable_routes<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Vec<String>, D::Error> {
    Ok(Option::<Vec<String>>::deserialize(d)?.unwrap_or_default())
}
pub(crate) fn parse_status(bytes: &[u8]) -> Result<DaemonStatus> {
    json::decode(bytes)
}
pub(crate) fn parse_prefs(bytes: &[u8]) -> Result<Prefs> {
    json::decode(bytes)
}
// StatusWithoutPeers creates a zero Self object even without a network map.
// Its nil IP slices encode as null. These separate observation-only types
// deliberately leave the production Ready status/node decoder unchanged.
#[derive(Deserialize)]
struct UnenrolledStatus {
    #[serde(rename = "Version")]
    version: String,
    #[serde(rename = "BackendState")]
    backend: String,
    #[serde(rename = "Self")]
    node: Option<UnenrolledNode>,
    #[serde(rename = "TailscaleIPs", deserialize_with = "nullable_ips")]
    ips: Vec<IpAddr>,
}
#[derive(Deserialize)]
struct UnenrolledNode {
    #[serde(rename = "ID")]
    id: String,
    #[serde(rename = "Online")]
    online: bool,
    #[serde(rename = "ExitNodeOption")]
    approved: bool,
    #[serde(rename = "TailscaleIPs", deserialize_with = "nullable_ips")]
    ips: Vec<IpAddr>,
}
fn nullable_ips<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Vec<IpAddr>, D::Error> {
    Ok(Option::<Vec<IpAddr>>::deserialize(d)?.unwrap_or_default())
}
impl UnenrolledStatus {
    fn node_predicates(&self) -> [bool; 4] {
        self.node.as_ref().map_or([true; 4], |node| {
            [
                node.id.is_empty(),
                !node.online,
                !node.approved,
                node.ips.is_empty(),
            ]
        })
    }
    fn predicates(&self) -> [bool; 4] {
        [
            self.version == "1.102.5" || self.version == "1.102.5-1-t5fb2a81b0",
            matches!(self.backend.as_str(), "NeedsLogin" | "Stopped" | "NoState"),
            self.node_predicates().into_iter().all(|v| v),
            self.ips.is_empty(),
        ]
    }
}
// Fixed observation-only diagnostic alphabet. No field value, string, length,
// identifier, URL, state or arbitrary key is emitted. This cannot grant access.
#[cfg(test)]
fn diagnostic_type(value: Option<&serde_json::Value>) -> u8 {
    match value {
        None => 0,
        Some(serde_json::Value::Null) => 1,
        Some(serde_json::Value::Bool(_)) => 2,
        Some(serde_json::Value::Number(_)) => 3,
        Some(serde_json::Value::String(_)) => 4,
        Some(serde_json::Value::Array(_)) => 5,
        Some(serde_json::Value::Object(_)) => 6,
    }
}
#[cfg(test)]
fn observation_types(bytes: &[u8], fields: &[&str]) -> Result<Vec<u8>> {
    let value: serde_json::Value = json::decode(bytes)?;
    let object = value.as_object().ok_or(Error::Malformed)?;
    Ok(fields
        .iter()
        .map(|field| diagnostic_type(object.get(*field)))
        .collect())
}
pub(crate) fn require_unenrolled(status: &[u8], prefs: &[u8]) -> Result<()> {
    let status: UnenrolledStatus =
        json::decode(status).inspect_err(|_| eprintln!("observation_status_parse_refused"))?;
    let status_predicates = status.predicates();
    let prefs = parse_prefs(prefs).inspect_err(|_| eprintln!("observation_prefs_parse_refused"))?;
    if !status_predicates.into_iter().all(|v| v) || !prefs.unenrolled() {
        return Err(Error::Identity);
    }
    Ok(())
}
#[cfg(test)]
mod diagnostic_tests {
    #[test]
    fn no_network_map_zero_self_is_observation_only_and_each_identity_bit_refuses() {
        use super::*;
        let baseline = serde_json::json!({
            "Version":"1.102.5-1-t5fb2a81b0", "BackendState":"Stopped",
            "TailscaleIPs":null,
            "Self":{"ID":"", "Online":false, "ExitNodeOption":false,"TailscaleIPs":null}
        });
        let bytes = serde_json::to_vec(&baseline).unwrap();
        let status: UnenrolledStatus = json::decode(&bytes).unwrap();
        assert_eq!(status.node_predicates(), [true; 4]);
        assert_eq!(status.predicates(), [true; 4]);
        // The production Ready decoder still rejects null IP arrays, and an
        // arbitrary Self object cannot satisfy the observation-only decoder.
        assert!(parse_status(&bytes).is_err());
        for change in 0..10 {
            let mut value = baseline.clone();
            match change {
                0 => value["Self"]["ID"] = "enrolled-id".into(),
                1 => value["Self"]["Online"] = true.into(),
                2 => value["Self"]["ExitNodeOption"] = true.into(),
                3 => value["Self"]["TailscaleIPs"] = serde_json::json!(["100.64.0.7"]),
                4 => value["TailscaleIPs"] = serde_json::json!(["100.64.0.7"]),
                5 => value["Version"] = "unreviewed-version".into(),
                6 => value["BackendState"] = "Running".into(),
                7 => value["Self"] = serde_json::json!({}),
                8 => {
                    value["Self"].as_object_mut().unwrap().remove("Online");
                }
                _ => value["Self"]["TailscaleIPs"] = serde_json::json!(["invalid-ip"]),
            }
            assert!(
                !json::decode::<UnenrolledStatus>(&serde_json::to_vec(&value).unwrap())
                    .is_ok_and(|status| status.predicates().into_iter().all(|v| v)),
                "change{change}"
            );
        }
    }
    #[test]
    fn fixed_diagnostic_alphabet_retains_types_without_values_or_foreign_keys() {
        use super::*;
        let fields = ["Version", "BackendState", "Self", "TailscaleIPs"];
        let a = br#"{"Version":"secret-a","BackendState":"state-a","Self":{"ID":"identity-a"},"TailscaleIPs":[],"foreign":"secret"}"#;
        let b = br#"{"Version":"different-length-secret","BackendState":"state-b","Self":{"ID":"identity-b","other":false},"TailscaleIPs":["100.64.0.1"]}"#;
        assert_eq!(observation_types(a, &fields).unwrap(), [4, 4, 6, 5]);
        assert_eq!(observation_types(a, &fields), observation_types(b, &fields));
        assert_eq!(
            observation_types(br#"{"Self":null}"#, &fields).unwrap(),
            [0, 0, 1, 0]
        );
        assert!(observation_types(br#"{"Self":null,"Self":{}}"#, &fields).is_err());
        assert!(observation_types(b"[]", &fields).is_err());
    }
}
#[derive(Clone)]
pub(crate) struct Identity {
    pub node_id: String,
    pub ips: Vec<IpAddr>,
    pub routes: Vec<String>,
}
impl Identity {
    pub fn validate(&self) -> Result<()> {
        if self.node_id.is_empty()
            || self.node_id.len() > 128
            || self.ips.is_empty()
            || self.ips.len() > 2
            || !same(&self.routes, &["0.0.0.0/0".into(), "::/0".into()])
            || self.ips.iter().enumerate().any(|(i, ip)| {
                self.ips[..i].contains(ip)
                    || !match ip {
                        IpAddr::V4(ip) => (u32::from(*ip) & 0xffc00000) == 0x64400000,
                        IpAddr::V6(ip) => ip.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0],
                    }
            })
        {
            return Err(Error::InvalidConfiguration);
        }
        Ok(())
    }
}
fn same<T: Eq>(a: &[T], b: &[T]) -> bool {
    a.len() == b.len()
        && a.iter()
            .all(|x| a.iter().filter(|y| *y == x).count() == b.iter().filter(|y| *y == x).count())
}
impl Prefs {
    pub(crate) fn unenrolled(&self) -> bool {
        !self.want_running
            && !self.route_all
            && !self.corp_dns
            && self.netfilter_mode == 0
            && !self.run_ssh
            && self.no_snat
            && self.exit_node_id.is_empty()
            && self.exit_node_ip.is_empty()
            && self.no_stateful_filtering
            && self.advertise_routes.is_empty()
    }
    fn safe(&self) -> bool {
        self.want_running
            && !self.logged_out
            && !self.route_all
            && !self.corp_dns
            && self.netfilter_mode == 0
            && !self.run_ssh
            && self.no_snat
            && self.exit_node_id.is_empty()
            && self.exit_node_ip.is_empty()
            && self.no_stateful_filtering
    }
}
fn match_peers(status: &DaemonStatus, expected: &[crate::operation::EnrolledPeer]) -> Result<()> {
    let peers = status.peers.as_ref().ok_or(Error::Identity)?;
    if peers.len() != expected.len() {
        return Err(Error::Identity);
    }
    let mut seen = std::collections::HashSet::new();
    for peer in peers.values() {
        if !seen.insert(&peer.id)
            || !expected.iter().any(|want| {
                want.node_id == peer.id
                    && same(&want.ips, &peer.ips)
                    && want.expired == peer.expired
                    && want.in_network_map == peer.in_network_map
            })
        {
            return Err(Error::Identity);
        }
    }
    Ok(())
}
pub(crate) struct Observation {
    pub advertised: bool,
    pub approved: bool,
}
pub(crate) struct LocalApi {
    placed: Rc<Placed>,
    socket: PathBuf,
    identity: Identity,
    expected_peers: Option<Vec<crate::operation::EnrolledPeer>>,
    http: tokio::sync::Mutex<Option<client::Http>>,
}
impl LocalApi {
    pub fn new(placed: Rc<Placed>, identity: Identity) -> Result<Self> {
        placed.check()?;
        identity.validate()?;
        Ok(Self {
            placed,
            socket: "/run/tailscale/tailscaled.sock".into(),
            identity,
            expected_peers: None,
            http: tokio::sync::Mutex::new(None),
        })
    }
    pub fn new_enrolled(
        placed: Rc<Placed>,
        enrollment: &crate::operation::Enrollment,
    ) -> Result<Self> {
        enrollment.validate(&enrollment.binding)?;
        let mut api = Self::new(
            placed,
            Identity {
                node_id: enrollment.binding.node_id.clone(),
                ips: enrollment.ips.clone(),
                routes: vec!["0.0.0.0/0".into(), "::/0".into()],
            },
        )?;
        api.expected_peers = Some(enrollment.peers.clone());
        Ok(api)
    }
    async fn status(&self) -> Result<DaemonStatus> {
        let path = if self.expected_peers.is_some() {
            "/localapi/v0/status?peers=true"
        } else {
            "/localapi/v0/status?peers=false"
        };
        let status = parse_status(&self.request("GET", path, b"").await?)?;
        if let Some(expected) = &self.expected_peers {
            match_peers(&status, expected)?;
        }
        Ok(status)
    }
    pub fn identity(&self) -> &Identity {
        &self.identity
    }
    async fn request(&self, method: &str, path: &str, body: &[u8]) -> Result<Vec<u8>> {
        self.placed.check()?;
        let result = tokio::time::timeout(client::LOCAL, async {
            let mut http = self.http.lock().await;
            if http.as_ref().is_some_and(client::Http::is_closed) {
                *http = None;
            }
            if http.is_none() {
                let stream = tokio::net::UnixStream::connect(&self.socket)
                    .await
                    .map_err(|_| Error::Transport)?;
                *http = Some(client::Http::connect(stream).await?);
            }
            http.as_mut()
                .ok_or(Error::Transport)?
                .request(method, path, "local-tailscaled.sock", body, LIMIT)
                .await
        })
        .await
        .map_err(|_| Error::Deadline)
        .and_then(|r| r);
        if result.is_err() {
            self.cancel();
        }
        self.placed.check()?;
        result.map(|r| r.body)
    }
    pub fn cancel(&self) {
        if let Ok(mut http) = self.http.try_lock() {
            *http = None;
        }
    }
    /// Always withdraw stale advertisements before ANY healthy observation.
    /// No identity reset/auth key/hostname/default preferences are written.
    pub async fn initialize(&self) -> Result<()> {
        self.withdraw().await?;
        self.verify_identity().await?;
        self.request("PATCH","/localapi/v0/prefs",br#"{"NetfilterMode":0,"NetfilterModeSet":true,"RunSSH":false,"RunSSHSet":true,"NoSNAT":true,"NoSNATSet":true}"#).await?;
        let prefs = parse_prefs(&self.request("GET", "/localapi/v0/prefs", b"").await?)?;
        if !prefs.safe() || !prefs.advertise_routes.is_empty() {
            return Err(Error::Preferences);
        }
        Ok(())
    }
    pub async fn withdraw(&self) -> Result<()> {
        self.verify_identity().await?;
        self.request(
            "PATCH",
            "/localapi/v0/prefs",
            br#"{"AdvertiseRoutes":[],"AdvertiseRoutesSet":true}"#,
        )
        .await?;
        let prefs = parse_prefs(&self.request("GET", "/localapi/v0/prefs", b"").await?)?;
        if !prefs.advertise_routes.is_empty() {
            return Err(Error::Preferences);
        }
        Ok(())
    }
    pub async fn advertise(&self) -> Result<()> {
        self.verify_identity().await?;
        let body = serde_json::to_vec(
            &serde_json::json!({"AdvertiseRoutes":self.identity.routes,"AdvertiseRoutesSet":true}),
        )
        .map_err(|_| Error::Preferences)?;
        self.request("PATCH", "/localapi/v0/prefs", &body).await?;
        Ok(())
    }
    async fn verify_identity(&self) -> Result<()> {
        self.match_identity(&self.status().await?, false)
    }
    fn match_identity(&self, status: &DaemonStatus, require_online: bool) -> Result<()> {
        let node = status.self_node.as_ref().ok_or(Error::Identity)?;
        if !status.version_pinned()
            || !matches!(status.backend_state.as_str(), "Running" | "Stopped")
            || require_online && (status.backend_state != "Running" || !node.online)
            || node.id != self.identity.node_id
            || !same(&node.ips, &self.identity.ips)
            || !same(&status.ips, &self.identity.ips)
        {
            return Err(Error::Identity);
        }
        Ok(())
    }
    pub async fn observe(&self) -> Result<Observation> {
        let s = self.status().await?;
        let p = parse_prefs(&self.request("GET", "/localapi/v0/prefs", b"").await?)?;
        if !s.version_pinned() || s.backend_state != "Running" {
            return Err(Error::Identity);
        }
        let node = s.self_node.ok_or(Error::Identity)?;
        if !node.online
            || node.id != self.identity.node_id
            || !same(&node.ips, &self.identity.ips)
            || !same(&s.ips, &self.identity.ips)
        {
            return Err(Error::Identity);
        }
        if !p.safe()
            || !(p.advertise_routes.is_empty() || same(&p.advertise_routes, &self.identity.routes))
        {
            return Err(Error::Preferences);
        }
        Ok(Observation {
            advertised: same(&p.advertise_routes, &self.identity.routes),
            approved: node.approved,
        })
    }
    #[cfg(test)]
    pub fn synthetic(placed: Rc<Placed>, socket: PathBuf, identity: Identity) -> Self {
        Self {
            placed,
            socket,
            identity,
            expected_peers: None,
            http: tokio::sync::Mutex::new(None),
        }
    }
}
#[cfg(test)]
mod enrolled_tests {
    #[test]
    fn full_peer_identity_matches_ids_and_all_logical_ips_without_enabling_ipv6_routes() {
        use super::*;
        let expected = vec![crate::operation::EnrolledPeer {
            node_id: "peer-one".into(),
            expired: false,
            in_network_map: true,
            ips: vec![
                "100.64.0.8".parse().unwrap(),
                "fd7a:115c:a1e0::8".parse().unwrap(),
            ],
        }];
        let value = serde_json::json!({"Version":"1.102.5","BackendState":"Running","TailscaleIPs":["100.64.0.7","fd7a:115c:a1e0::7"],
            "Self":{"ID":"node-self","Online":true,"ExitNodeOption":false,"TailscaleIPs":["100.64.0.7","fd7a:115c:a1e0::7"]},
            "Peer":{"synthetic-public-key":{"ID":"peer-one","Expired":null,"InNetworkMap":true,"Online":false,"TailscaleIPs":["100.64.0.8","fd7a:115c:a1e0::8"]}}});
        let parse = |v: &serde_json::Value| parse_status(&serde_json::to_vec(v).unwrap()).unwrap();
        match_peers(&parse(&value), &expected).unwrap();
        for fault in 0..8 {
            let mut wrong = value.clone();
            match fault {
                0 => wrong["Peer"]["synthetic-public-key"]["ID"] = "foreign-node-same-ip".into(),
                1 => {
                    wrong["Peer"]["synthetic-public-key"]["TailscaleIPs"] =
                        serde_json::json!(["100.64.0.9", "fd7a:115c:a1e0::8"])
                }
                2 => {
                    wrong["Peer"]["synthetic-public-key"]["TailscaleIPs"] =
                        serde_json::json!(["100.64.0.8", "fd7a:115c:a1e0::9"])
                }
                3 => {
                    wrong["Peer"]["synthetic-public-key"]["TailscaleIPs"] =
                        serde_json::json!(["100.64.0.8"])
                }
                4 => wrong["Peer"] = serde_json::json!({}),
                5 => {
                    wrong.as_object_mut().unwrap().remove("Peer");
                }
                6 => wrong["Peer"]["synthetic-public-key"]["Expired"] = true.into(),
                _ => wrong["Peer"]["synthetic-public-key"]["InNetworkMap"] = false.into(),
            }
            assert!(
                match_peers(&parse(&wrong), &expected).is_err(),
                "fault{fault}"
            );
        }
    }
}

// ---- WP-G: confined one-shot enrollment role (plan P55 WP7) --------------
//
// `vprouter-worker-enroll` is forked and `execveat`ed once per Enroll request
// by the launch guard. It is the ONLY process in the runtime that ever reads an
// auth key, and it holds no other secret. The key never appears in argv, in the
// environment, in a path it resolves, or in any diagnostic: it arrives as an
// already-open protected descriptor and leaves as `{"AuthKey":...}` on one
// pinned LocalAPI connection. What comes back out is public only.
use std::os::fd::{AsFd, BorrowedFd};
use vprouter_core::control_message::TrustedUid;
use zeroize::Zeroizing;

/// Fixed inherited-descriptor contract. The guard installs exactly these three
/// and closes everything else, so this role cannot be handed a second secret,
/// a writable log, or a second socket to leak to.
const KEY_FD: i32 = 0;
const REPORT_FD: i32 = 1;
const LOCALAPI_FD: i32 = 2;
/// Largest key this role will accept, mirroring the control protocol bound that
/// the guard already enforced on the descriptor it passed.
const MAX_AUTH_KEY: usize = vprouter_core::control_message::MAX_AUTH_KEY_BYTES as usize;
/// One datagram carries the whole public report or the role fails.
pub const MAX_ENROLLMENT_REPORT_BYTES: usize = LIMIT;
/// Bound on the reported roster: an unbounded tailnet must not size the
/// guard's persisted document.
pub const MAX_ENROLLMENT_ROSTER: usize = 256;
/// Whole-attempt budget against CLOCK_BOOTTIME. The guard applies its own,
/// shorter-or-equal deadline and kills the role; this is the inner bound.
pub const ENROLLMENT_SECONDS: f64 = 90.;
const ENROLLMENT_POLL: std::time::Duration = std::time::Duration::from_millis(250);
/// Preferences sent with the key. These are exactly the values `initialize`
/// asserts afterwards (NetfilterMode 0, NoSNAT, RunSSH false): the daemon must
/// never come up owning netfilter rules or an SSH server, not even briefly
/// between `start` and the first `initialize`.
const START_PREFERENCES: &str = concat!(
    r#","UpdatePrefs":{"WantRunning":true,"LoggedOut":false,"RouteAll":false,"#,
    r#""CorpDNS":false,"AdvertiseRoutes":[],"NetfilterMode":0,"NoSNAT":true,"#,
    r#""NoStatefulFiltering":true,"RunSSH":false,"ExitNodeID":"","ExitNodeIP":""}}"#
);

/// Everything one enrollment yields, and nothing else. No key, auth URL,
/// preference blob, control-plane token or daemon state crosses this boundary:
/// the guard binds and persists exactly these fields.
#[derive(Clone, serde::Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicEnrollment {
    pub version: u32,
    pub node_id: String,
    pub ips: Vec<IpAddr>,
    pub peers: Vec<crate::operation::EnrolledPeer>,
}

/// Refuse any descriptor the contract does not name. `read_dir` itself holds
/// one directory handle, which is the single permitted extra.
fn inherited_descriptors() -> Result<()> {
    let mut seen = Vec::new();
    for entry in std::fs::read_dir("/proc/self/fd").map_err(|_| Error::Structural)? {
        let name = entry.map_err(|_| Error::Structural)?.file_name();
        let raw: i32 = name
            .to_str()
            .and_then(|n| n.parse().ok())
            .ok_or(Error::Structural)?;
        seen.push(raw);
    }
    let contract = [KEY_FD, REPORT_FD, LOCALAPI_FD];
    if !contract.iter().all(|fd| seen.contains(fd))
        || seen.iter().filter(|fd| !contract.contains(fd)).count() != 1
    {
        return Err(Error::Structural);
    }
    Ok(())
}

/// Read the whole protected key descriptor, having first re-verified it without
/// reading a byte. Ingress is marked BEFORE the first byte, so this process can
/// never claim a pristine secret boundary again; the buffer zeroizes on drop.
pub(crate) fn read_auth_key(key: BorrowedFd<'_>, uid: TrustedUid) -> Result<Zeroizing<Vec<u8>>> {
    vprouter_core::control_message::verify_auth_key(key, uid).map_err(|_| Error::Storage)?;
    let size = usize::try_from(rustix::fs::fstat(key).map_err(|_| Error::Storage)?.st_size)
        .map_err(|_| Error::Oversized)?;
    if size == 0 || size > MAX_AUTH_KEY {
        return Err(Error::Oversized);
    }
    vprouter_core::secret_boundary::mark_ingress();
    let mut bytes = Zeroizing::new(vec![0u8; size]);
    let mut done = 0;
    while done < size {
        let read =
            rustix::io::pread(key, &mut bytes[done..], done as u64).map_err(|_| Error::Storage)?;
        if read == 0 {
            return Err(Error::Storage);
        }
        done += read;
    }
    // A file that grew past the verified size is not the file that was checked.
    let mut tail = [0u8; 1];
    if rustix::io::pread(key, &mut tail[..], size as u64).map_err(|_| Error::Storage)? != 0 {
        return Err(Error::Storage);
    }
    Ok(bytes)
}

/// Build the `start` body around the key without ever copying it into a
/// non-zeroizing buffer. A key is an opaque bearer credential: only printable
/// ASCII that needs no JSON escaping is accepted, so no escaping routine ever
/// sees the secret and no partially escaped copy can exist.
pub(crate) fn start_body(key: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let key = std::str::from_utf8(key)
        .map_err(|_| Error::InvalidConfiguration)?
        .trim_matches(|c: char| c.is_ascii_whitespace());
    if key.is_empty()
        || key.len() > MAX_AUTH_KEY
        || key
            .bytes()
            .any(|b| !(0x21..=0x7e).contains(&b) || b == b'"' || b == b'\\')
    {
        return Err(Error::InvalidConfiguration);
    }
    let mut body = Zeroizing::new(Vec::with_capacity(key.len() + START_PREFERENCES.len() + 16));
    body.extend_from_slice(br#"{"AuthKey":""#);
    body.extend_from_slice(key.as_bytes());
    body.push(b'"');
    body.extend_from_slice(START_PREFERENCES.as_bytes());
    Ok(body)
}

async fn enroll_request(
    http: &mut client::Http,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<Vec<u8>> {
    if http.is_closed() {
        // The guard hands over ONE connected socket on purpose: this role owns
        // no socket path and must never be able to open a second connection.
        return Err(Error::Transport);
    }
    tokio::time::timeout(
        client::ATTEMPT,
        http.request(method, path, "local-tailscaled.sock", body, LIMIT),
    )
    .await
    .map_err(|_| Error::Deadline)?
    .map(|reply| reply.body)
}

/// The whole LocalAPI conversation. Separated from descriptor custody so it is
/// exercised against the synthetic LocalAPI with a synthetic key.
pub(crate) async fn enroll_exchange(
    http: &mut client::Http,
    body: &[u8],
    deadline: f64,
) -> Result<PublicEnrollment> {
    // A key is offered only to a daemon that still has NO identity at all.
    // An already-enrolled daemon must be preserved, never re-keyed.
    let status = enroll_request(http, "GET", "/localapi/v0/status?peers=false", b"").await?;
    let prefs = enroll_request(http, "GET", "/localapi/v0/prefs", b"").await?;
    require_unenrolled(&status, &prefs)?;
    enroll_request(http, "POST", "/localapi/v0/start", body).await?;
    let status = loop {
        if vprouter_core::health::boot_seconds() > deadline {
            return Err(Error::Deadline);
        }
        let bytes = enroll_request(http, "GET", "/localapi/v0/status?peers=true", b"").await?;
        // A half-built Self object encodes null IP arrays, which the Ready
        // decoder refuses. That is "not yet", not a protocol fault.
        match parse_status(&bytes) {
            Ok(status)
                if status.backend_state == "Running"
                    && status
                        .self_node
                        .as_ref()
                        .is_some_and(|node| !node.id.is_empty() && !node.ips.is_empty()) =>
            {
                break status;
            }
            Ok(_) | Err(Error::Malformed) => {}
            Err(e) => return Err(e),
        }
        tokio::time::sleep(ENROLLMENT_POLL).await;
    };
    let prefs = parse_prefs(&enroll_request(http, "GET", "/localapi/v0/prefs", b"").await?)?;
    if !prefs.safe() || !prefs.advertise_routes.is_empty() {
        return Err(Error::Preferences);
    }
    let node = status.self_node.as_ref().ok_or(Error::Identity)?;
    if !status.version_pinned() || !node.online || !same(&node.ips, &status.ips) {
        return Err(Error::Identity);
    }
    let peers: Vec<_> = status.peers.as_ref().map_or_else(Vec::new, |peers| {
        peers
            .values()
            .map(|peer| crate::operation::EnrolledPeer {
                node_id: peer.id.clone(),
                ips: peer.ips.clone(),
                expired: peer.expired,
                in_network_map: peer.in_network_map,
            })
            .collect()
    });
    if peers.len() > MAX_ENROLLMENT_ROSTER {
        return Err(Error::Oversized);
    }
    let identity = Identity {
        node_id: node.id.clone(),
        ips: status.ips.clone(),
        routes: vec!["0.0.0.0/0".into(), "::/0".into()],
    };
    identity.validate()?;
    Ok(PublicEnrollment {
        version: 1,
        node_id: identity.node_id,
        ips: identity.ips,
        peers,
    })
}

/// Adopt the inherited LocalAPI connection. Connecting is the guard's job and
/// is not secret ingress; this role only ever borrows the finished socket.
fn localapi_stream() -> Result<std::os::unix::net::UnixStream> {
    let inherited = std::io::stderr();
    let fd = inherited.as_fd();
    if rustix::net::sockopt::socket_domain(fd).map_err(|_| Error::Structural)?
        != rustix::net::AddressFamily::UNIX
        || rustix::net::sockopt::socket_type(fd).map_err(|_| Error::Structural)?
            != rustix::net::SocketType::STREAM
    {
        return Err(Error::Structural);
    }
    // ENOTCONN here means the guard handed over an unconnected socket.
    rustix::net::getpeername(fd).map_err(|_| Error::Structural)?;
    let owned = rustix::io::fcntl_dupfd_cloexec(fd, 0).map_err(|_| Error::Structural)?;
    // `UnixStream::set_nonblocking` reaches the kernel through `ioctl(FIONBIO)`,
    // and the role's seccomp profile admits no `ioctl` at all (only the pinned
    // daemon gets one), so the flag is set with the `fcntl` the profile allows.
    let flags = rustix::fs::fcntl_getfl(&owned).map_err(|_| Error::Transport)?;
    rustix::fs::fcntl_setfl(&owned, flags | rustix::fs::OFlags::NONBLOCK)
        .map_err(|_| Error::Transport)?;
    // Returned as a std socket: `tokio::net::UnixStream::from_std` registers with
    // the reactor and panics outside a runtime context, so the conversion belongs
    // inside `block_on`, not here.
    Ok(std::os::unix::net::UnixStream::from(owned))
}

/// Emit the public report as exactly one datagram. A SEQPACKET socket makes a
/// truncated or concatenated report impossible for the guard to mistake for a
/// whole one.
fn send_report(report: &PublicEnrollment) -> Result<()> {
    let bytes = serde_json::to_vec(report).map_err(|_| Error::Malformed)?;
    if bytes.is_empty() || bytes.len() > MAX_ENROLLMENT_REPORT_BYTES {
        return Err(Error::Oversized);
    }
    let channel = std::io::stdout();
    let fd = channel.as_fd();
    if rustix::net::sockopt::socket_type(fd).map_err(|_| Error::Structural)?
        != rustix::net::SocketType::SEQPACKET
    {
        return Err(Error::Structural);
    }
    if rustix::net::send(fd, &bytes, rustix::net::SendFlags::NOSIGNAL)
        .map_err(|_| Error::Transport)?
        != bytes.len()
    {
        return Err(Error::Transport);
    }
    Ok(())
}

/// One-shot entry point of `vprouter-worker-enroll`. Fixed argv, empty
/// environment, three descriptors, no output channel but the report.
pub fn enroll() -> Result<()> {
    if std::env::args_os().len() != 1 || std::env::vars_os().next().is_some() {
        return Err(Error::Structural);
    }
    inherited_descriptors()?;
    let deadline = vprouter_core::control_message::deadline(ENROLLMENT_SECONDS);
    let body = {
        let key = read_auth_key(std::io::stdin().as_fd(), TrustedUid::ROOT)?;
        start_body(&key)?
    };
    let stream = localapi_stream()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|_| Error::Transport)?;
    let report = runtime.block_on(async move {
        // Reactor registration: only valid inside the runtime context.
        let stream = tokio::net::UnixStream::from_std(stream).map_err(|_| Error::Transport)?;
        let mut http = client::Http::connect(stream).await?;
        let report = enroll_exchange(&mut http, &body, deadline).await;
        drop(body);
        report
    })?;
    send_report(&report)
}

#[cfg(test)]
mod enrollment_tests {
    use super::*;
    /// Local copies of the shared LocalAPI fixtures. `tests.rs` is not part of
    /// the `localapi_lab` target, which compiles this module as well, so these
    /// cannot be reached by any path that is correct in both builds.
    mod fixtures {
        use tokio::io::{AsyncRead, AsyncReadExt};
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        pub fn temp() -> std::path::PathBuf {
            use std::os::unix::fs::PermissionsExt;
            let path = std::env::temp_dir().join(format!(
                "vprouter-enroll-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            std::fs::create_dir(&path).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
            path
        }
        pub async fn read_request<S: AsyncRead + Unpin>(
            stream: &mut S,
        ) -> (String, String, Vec<u8>) {
            let mut head = Vec::new();
            let mut byte = [0];
            while !head.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).await.unwrap();
                head.push(byte[0]);
                assert!(head.len() < 8192);
            }
            let head = String::from_utf8(head).unwrap();
            let mut first = head.lines().next().unwrap().split_whitespace();
            let method = first.next().unwrap().into();
            let path = first.next().unwrap().into();
            let length = head
                .lines()
                .find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .map(|value| value.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            let mut body = vec![0; length];
            stream.read_exact(&mut body).await.unwrap();
            (method, path, body)
        }
        pub fn json_response(value: serde_json::Value) -> Vec<u8> {
            let body = serde_json::to_vec(&value).unwrap();
            let mut result = format!(
                "HTTP/1.1 200 test\r\nContent-Length: {}\r\nContent-Type: application/json\r\n\r\n",
                body.len()
            )
            .into_bytes();
            result.extend_from_slice(&body);
            result
        }
        pub fn status() -> serde_json::Value {
            serde_json::json!({"Version":"1.102.5-1-t5fb2a81b0","BackendState":"Running",
                "TailscaleIPs":["100.64.0.7"],
                "Self":{"ID":"n123","Online":true,"ExitNodeOption":false,
                        "TailscaleIPs":["100.64.0.7"]},
                "AuthURL":"SYNTHETIC_SECRET_NOT_TO_LOG"})
        }
        pub fn prefs(routes: serde_json::Value) -> serde_json::Value {
            serde_json::json!({"WantRunning":true,"LoggedOut":false,"RouteAll":false,
                "CorpDNS":false,"AdvertiseRoutes":routes,"NetfilterMode":0,"ExitNodeID":"",
                "ExitNodeIP":"","NoStatefulFiltering":true,"RunSSH":false,"NoSNAT":true})
        }
    }
    use tokio::io::AsyncWriteExt;

    /// Synthetic throughout. No real auth key exists in this tree, in a fixture
    /// or in any test process: this literal is the only "key" these tests know.
    const KEY: &str = "tskey-auth-kSYNTHETICnotArealKEY-0123456789abcdef";

    fn uid() -> TrustedUid {
        TrustedUid::current_process_for_tests()
    }
    fn key_file(bytes: &[u8], mode: u32) -> (std::path::PathBuf, std::fs::File) {
        use std::os::unix::fs::PermissionsExt;
        let dir = fixtures::temp();
        let path = dir.join("auth.key");
        std::fs::write(&path, bytes).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        (dir, file)
    }
    fn unenrolled_status() -> serde_json::Value {
        serde_json::json!({"Version":"1.102.5","BackendState":"NeedsLogin",
            "TailscaleIPs":null,"Self":null})
    }
    fn unenrolled_prefs() -> serde_json::Value {
        serde_json::json!({"WantRunning":false,"LoggedOut":true,"RouteAll":false,
            "CorpDNS":false,"AdvertiseRoutes":null,"NetfilterMode":0,"ExitNodeID":"",
            "ExitNodeIP":"","NoStatefulFiltering":true,"RunSSH":false,"NoSNAT":true})
    }
    fn running_status(peers: usize) -> serde_json::Value {
        let mut status = fixtures::status();
        let roster: serde_json::Map<_, _> = (0..peers)
            .map(|n| {
                (
                    format!("synthetic-public-key-{n}"),
                    serde_json::json!({"ID":format!("peer-{n}"),"Expired":null,
                        "InNetworkMap":true,"Online":false,
                        "TailscaleIPs":[format!("100.64.1.{}", n % 200 + 1)]}),
                )
            })
            .collect();
        status["Peer"] = serde_json::Value::Object(roster);
        status
    }
    /// Drive one pre-connected LocalAPI socket exactly as the guard's inherited
    /// descriptor behaves: a single connection serving every request in order.
    fn synthetic_localapi(
        mut server: tokio::net::UnixStream,
        replies: Vec<Vec<u8>>,
    ) -> tokio::task::JoinHandle<Vec<(String, String, Vec<u8>)>> {
        tokio::spawn(async move {
            let mut seen = Vec::new();
            for reply in replies {
                seen.push(fixtures::read_request(&mut server).await);
                server.write_all(&reply).await.unwrap();
            }
            seen
        })
    }

    #[test]
    fn protected_key_descriptor_is_accepted_only_in_its_exact_verified_shape() {
        for (bytes, mode, accepted) in [
            (KEY.as_bytes().to_vec(), 0o600, true),
            (KEY.as_bytes().to_vec(), 0o400, true),
            (KEY.as_bytes().to_vec(), 0o644, false),
            (KEY.as_bytes().to_vec(), 0o666, false),
            (KEY.as_bytes().to_vec(), 0o700, false),
            (Vec::new(), 0o600, false),
            (vec![b'k'; MAX_AUTH_KEY], 0o600, true),
            (vec![b'k'; MAX_AUTH_KEY + 1], 0o600, false),
        ] {
            let (dir, file) = key_file(&bytes, mode);
            let read = read_auth_key(file.as_fd(), uid());
            assert_eq!(read.is_ok(), accepted, "mode={mode:o} len={}", bytes.len());
            if accepted {
                assert_eq!(&read.unwrap()[..], &bytes[..]);
            }
            std::fs::remove_dir_all(dir).unwrap();
        }
        // A directory, and a file with a second link a third party could still
        // rewrite, are both refused without reading a byte.
        let dir = fixtures::temp();
        let handle = std::fs::File::open(&dir).unwrap();
        assert!(read_auth_key(handle.as_fd(), uid()).is_err());
        let path = dir.join("auth.key");
        std::fs::write(&path, KEY).unwrap();
        std::fs::hard_link(&path, dir.join("second")).unwrap();
        let handle = std::fs::File::open(&path).unwrap();
        assert!(read_auth_key(handle.as_fd(), uid()).is_err());
        // Another uid's file is not this guard's protected key.
        let (other, file) = key_file(KEY.as_bytes(), 0o600);
        assert!(
            read_auth_key(file.as_fd(), TrustedUid::ROOT).is_err() || uid() == TrustedUid::ROOT
        );
        std::fs::remove_dir_all(other).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn start_request_carries_the_key_and_exactly_the_initialize_preferences() {
        let body = start_body(format!(" \t{KEY}\n").as_bytes()).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["AuthKey"], serde_json::json!(KEY));
        // localapi.rs:384-388 asserts these afterwards; the daemon must never
        // own netfilter rules, SNAT or an SSH server, not even transiently.
        let prefs: Prefs =
            json::decode(&serde_json::to_vec(&value["UpdatePrefs"]).unwrap()).unwrap();
        assert_eq!(prefs.netfilter_mode, 0);
        assert!(prefs.safe() && prefs.advertise_routes.is_empty());
        for refused in [
            "",
            "   ",
            "has space",
            "has\"quote",
            "has\\backslash",
            "nonascii\u{e9}",
            "control\u{7f}",
        ] {
            assert!(start_body(refused.as_bytes()).is_err(), "{refused:?}");
        }
        assert!(start_body(&vec![b'k'; MAX_AUTH_KEY + 1]).is_err());
        assert!(start_body(&[0xff, 0xfe]).is_err());
    }

    #[tokio::test]
    async fn synthetic_enrollment_round_trip_reports_only_public_identity() {
        let (client, server) = tokio::net::UnixStream::pair().unwrap();
        let script = synthetic_localapi(
            server,
            vec![
                fixtures::json_response(unenrolled_status()),
                fixtures::json_response(unenrolled_prefs()),
                fixtures::json_response(serde_json::json!({})),
                fixtures::json_response(running_status(1)),
                fixtures::json_response(fixtures::prefs(serde_json::json!([]))),
            ],
        );
        let mut http = client::Http::connect(client).await.unwrap();
        let body = start_body(KEY.as_bytes()).unwrap();
        let report = enroll_exchange(
            &mut http,
            &body,
            vprouter_core::control_message::deadline(30.),
        )
        .await
        .unwrap();
        let seen = script.await.unwrap();
        assert_eq!(
            seen.iter()
                .map(|r| (r.0.as_str(), r.1.as_str()))
                .collect::<Vec<_>>(),
            [
                ("GET", "/localapi/v0/status?peers=false"),
                ("GET", "/localapi/v0/prefs"),
                ("POST", "/localapi/v0/start"),
                ("GET", "/localapi/v0/status?peers=true"),
                ("GET", "/localapi/v0/prefs"),
            ]
        );
        // Exactly ONE request ever carries the key, and it is the start call.
        let carrying: Vec<_> = seen
            .iter()
            .filter(|r| String::from_utf8_lossy(&r.2).contains(KEY))
            .map(|r| r.1.as_str())
            .collect();
        assert_eq!(carrying, ["/localapi/v0/start"]);
        assert_eq!(report.version, 1);
        assert_eq!(report.node_id, "n123");
        assert_eq!(report.ips, ["100.64.0.7".parse::<IpAddr>().unwrap()]);
        assert_eq!(report.peers.len(), 1);
        assert_eq!(report.peers[0].node_id, "peer-0");
        // Nothing secret-adjacent survives into the guard's document: not the
        // key, not the daemon's AuthURL, not a preference blob.
        let encoded = serde_json::to_string(&report).unwrap();
        assert!(!encoded.contains(KEY));
        assert!(!encoded.contains("SYNTHETIC_SECRET_NOT_TO_LOG"));
        assert!(!encoded.contains("AuthKey") && !encoded.contains("UpdatePrefs"));
    }

    #[tokio::test]
    async fn an_already_identified_daemon_never_receives_the_key() {
        let (client, server) = tokio::net::UnixStream::pair().unwrap();
        let script = synthetic_localapi(
            server,
            vec![
                fixtures::json_response(fixtures::status()),
                fixtures::json_response(fixtures::prefs(serde_json::json!([]))),
            ],
        );
        let mut http = client::Http::connect(client).await.unwrap();
        let body = start_body(KEY.as_bytes()).unwrap();
        assert!(matches!(
            enroll_exchange(
                &mut http,
                &body,
                vprouter_core::control_message::deadline(30.)
            )
            .await,
            Err(Error::Identity)
        ));
        let seen = script.await.unwrap();
        assert!(
            seen.iter()
                .all(|r| !String::from_utf8_lossy(&r.2).contains(KEY))
        );
        assert!(seen.iter().all(|r| r.0 == "GET"));
    }

    #[tokio::test]
    async fn an_unbounded_roster_and_an_unusable_identity_both_refuse() {
        for (status, expected) in [
            (running_status(MAX_ENROLLMENT_ROSTER + 1), Error::Oversized),
            (
                {
                    let mut wrong = running_status(0);
                    wrong["TailscaleIPs"] = serde_json::json!(["10.0.0.1"]);
                    wrong["Self"]["TailscaleIPs"] = serde_json::json!(["10.0.0.1"]);
                    wrong
                },
                Error::InvalidConfiguration,
            ),
            (
                {
                    let mut wrong = running_status(0);
                    wrong["Version"] = "unreviewed-version".into();
                    wrong
                },
                Error::Identity,
            ),
        ] {
            let (client, server) = tokio::net::UnixStream::pair().unwrap();
            let script = synthetic_localapi(
                server,
                vec![
                    fixtures::json_response(unenrolled_status()),
                    fixtures::json_response(unenrolled_prefs()),
                    fixtures::json_response(serde_json::json!({})),
                    fixtures::json_response(status),
                    fixtures::json_response(fixtures::prefs(serde_json::json!([]))),
                ],
            );
            let mut http = client::Http::connect(client).await.unwrap();
            let body = start_body(KEY.as_bytes()).unwrap();
            assert_eq!(
                enroll_exchange(
                    &mut http,
                    &body,
                    vprouter_core::control_message::deadline(30.)
                )
                .await
                .err(),
                Some(expected)
            );
            script.abort();
        }
    }

    #[tokio::test]
    async fn an_advertising_or_unsafe_daemon_refuses_after_start() {
        for routes in [
            serde_json::json!(["0.0.0.0/0", "::/0"]),
            serde_json::json!(["192.168.0.0/24"]),
        ] {
            let (client, server) = tokio::net::UnixStream::pair().unwrap();
            let script = synthetic_localapi(
                server,
                vec![
                    fixtures::json_response(unenrolled_status()),
                    fixtures::json_response(unenrolled_prefs()),
                    fixtures::json_response(serde_json::json!({})),
                    fixtures::json_response(running_status(0)),
                    fixtures::json_response(fixtures::prefs(routes)),
                ],
            );
            let mut http = client::Http::connect(client).await.unwrap();
            let body = start_body(KEY.as_bytes()).unwrap();
            assert_eq!(
                enroll_exchange(
                    &mut http,
                    &body,
                    vprouter_core::control_message::deadline(30.)
                )
                .await
                .err(),
                Some(Error::Preferences)
            );
            script.abort();
        }
    }

    #[tokio::test]
    async fn a_closed_pinned_connection_is_never_replaced_by_a_second_one() {
        let (client, server) = tokio::net::UnixStream::pair().unwrap();
        drop(server);
        let mut http = client::Http::connect(client).await.unwrap();
        let body = start_body(KEY.as_bytes()).unwrap();
        assert!(
            enroll_exchange(
                &mut http,
                &body,
                vprouter_core::control_message::deadline(30.)
            )
            .await
            .is_err()
        );
    }

    #[test]
    fn the_public_report_decodes_back_without_admitting_any_extra_field() {
        let report = PublicEnrollment {
            version: 1,
            node_id: "n123".into(),
            ips: vec!["100.64.0.7".parse().unwrap()],
            peers: Vec::new(),
        };
        let bytes = serde_json::to_vec(&report).unwrap();
        assert!(bytes.len() <= MAX_ENROLLMENT_REPORT_BYTES);
        let decoded: PublicEnrollment = json::decode(&bytes).unwrap();
        assert_eq!(decoded.node_id, report.node_id);
        let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        value["AuthKey"] = KEY.into();
        assert!(json::decode::<PublicEnrollment>(&serde_json::to_vec(&value).unwrap()).is_err());
    }
}
