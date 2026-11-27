//! The only Docker write verbs: create, start, stop, remove. Nothing here can
//! exec, attach, update, copy, commit, build, prune or stream, and no caller
//! supplies a free-form map, body, header, path or query parameter.
//!
//! Every request body is produced by one closed typed struct, so the creator
//! and `vprouter-launch`'s evidence verifier cannot drift. Request bytes are
//! built once (`WriteRequest::request`) and shared by both transports: the
//! async client below and the no-fork `fixed` writer used by the confined
//! lifecycle child. Reading any reply taints the secret boundary, exactly as
//! the GET client does, so a parent that must stay `pristine()` cannot call
//! these at all.
pub mod fixed;

use super::{API, InputString, id, managed_json, name, scoped_value, transport};
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, time::Duration};

/// Label keys. `role` is fixed; the other three bind the lifecycle identity
/// that `evidence::container` re-reads from Docker after creation.
pub const LABEL_DEPLOYMENT: &str = "io.vprouter.deployment";
pub const LABEL_EXIT: &str = "io.vprouter.exit";
pub const LABEL_GENERATION: &str = "io.vprouter.generation";
pub const LABEL_ROLE: &str = "io.vprouter.role";
pub const ROLE_GATEWAY: &str = "gateway";
/// The one label key a lab build may add (`GatewayCreate::with_test_label`).
#[cfg(any(test, feature = "lab"))]
pub const TEST_LABEL: &str = "vprouter.test";
/// The image's reviewed PID 1. It is also `spec::WORKER`, the one path
/// `programs::Role::GatewayInit` and `StagingEvidence::worker_path` admit.
pub const ENTRYPOINT: &str = "/usr/local/bin/vprouter-worker";
/// DATA forwarding is a per-container namespace sysctl. The shared host
/// `net.ipv4.ip_forward` is never written by this crate.
pub const FORWARD_SYSCTL: &str = "net.ipv4.ip_forward";
const TUN_PATH: &str = "/dev/net/tun";
/// Create may not run against a stale or renamed image, so the maximum stop
/// grace is bounded here rather than taken from a caller-supplied duration.
pub const MAX_STOP_SECONDS: u8 = 30;

/// A complete 64-hex Docker container ID. Names, short IDs and `sha256:`
/// prefixes are refused, so no endpoint can be reached through a lookup alias.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContainerId(String);
impl ContainerId {
    pub fn parse(value: &str) -> Result<Self> {
        if !id(value) {
            return Err(Error::InvalidInventory);
        }
        Ok(Self(value.to_owned()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
/// `?name=` is the only query value this module interpolates, so it is a
/// validated Docker name, never arbitrary caller text.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContainerName(String);
impl ContainerName {
    pub fn parse(value: &str) -> Result<Self> {
        if !name(value) || value.len() > 64 {
            return Err(Error::InvalidInventory);
        }
        Ok(Self(value.to_owned()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
/// `sha256:<64 hex>`. A tag, a repository reference or a short ID is refused:
/// create must name content, not a mutable pointer to it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImageId(String);
impl ImageId {
    pub fn parse(value: &str) -> Result<Self> {
        if !value.strip_prefix("sha256:").is_some_and(id) {
            return Err(Error::InvalidInventory);
        }
        Ok(Self(value.to_owned()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
/// A label value in the same closed charset the observational projection
/// accepts (`docker::scoped_value`), so a created label can always be read back.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LabelValue(String);
impl LabelValue {
    pub fn parse(value: &str) -> Result<Self> {
        if !scoped_value(value) {
            return Err(Error::InvalidInventory);
        }
        Ok(Self(value.to_owned()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
/// The only device decision a caller may express. There is no path, major,
/// minor or permission parameter: `TunOnly` is exactly one fixed entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TunDevice {
    Absent,
    TunOnly,
}

/// Closed create request. Private fields, one validating constructor, no map,
/// no optional extras and no caller-supplied strings except the validated IDs,
/// names and label values above.
#[derive(Clone, Debug)]
pub struct GatewayCreate {
    name: ContainerName,
    image: ImageId,
    deployment: LabelValue,
    exit: LabelValue,
    generation: u64,
    tun: TunDevice,
    /// Host policy for privileged tests on a shared daemon requires every
    /// container to carry `vprouter.test=<nonce>`. Only a test build of this
    /// crate, or a dependent's lab build through the `lab` feature (which only
    /// `vprouter-launch`'s dev-dependency enables), can add it. The key is
    /// fixed and the value is a validated `LabelValue`, so even a lab build
    /// has no free-form label; without the feature the field does not exist.
    #[cfg(any(test, feature = "lab"))]
    test_label: Option<LabelValue>,
}
impl GatewayCreate {
    pub fn new(
        name: ContainerName,
        image: ImageId,
        deployment: LabelValue,
        exit: LabelValue,
        generation: u64,
        tun: TunDevice,
    ) -> Result<Self> {
        // Generation 0 is never a live allocation (`AllocationRecord::validate`).
        if generation == 0 {
            return Err(Error::InvalidInventory);
        }
        Ok(Self {
            name,
            image,
            deployment,
            exit,
            generation,
            tun,
            #[cfg(any(test, feature = "lab"))]
            test_label: None,
        })
    }
    /// Lab only: label this container `vprouter.test=<nonce>` so a shared
    /// host daemon's test containers can be found and removed by label + ID.
    #[cfg(any(test, feature = "lab"))]
    pub fn with_test_label(mut self, nonce: LabelValue) -> Self {
        self.test_label = Some(nonce);
        self
    }
    pub fn name(&self) -> &ContainerName {
        &self.name
    }
    pub fn image(&self) -> &ImageId {
        &self.image
    }
    pub fn tun(&self) -> TunDevice {
        self.tun
    }
    /// Canonical request body. Field-for-field the shape
    /// `vprouter_launch::evidence::container` re-verifies from Docker.
    pub fn body(&self) -> Result<Vec<u8>> {
        #[cfg_attr(not(any(test, feature = "lab")), allow(unused_mut))]
        let mut labels = BTreeMap::from([
            (LABEL_DEPLOYMENT, self.deployment.as_str().to_owned()),
            (LABEL_EXIT, self.exit.as_str().to_owned()),
            (LABEL_GENERATION, self.generation.to_string()),
            (LABEL_ROLE, ROLE_GATEWAY.to_owned()),
        ]);
        #[cfg(any(test, feature = "lab"))]
        if let Some(nonce) = &self.test_label {
            labels.insert(TEST_LABEL, nonce.as_str().to_owned());
        }
        let wire = Create {
            image: self.image.as_str(),
            entrypoint: [ENTRYPOINT],
            cmd: [],
            env: [],
            user: "",
            working_dir: "",
            labels,
            tty: false,
            open_stdin: false,
            stdin_once: false,
            attach_stdin: false,
            attach_stdout: false,
            attach_stderr: false,
            network_disabled: false,
            host_config: CreateHost {
                network_mode: "none",
                privileged: false,
                readonly_rootfs: true,
                publish_all_ports: false,
                auto_remove: false,
                init: false,
                pid_mode: "",
                userns_mode: "",
                uts_mode: "",
                cgroupns_mode: "private",
                ipc_mode: "private",
                cgroup_parent: "",
                runtime: "runc",
                cap_add: [],
                cap_drop: ["ALL"],
                // The exact token `evidence::container` requires. Docker also
                // takes `no-new-privileges:true`, but reports it verbatim and
                // the verifier accepts only this spelling.
                security_opt: ["no-new-privileges"],
                binds: [],
                mounts: [],
                volumes_from: [],
                group_add: [],
                device_cgroup_rules: [],
                tmpfs: BTreeMap::new(),
                sysctls: BTreeMap::from([(FORWARD_SYSCTL, "1")]),
                devices: match self.tun {
                    TunDevice::Absent => Vec::new(),
                    TunDevice::TunOnly => vec![CreateDevice {
                        path_on_host: TUN_PATH,
                        path_in_container: TUN_PATH,
                        cgroup_permissions: "rwm",
                    }],
                },
                restart_policy: CreateRestart {
                    name: "no",
                    maximum_retry_count: 0,
                },
                log_config: CreateLog {
                    kind: "json-file",
                    config: BTreeMap::new(),
                },
            },
            networking_config: CreateNetworking {
                endpoints_config: BTreeMap::new(),
            },
        };
        let bytes = serde_json::to_vec(&wire).map_err(|_| Error::DockerProtocol)?;
        if bytes.len() > 8 * 1024 {
            return Err(Error::TooLarge);
        }
        Ok(bytes)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct Create<'a> {
    image: &'a str,
    entrypoint: [&'a str; 1],
    cmd: [&'a str; 0],
    env: [&'a str; 0],
    user: &'a str,
    working_dir: &'a str,
    labels: BTreeMap<&'a str, String>,
    tty: bool,
    open_stdin: bool,
    stdin_once: bool,
    attach_stdin: bool,
    attach_stdout: bool,
    attach_stderr: bool,
    network_disabled: bool,
    host_config: CreateHost<'a>,
    networking_config: CreateNetworking<'a>,
}
#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct CreateHost<'a> {
    network_mode: &'a str,
    privileged: bool,
    readonly_rootfs: bool,
    publish_all_ports: bool,
    auto_remove: bool,
    init: bool,
    pid_mode: &'a str,
    #[serde(rename = "UsernsMode")]
    userns_mode: &'a str,
    #[serde(rename = "UTSMode")]
    uts_mode: &'a str,
    cgroupns_mode: &'a str,
    ipc_mode: &'a str,
    cgroup_parent: &'a str,
    runtime: &'a str,
    cap_add: [&'a str; 0],
    cap_drop: [&'a str; 1],
    security_opt: [&'a str; 1],
    binds: [&'a str; 0],
    mounts: [&'a str; 0],
    volumes_from: [&'a str; 0],
    group_add: [&'a str; 0],
    device_cgroup_rules: [&'a str; 0],
    tmpfs: BTreeMap<&'a str, &'a str>,
    sysctls: BTreeMap<&'a str, &'a str>,
    devices: Vec<CreateDevice<'a>>,
    restart_policy: CreateRestart<'a>,
    log_config: CreateLog<'a>,
}
#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct CreateDevice<'a> {
    path_on_host: &'a str,
    path_in_container: &'a str,
    cgroup_permissions: &'a str,
}
#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct CreateRestart<'a> {
    name: &'a str,
    maximum_retry_count: u32,
}
#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct CreateLog<'a> {
    #[serde(rename = "Type")]
    kind: &'a str,
    config: BTreeMap<&'a str, &'a str>,
}
#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct CreateNetworking<'a> {
    endpoints_config: BTreeMap<&'a str, &'a str>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Created {
    id: InputString,
}

/// One of exactly four requests. The complete HTTP bytes are built here and
/// used unchanged by both transports.
pub struct WriteRequest {
    verb: Verb,
    method: &'static str,
    path: String,
    body: Option<Vec<u8>>,
    /// Seconds the engine itself waits before SIGKILL on a stop, zero for
    /// every other verb. The reply only arrives after that grace elapses, so
    /// it is part of this request's time budget rather than slack in the
    /// transport stage.
    grace: u8,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verb {
    Create,
    Start,
    Stop,
    Remove,
}
impl Verb {
    /// Recognized wire statuses. Start must also prove a fresh transition.
    fn accept(self) -> &'static [u16] {
        match self {
            Self::Create => &[201],
            Self::Start | Self::Stop => &[204, 304],
            Self::Remove => &[204],
        }
    }
}
#[derive(Debug, PartialEq, Eq)]
enum StartReply {
    Started,
    AlreadyRunning,
}
impl StartReply {
    fn decode(status: u16) -> Result<Self> {
        match status {
            204 => Ok(Self::Started),
            304 => Ok(Self::AlreadyRunning),
            _ => Err(Error::DockerHttpFailure),
        }
    }
}
impl WriteRequest {
    fn require_transition(&self, status: u16) -> Result<()> {
        if self.verb == Verb::Start && StartReply::decode(status)? == StartReply::AlreadyRunning {
            return Err(Error::DockerHttpFailure);
        }
        Ok(())
    }
    pub fn create(request: &GatewayCreate) -> Result<Self> {
        Ok(Self {
            verb: Verb::Create,
            method: "POST",
            path: format!("{API}/containers/create?name={}", request.name.as_str()),
            body: Some(request.body()?),
            grace: 0,
        })
    }
    pub fn start(container: &ContainerId) -> Self {
        Self {
            verb: Verb::Start,
            method: "POST",
            path: format!("{API}/containers/{}/start", container.as_str()),
            body: None,
            grace: 0,
        }
    }
    pub fn stop(container: &ContainerId, seconds: u8) -> Result<Self> {
        if seconds > MAX_STOP_SECONDS {
            return Err(Error::InvalidArguments);
        }
        Ok(Self {
            verb: Verb::Stop,
            method: "POST",
            path: format!("{API}/containers/{}/stop?t={seconds}", container.as_str()),
            body: None,
            grace: seconds,
        })
    }
    /// Volumes are never removed (`v=0`) and a running container is never
    /// torn down implicitly (`force=0`): stop must have succeeded first.
    pub fn remove(container: &ContainerId) -> Self {
        Self {
            verb: Verb::Remove,
            method: "DELETE",
            path: format!("{API}/containers/{}?v=0&force=0", container.as_str()),
            body: None,
            grace: 0,
        }
    }
    pub fn verb(&self) -> Verb {
        self.verb
    }
    pub fn accept(&self) -> &'static [u16] {
        self.verb.accept()
    }
    /// Per-stage budget for this request. A stop reply is withheld until the
    /// engine's own grace period has elapsed, so `t=30` with a 3s stage is a
    /// guaranteed timeout unless the grace is added here. Callers in the
    /// confined child derive their deadline from the same function.
    pub fn budget(&self, stage: Duration) -> Duration {
        stage.saturating_add(Duration::from_secs(self.grace.into()))
    }
    /// Complete request bytes. The path is built from static syntax plus
    /// validated IDs/names only; no response data is ever interpolated.
    pub fn request(&self) -> Result<Vec<u8>> {
        if self.path.len() > 256
            || !self.path.starts_with('/')
            || self.path.bytes().any(|b| b <= 32 || b >= 127)
        {
            return Err(Error::DockerProtocol);
        }
        let mut out = format!(
            "{} {} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            self.method,
            self.path,
            self.body.as_ref().map_or(0, Vec::len)
        )
        .into_bytes();
        if let Some(body) = &self.body {
            out.extend_from_slice(body);
        }
        Ok(out)
    }
    /// The create reply is the only write reply with a body. It is decoded
    /// through the wiping arena decoder and projected to one validated ID.
    pub fn created(bytes: &[u8]) -> Result<ContainerId> {
        let created: Created = managed_json::decode(bytes)?;
        ContainerId::parse(&created.id)
    }
}

impl super::DockerClient {
    /// POST /v1.45/containers/create?name=. Returns the new container ID only.
    pub async fn create_gateway(&self, request: &GatewayCreate) -> Result<ContainerId> {
        let bytes = self.write(&WriteRequest::create(request)?).await?;
        WriteRequest::created(&bytes)
    }
    /// POST …/start. Only 204 proves that the engine started a new init.
    pub async fn start(&self, container: &ContainerId) -> Result<()> {
        self.write(&WriteRequest::start(container)).await.map(drop)
    }
    /// POST …/stop?t=. 204 (stopped) and 304 (already stopped) are accepted.
    pub async fn stop(&self, container: &ContainerId, seconds: u8) -> Result<()> {
        self.write(&WriteRequest::stop(container, seconds)?)
            .await
            .map(drop)
    }
    /// DELETE …?v=0&force=0. Only a stopped container is removable.
    pub async fn remove(&self, container: &ContainerId) -> Result<()> {
        self.write(&WriteRequest::remove(container)).await.map(drop)
    }
    async fn write(&self, request: &WriteRequest) -> Result<Vec<u8>> {
        self.version().await?;
        // Two anchored stages inside plus connect; the outer bound stays the
        // same multiple of the per-stage budget for every verb.
        let stage = request.budget(self.stage);
        tokio::time::timeout(stage.saturating_mul(3), async {
            let (status, bytes) =
                transport::exchange(&self.socket, &request.request()?, stage, request.accept())
                    .await?;
            request.require_transition(status)?;
            Ok(bytes.to_vec())
        })
        .await
        .map_err(|_| Error::DockerTimeout)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> GatewayCreate {
        GatewayCreate::new(
            ContainerName::parse("vprouter-v2-gateway-primary").unwrap(),
            ImageId::parse(&format!("sha256:{}", "b".repeat(64))).unwrap(),
            LabelValue::parse("deployment-1").unwrap(),
            LabelValue::parse("primary").unwrap(),
            7,
            TunDevice::TunOnly,
        )
        .unwrap()
    }
    #[test]
    fn the_lab_label_has_a_fixed_key_and_is_absent_by_default() {
        let labels = |create: &GatewayCreate| {
            let body: serde_json::Value = serde_json::from_slice(&create.body().unwrap()).unwrap();
            body["Labels"].as_object().unwrap().clone()
        };
        let plain = labels(&request());
        assert_eq!(plain.len(), 4);
        assert!(!plain.contains_key(TEST_LABEL));
        let labelled = labels(&request().with_test_label(LabelValue::parse("n0nce").unwrap()));
        assert_eq!(labelled.len(), 5);
        assert_eq!(labelled[TEST_LABEL], "n0nce");
        // Every other label is untouched by the lab hook.
        for (key, value) in &plain {
            assert_eq!(&labelled[key], value);
        }
    }
    #[test]
    fn closed_identifiers_refuse_names_short_ids_and_foreign_charsets() {
        let hex = "a".repeat(64);
        assert_eq!(ContainerId::parse(&hex).unwrap().as_str(), hex);
        for bad in [
            "a".repeat(63),
            "a".repeat(65),
            "A".repeat(64),
            format!("sha256:{hex}"),
            "primary".into(),
            String::new(),
        ] {
            assert!(ContainerId::parse(&bad).is_err(), "{bad}");
        }
        assert!(ImageId::parse(&format!("sha256:{hex}")).is_ok());
        for bad in [hex.clone(), "sha256:short".into(), "alpine:latest".into()] {
            assert!(ImageId::parse(&bad).is_err(), "{bad}");
        }
        for bad in ["-leading", "with space", "name/slash", "", "a\n"] {
            assert!(ContainerName::parse(bad).is_err(), "{bad}");
        }
        assert!(ContainerName::parse(&"a".repeat(65)).is_err());
        assert!(LabelValue::parse(&"a".repeat(64)).is_err());
        assert!(LabelValue::parse("primary.exit-1_x").is_ok());
        assert!(LabelValue::parse("primary exit").is_err());
    }
    #[test]
    fn create_body_is_the_exact_shape_the_evidence_verifier_requires() {
        let body: serde_json::Value = serde_json::from_slice(&request().body().unwrap()).unwrap();
        assert_eq!(body["Image"], format!("sha256:{}", "b".repeat(64)));
        assert_eq!(body["Entrypoint"], serde_json::json!([ENTRYPOINT]));
        assert_eq!(body["Env"], serde_json::json!([]));
        assert_eq!(body["User"], "");
        assert_eq!(
            body["Labels"],
            serde_json::json!({
                "io.vprouter.deployment":"deployment-1","io.vprouter.exit":"primary",
                "io.vprouter.generation":"7","io.vprouter.role":"gateway"})
        );
        let h = &body["HostConfig"];
        assert_eq!(h["NetworkMode"], "none");
        assert_eq!(h["Privileged"], false);
        assert_eq!(h["ReadonlyRootfs"], true);
        assert_eq!(h["CapDrop"], serde_json::json!(["ALL"]));
        assert_eq!(h["CapAdd"], serde_json::json!([]));
        assert_eq!(h["SecurityOpt"], serde_json::json!(["no-new-privileges"]));
        assert_eq!(h["CgroupnsMode"], "private");
        assert_eq!(h["IpcMode"], "private");
        assert_eq!(h["PidMode"], "");
        assert_eq!(h["UsernsMode"], "");
        assert_eq!(h["UTSMode"], "");
        assert_eq!(h["CgroupParent"], "");
        assert_eq!(h["Runtime"], "runc");
        assert_eq!(h["Init"], false);
        assert_eq!(h["Sysctls"], serde_json::json!({"net.ipv4.ip_forward":"1"}));
        assert_eq!(
            h["RestartPolicy"],
            serde_json::json!({"Name":"no","MaximumRetryCount":0})
        );
        assert_eq!(
            h["LogConfig"],
            serde_json::json!({"Type":"json-file","Config":{}})
        );
        for key in [
            "Binds",
            "Mounts",
            "VolumesFrom",
            "GroupAdd",
            "DeviceCgroupRules",
        ] {
            assert_eq!(h[key], serde_json::json!([]), "{key}");
        }
        assert_eq!(h["Tmpfs"], serde_json::json!({}));
        assert_eq!(
            h["Devices"],
            serde_json::json!([{"PathOnHost":"/dev/net/tun","PathInContainer":"/dev/net/tun","CgroupPermissions":"rwm"}])
        );
        // No socket, no privileged helper, no port, no host path anywhere.
        let text = String::from_utf8(request().body().unwrap()).unwrap();
        assert!(!text.contains("docker.sock"), "{text}");
        assert!(!text.contains("CapAdd\":[\"")); // no capability is ever added
    }
    #[test]
    fn device_allowance_is_absent_unless_the_tun_variant_is_selected() {
        let plain = GatewayCreate::new(
            ContainerName::parse("gw").unwrap(),
            ImageId::parse(&format!("sha256:{}", "c".repeat(64))).unwrap(),
            LabelValue::parse("d").unwrap(),
            LabelValue::parse("primary").unwrap(),
            1,
            TunDevice::Absent,
        )
        .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&plain.body().unwrap()).unwrap();
        assert_eq!(body["HostConfig"]["Devices"], serde_json::json!([]));
        assert!(
            !String::from_utf8(plain.body().unwrap())
                .unwrap()
                .contains("tun")
        );
    }
    #[test]
    fn generation_zero_is_never_a_live_allocation() {
        assert!(
            GatewayCreate::new(
                ContainerName::parse("gw").unwrap(),
                ImageId::parse(&format!("sha256:{}", "c".repeat(64))).unwrap(),
                LabelValue::parse("d").unwrap(),
                LabelValue::parse("primary").unwrap(),
                0,
                TunDevice::Absent,
            )
            .is_err()
        );
    }
    #[test]
    fn exactly_four_endpoints_with_fixed_methods_queries_and_statuses() {
        let hex = "a".repeat(64);
        let container = ContainerId::parse(&hex).unwrap();
        let create = WriteRequest::create(&request()).unwrap();
        let bytes = create.request().unwrap();
        let head =
            String::from_utf8_lossy(&bytes[..bytes.iter().position(|b| *b == b'\r').unwrap()])
                .to_string();
        assert_eq!(
            head,
            "POST /v1.45/containers/create?name=vprouter-v2-gateway-primary HTTP/1.1"
        );
        assert!(
            String::from_utf8_lossy(&bytes)
                .contains("Content-Type: application/json\r\nContent-Length: ")
        );
        assert_eq!(create.accept(), &[201]);
        for (request, expected, accept) in [
            (
                WriteRequest::start(&container),
                format!("POST /v1.45/containers/{hex}/start HTTP/1.1"),
                [204, 304].as_slice(),
            ),
            (
                WriteRequest::stop(&container, 10).unwrap(),
                format!("POST /v1.45/containers/{hex}/stop?t=10 HTTP/1.1"),
                &[204, 304],
            ),
            (
                WriteRequest::remove(&container),
                format!("DELETE /v1.45/containers/{hex}?v=0&force=0 HTTP/1.1"),
                &[204],
            ),
        ] {
            let bytes = request.request().unwrap();
            let text = String::from_utf8(bytes).unwrap();
            assert!(text.starts_with(&expected), "{text}");
            assert!(text.ends_with("Content-Length: 0\r\n\r\n"), "{text}");
            assert_eq!(request.accept(), accept);
        }
        assert!(WriteRequest::stop(&container, MAX_STOP_SECONDS + 1).is_err());
    }
    #[test]
    fn create_reply_projects_only_a_complete_validated_id() {
        let hex = "d".repeat(64);
        let body = serde_json::json!({"Id":hex,"Warnings":["DO_NOT_PRINT_SECRET"]});
        assert_eq!(
            WriteRequest::created(&serde_json::to_vec(&body).unwrap())
                .unwrap()
                .as_str(),
            hex
        );
        for bad in [
            serde_json::json!({"Id":"short","Warnings":[]}),
            serde_json::json!({"Warnings":[]}),
            serde_json::json!({"Id":format!("sha256:{hex}")}),
        ] {
            assert!(WriteRequest::created(&serde_json::to_vec(&bad).unwrap()).is_err());
        }
    }

    /// Host-gated end-to-end exercise of all four write verbs against the
    /// shared daemon. Opt-in only: it needs `VPROUTER_HOST_DOCKER_IMAGE`
    /// (`sha256:<64hex>` of a locally built throwaway image whose entrypoint
    /// stays alive) and `VPROUTER_HOST_DOCKER_NONCE`. Every container it
    /// creates carries `vprouter.test=<nonce>` and `NetworkMode: none`, and is
    /// removed by its own ID through the `remove` verb before returning.
    /// Reading Docker bytes taints the process permanently, so the exchange
    /// runs in a child and this process keeps its pristine boundary.
    #[test]
    fn host_lifecycle_verbs_create_start_stop_and_remove() {
        const CHILD: &str = "VPROUTER_HOST_DOCKER_LIFECYCLE_CHILD";
        const NAME: &str =
            "docker::lifecycle::tests::host_lifecycle_verbs_create_start_stop_and_remove";
        let (Ok(image), Ok(nonce)) = (
            std::env::var("VPROUTER_HOST_DOCKER_IMAGE"),
            std::env::var("VPROUTER_HOST_DOCKER_NONCE"),
        ) else {
            return;
        };
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", NAME, "--nocapture"])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        assert!(vprouter_core::secret_boundary::pristine());
        let create = GatewayCreate::new(
            ContainerName::parse(&format!("vprouter-v2-test-{nonce}-verbs")).unwrap(),
            ImageId::parse(&image).unwrap(),
            LabelValue::parse(&format!("deployment-{nonce}")).unwrap(),
            LabelValue::parse("primary").unwrap(),
            1,
            TunDevice::Absent,
        )
        .unwrap()
        .with_test_label(LabelValue::parse(&nonce).unwrap());
        let client = super::super::DockerClient::default();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let id = client.create_gateway(&create).await.unwrap();
                let result = async {
                    client.start(&id).await?;
                    assert_eq!(client.start(&id).await, Err(Error::DockerHttpFailure));
                    let c = client.launch_container(id.as_str()).await?;
                    assert!(c.state.running, "container is not running");
                    assert_eq!(c.host_config.network_mode.as_str(), "none");
                    assert!(c.host_config.devices.is_empty());
                    assert_eq!(
                        c.config
                            .labels
                            .get("vprouter.test")
                            .map(InputString::as_str),
                        Some(nonce.as_str())
                    );
                    assert_eq!(
                        c.config.labels.get(LABEL_ROLE).map(InputString::as_str),
                        Some(ROLE_GATEWAY)
                    );
                    client.stop(&id, 5).await?;
                    client.stop(&id, 5).await
                }
                .await;
                // Removal by ID runs even when an assertion above failed.
                let removed = client.remove(&id).await;
                result.unwrap();
                removed.unwrap();
                assert!(client.launch_container(id.as_str()).await.is_err());
            });
    }
}
