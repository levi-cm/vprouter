#![forbid(unsafe_code)]
use super::{
    Error, Result,
    spec::{LaunchSpec, StagingEvidence, WORKER},
};
use vprouter_linux::docker::{
    InputString, LaunchContainer, LaunchDaemon, LaunchHostConfig, LaunchImage,
};

/// Produced only by an exact native daemon-profile match. No caller boolean or
/// arbitrary security-option string can assert an accepted inherited profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub(super) enum DaemonSecurity {
    BuiltinSeccomp,
    AppArmorBuiltinSeccomp,
}
impl DaemonSecurity {
    pub(super) fn bind_container(self, c: &LaunchContainer) -> Result<()> {
        configuration(
            match self {
                Self::BuiltinSeccomp => c.app_armor_profile.is_empty(),
                Self::AppArmorBuiltinSeccomp => c.app_armor_profile == "docker-default",
            },
            "daemon_container_apparmor",
        )
    }
}
/// Docker's container cgroup v2 layout, minted only from an exact daemon
/// `/info` projection (runtime-plan.md §1 "Docker cgroup driver", P55 §3.5).
/// No caller string, boolean or `--cgroup-parent` value can assert one.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DockerCgroupLayout {
    /// `/system.slice/docker-<id>.scope`, as created by the systemd driver.
    SystemdScope,
    /// Exactly `/docker/<id>`, as created by the cgroupfs driver.
    Cgroupfs,
}
/// The service manager that will own the role leaves (`supervision::ManagerKind`,
/// from `--manager {systemd,runit}`).
pub(super) use super::supervision::ManagerKind as ServiceManagerKind;
/// Typed platform refusals. `Error` carries no payload, so the reason is a
/// separate value that diagnostics and tests can assert on exactly.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PlatformRefusal {
    UnsupportedCgroupDriver,
    UnsupportedCgroupVersion,
    UnsupportedOsType,
    /// runit + systemd driver: nothing creates or owns `/system.slice`, so a
    /// `docker-<id>.scope` leaf cannot be attested (runtime-plan.md §1).
    RunitRequiresCgroupfsDriver,
}
impl PlatformRefusal {
    pub(crate) fn error(self) -> Error {
        Error::UnsupportedPlatform
    }
}
impl DockerCgroupLayout {
    /// The single intermediate group between the cgroup root and the leaf.
    pub(crate) fn parent(self) -> &'static str {
        match self {
            Self::SystemdScope => "system.slice",
            Self::Cgroupfs => "docker",
        }
    }
    pub(crate) fn leaf(self, container: &str) -> String {
        match self {
            Self::SystemdScope => format!("docker-{container}.scope"),
            Self::Cgroupfs => container.to_owned(),
        }
    }
    /// The one exact absolute `/proc/<pid>/cgroup` path for this layout.
    pub(crate) fn path(self, container: &str) -> String {
        format!("/{}/{}", self.parent(), self.leaf(container))
    }
    /// Both supported layouts place the container directly under their own
    /// parent, so a non-empty `HostConfig.CgroupParent` is always refused
    /// (checked unconditionally in `container_inner`'s `cgroup_parent` row).
    // Unit-tested here; `container_inner` checks the same field directly.
    #[allow(dead_code)]
    pub(crate) fn admits_cgroup_parent(self, parent: &str) -> bool {
        parent.is_empty()
    }
    /// Supported combinations: systemd+systemd, systemd+cgroupfs,
    /// runit+cgroupfs. runit + systemd driver is refused.
    // Unit-tested here; called through `platform_for_manager` (WP-A).
    #[allow(dead_code)]
    pub(crate) fn admit_manager(
        self,
        manager: ServiceManagerKind,
    ) -> std::result::Result<Self, PlatformRefusal> {
        match (manager, self) {
            (ServiceManagerKind::Runit, Self::SystemdScope) => {
                Err(PlatformRefusal::RunitRequiresCgroupfsDriver)
            }
            _ => Ok(self),
        }
    }
}
/// Daemon security profile and cgroup layout from one exact projection.
pub(super) fn platform(d: &LaunchDaemon) -> Result<(DaemonSecurity, DockerCgroupLayout)> {
    let layout = layout(d).map_err(PlatformRefusal::error)?;
    Ok((security(d)?, layout))
}
/// The same projection bound to the service manager that will own the leaves.
// integration (WP-A/WP-H): the manager-aware entry point.
#[allow(dead_code)]
pub(crate) fn platform_for_manager(
    d: &LaunchDaemon,
    manager: ServiceManagerKind,
) -> Result<(DaemonSecurity, DockerCgroupLayout)> {
    let (security, layout) = platform(d)?;
    layout
        .admit_manager(manager)
        .map_err(PlatformRefusal::error)?;
    Ok((security, layout))
}
pub(crate) fn layout(d: &LaunchDaemon) -> std::result::Result<DockerCgroupLayout, PlatformRefusal> {
    if d.os_type != "linux" {
        return Err(PlatformRefusal::UnsupportedOsType);
    }
    if d.cgroup_version != "2" {
        return Err(PlatformRefusal::UnsupportedCgroupVersion);
    }
    match d.cgroup_driver.as_str() {
        "systemd" => Ok(DockerCgroupLayout::SystemdScope),
        "cgroupfs" => Ok(DockerCgroupLayout::Cgroupfs),
        _ => Err(PlatformRefusal::UnsupportedCgroupDriver),
    }
}
/// Security profile only, for callers that never pin a process (the query
/// child's readiness probe and the daemon-option tests). Anything that pins a
/// container uses `platform`/`platform_for_manager` and carries the layout.
/// Its only non-test caller is the `#[cfg(test)]` filter selftest in
/// `kernel/docker_query.rs`, so the plain lib build sees it as dead. Pre-exists
/// WP-F; narrowed to the non-test build rather than silenced outright.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn daemon(d: &LaunchDaemon) -> Result<DaemonSecurity> {
    platform(d).map(|(security, _)| security)
}
fn security(d: &LaunchDaemon) -> Result<DaemonSecurity> {
    // Exact unordered sets: both builtin seccomp and cgroupns are mandatory.
    // Unknown/missing/duplicate markers and custom/unconfined seccomp fail closed.
    let matches = |expected: &[&str]| {
        d.security_options.len() == expected.len()
            && expected.iter().all(|s| {
                d.security_options
                    .iter()
                    .filter(|option| *option == s)
                    .count()
                    == 1
            })
    };
    if matches(&["name=seccomp,profile=builtin", "name=cgroupns"]) {
        Ok(DaemonSecurity::BuiltinSeccomp)
    } else if matches(&[
        "name=apparmor",
        "name=seccomp,profile=builtin",
        "name=cgroupns",
    ]) || matches(&[
        "name=apparmor,profile=default",
        "name=seccomp,profile=builtin",
        "name=cgroupns",
    ]) {
        Ok(DaemonSecurity::AppArmorBuiltinSeccomp)
    } else {
        Err(Error::UnsupportedConfiguration)
    }
}
/// How the running image is bound to the launch spec. Selected from the
/// spec's own image reference, never from what the daemon reports: a daemon
/// that simply omits RepoDigests must not be able to downgrade the pin.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ImagePin {
    /// Upstream image: exactly one RepoDigest equal to `spec.image_ref`.
    RepoDigest,
    /// Locally built image, which has no RepoDigest at all. The pin is the
    /// root-owned build record (WP-C), not anything the daemon invents.
    LocalPin,
}
/// The one image-reference name that selects `LocalPin`.
pub(crate) const LOCAL_PIN_NAME: &str = "vprouter-v2-local";
impl ImagePin {
    pub(crate) fn select(image_ref: &str) -> Self {
        // `image_ref` is validated as `<name>@sha256:<64 hex>` by the spec
        // parser, so the name is exactly the text before the first '@'.
        if image_ref.split('@').next() == Some(LOCAL_PIN_NAME) {
            Self::LocalPin
        } else {
            Self::RepoDigest
        }
    }
}
/// Which host devices a gateway container may carry.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DeviceAllowance {
    /// No device at all: no `Devices`, no `DeviceRequests`, no cgroup rule.
    None,
    /// Exactly `/dev/net/tun` and nothing else.
    TunOnly,
}
pub(crate) const TUN_PATH: &str = "/dev/net/tun";
/// The only device cgroup rule that `TunOnly` can ever admit: the char device
/// 10:200 that `TUN_PATH` is, with the same `rwm` the `Devices` entry carries.
pub(crate) const TUN_CGROUP_RULE: &str = "c 10:200 rwm";
// Used by `process::tun_device_identity` once WP-C enables `TunOnly`.
#[allow(dead_code)]
pub(crate) const TUN_MAJOR: u32 = 10;
#[allow(dead_code)]
pub(crate) const TUN_MINOR: u32 = 200;
impl DeviceAllowance {
    /// Exact match on the whole `Devices` array. `InputValue`'s comparison
    /// against a `json!` object is an exact key-set equality, so an entry with
    /// any extra or missing key is refused.
    pub(crate) fn verify_devices(self, devices: &[vprouter_linux::docker::InputValue]) -> bool {
        match self {
            Self::None => devices.is_empty(),
            Self::TunOnly => {
                devices.len() == 1
                    && devices[0]
                        == serde_json::json!({
                            "PathOnHost": TUN_PATH,
                            "PathInContainer": TUN_PATH,
                            "CgroupPermissions": "rwm",
                        })
            }
        }
    }
    /// `None` admits no rule. `TunOnly` admits no rule, or exactly the one
    /// rule that grants the device it already carries and nothing more.
    pub(crate) fn verify_cgroup_rules(self, rules: &Option<Vec<InputString>>) -> bool {
        match self {
            Self::None => empty(rules),
            Self::TunOnly => empty(rules) || paths(rules, &[TUN_CGROUP_RULE]),
        }
    }
    /// `DeviceRequests` (GPU-style plugin requests) are never admitted.
    pub(crate) fn verify_requests<T>(self, requests: &Option<Vec<T>>) -> bool {
        empty(requests)
    }
    /// The exhaustive verifier: every device-bearing field of one host config.
    pub(crate) fn verify(self, h: &LaunchHostConfig) -> bool {
        self.verify_devices(&h.devices)
            && self.verify_requests(&h.device_requests)
            && self.verify_cgroup_rules(&h.device_cgroup_rules)
    }
}
pub(super) fn image(spec: &LaunchSpec, stage: &StagingEvidence, i: &LaunchImage) -> Result<()> {
    // Only the ignored exact-hash test payload can construct this private
    // staging kind. It binds a root-approved locally built immutable image ID;
    // no production parser accepts it and no upstream RepoDigest is invented.
    #[cfg(test)]
    if stage.artifact_kind == "actual_gateway_lab_v1" {
        if i.id != stage.content_id
            || i.os != stage.os
            || i.architecture != stage.architecture
            || spec.image_ref != format!("vprouter-v2-lab@{}", stage.content_id)
        {
            return Err(Error::ImageMismatch);
        }
        return Ok(());
    }
    if i.id != stage.content_id || i.os != stage.os || i.architecture != stage.architecture {
        return Err(Error::ImageMismatch);
    }
    match ImagePin::select(&spec.image_ref) {
        ImagePin::RepoDigest => {
            if i.repo_digests
                .iter()
                .filter(|s| *s == &spec.image_ref)
                .count()
                != 1
                || i.repo_digests.len() > 32
            {
                return Err(Error::ImageMismatch);
            }
            Ok(())
        }
        // Image ID + config digest + bundle sha256 from the root-owned 0600
        // build record, re-verified on every admission (image_pin.rs).
        ImagePin::LocalPin => super::image_pin::verify_local_pin(spec, stage, i).map(|_| ()),
    }
}
/// The production gateway is created with exactly `net.ipv4.ip_forward=1`,
/// scoped to its own DATA netns (runtime-plan.md §1 "Host sysctls";
/// `docker::lifecycle::create_gateway`). Every other staging kind carries none.
fn gateway_sysctls(
    stage: &StagingEvidence,
    sysctls: &Option<std::collections::BTreeMap<InputString, InputString>>,
) -> bool {
    let entries: Vec<(&str, &str)> = sysctls
        .iter()
        .flatten()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    if stage.artifact_kind == super::spec::GATEWAY_KIND {
        entries == [(vprouter_linux::docker::lifecycle::FORWARD_SYSCTL, "1")]
    } else {
        entries.is_empty()
    }
}
fn configuration(accepted: bool, reason: &'static str) -> Result<()> {
    if !accepted {
        #[cfg(test)]
        eprintln!("LAB_CONFIG_REASON {reason}");
        #[cfg(not(test))]
        let _ = reason;
        return Err(Error::UnsupportedConfiguration);
    }
    Ok(())
}
fn empty<T>(v: &Option<Vec<T>>) -> bool {
    v.as_ref().is_none_or(Vec::is_empty)
}
fn paths(v: &Option<Vec<InputString>>, expected: &[&str]) -> bool {
    v.as_ref().is_some_and(|p| {
        p.len() == expected.len()
            && expected
                .iter()
                .all(|s| p.iter().filter(|v| *v == s).count() == 1)
    })
}
pub(super) fn container(
    s: &LaunchSpec,
    stage: &StagingEvidence,
    c: &LaunchContainer,
) -> Result<()> {
    container_inner(s, stage, c, true)
}
pub(super) fn container_quiet(
    s: &LaunchSpec,
    stage: &StagingEvidence,
    c: &LaunchContainer,
) -> Result<()> {
    container_inner(s, stage, c, false)
}
fn container_inner(
    s: &LaunchSpec,
    stage: &StagingEvidence,
    c: &LaunchContainer,
    diagnostics: bool,
) -> Result<()> {
    if !c.state.running
        || c.state.pid <= 1
        || c.state.pid > i32::MAX as u32
        || c.state.started_at != s.started_at
    {
        return Err(Error::ContainerMismatch);
    }
    container_static(s, stage, c, diagnostics)
}

/// A stopped gateway must satisfy the same static admission policy before
/// Start or removal. No stopped report can mint a running-process proof.
pub(super) fn stopped_container_quiet(
    s: &LaunchSpec,
    stage: &StagingEvidence,
    c: &LaunchContainer,
) -> Result<()> {
    if c.state.running || c.state.pid != 0 {
        return Err(Error::ContainerMismatch);
    }
    container_static(s, stage, c, false)
}
fn container_static(
    s: &LaunchSpec,
    stage: &StagingEvidence,
    c: &LaunchContainer,
    diagnostics: bool,
) -> Result<()> {
    let configuration = |accepted, reason| {
        if diagnostics {
            configuration(accepted, reason)
        } else if accepted {
            Ok(())
        } else {
            Err(Error::UnsupportedConfiguration)
        }
    };
    if c.id != s.container_id
        || c.image != stage.content_id
        || c.config
            .labels
            .get("io.vprouter.deployment")
            .map(InputString::as_str)
            != Some(s.allocation.deployment_id.as_str())
        || c.config
            .labels
            .get("io.vprouter.role")
            .map(InputString::as_str)
            != Some("gateway")
        || c.state.paused
        || c.state.restarting
        || c.state.dead
    {
        return Err(Error::ContainerMismatch);
    }
    let h = &c.host_config;
    // integration (WP-C): production stays at `DeviceAllowance::None` until
    // WP-C measures that the gateway actually needs /dev/net/tun inside the
    // container; only then does this selection widen to `TunOnly`.
    #[cfg(test)]
    let allowance = if stage.artifact_kind == "actual_gateway_lab_v1" {
        DeviceAllowance::TunOnly
    } else {
        DeviceAllowance::None
    };
    #[cfg(not(test))]
    let allowance = DeviceAllowance::None;
    for (key, value) in &h.additional {
        use serde_json::json;
        let accepted = match key.as_str() {
            "LogConfig" => value == &json!({"Type":"json-file","Config":{}}),
            "RestartPolicy" => value == &json!({"Name":"no","MaximumRetryCount":0}),
            "ConsoleSize" => value == &json!([0, 0]),
            "ShmSize" => value == &json!(67108864),
            "PortBindings" => value.is_null() || value == &json!({}),
            "AutoRemove" | "PublishAllPorts" => value == &json!(false),
            "ContainerIDFile" | "VolumeDriver" | "Isolation" | "CpusetCpus" | "CpusetMems"
            | "Cgroup" => value == &json!(""),
            "Dns"
            | "DnsOptions"
            | "DnsSearch"
            | "ExtraHosts"
            | "Links"
            | "Ulimits"
            | "BlkioWeightDevice"
            | "BlkioDeviceReadBps"
            | "BlkioDeviceWriteBps"
            | "BlkioDeviceReadIOps"
            | "BlkioDeviceWriteIOps"
            | "LxcConf" => value.is_null() || value == &json!([]),
            "StorageOpt" | "Annotations" => value.is_null() || value == &json!({}),
            "OomKillDisable" => value.is_null() || value == &json!(false),
            "MemorySwappiness" | "PidsLimit" => value.is_null(),
            "CpuShares" | "Memory" | "NanoCpus" | "BlkioWeight" | "CpuPeriod" | "CpuQuota"
            | "CpuRealtimePeriod" | "CpuRealtimeRuntime" | "MemoryReservation" | "MemorySwap"
            | "CpuCount" | "CpuPercent" | "IOMaximumIOps" | "IOMaximumBandwidth"
            | "OomScoreAdj" | "KernelMemory" | "KernelMemoryTCP" => value == &json!(0),
            _ => false,
        };
        configuration(
            accepted,
            match key.as_str() {
                "LogConfig" => "log_configuration",
                "RestartPolicy" => "restart_policy",
                "ConsoleSize" => "console_size",
                "ShmSize" => "shared_memory_size",
                "PortBindings" => "port_bindings",
                _ => "additional_host_configuration",
            },
        )?;
    }

    for (reason, accepted) in [
        ("network_mode", h.network_mode == "none"),
        ("privileged", !h.privileged),
        ("root_writable", h.readonly_rootfs),
        ("pid_mode", h.pid_mode.is_empty()),
        ("userns_mode", h.userns_mode.is_empty()),
        ("cgroupns_mode", h.cgroupns_mode == "private"),
        ("ipc_mode", h.ipc_mode == "private"),
        ("uts_mode", h.uts_mode.is_empty()),
        ("cap_add", empty(&h.cap_add)),
        ("cap_drop", paths(&h.cap_drop, &["ALL"])),
        (
            "security_opt",
            paths(&h.security_opt, &["no-new-privileges"]),
        ),
        ("extra_mounts", empty(&h.mounts)),
        ("devices", allowance.verify_devices(&h.devices)),
        (
            "device_requests",
            allowance.verify_requests(&h.device_requests),
        ),
        (
            "device_cgroup_rules",
            allowance.verify_cgroup_rules(&h.device_cgroup_rules),
        ),
        // The exhaustive gate over every device-bearing field, so a field
        // added to the allowance is enforced even if no row above names it.
        ("device_allowance", allowance.verify(h)),
        ("volumes_from", empty(&h.volumes_from)),
        ("tmpfs", h.tmpfs.as_ref().is_none_or(|v| v.is_empty())),
        ("sysctls", gateway_sysctls(stage, &h.sysctls)),
        ("group_add", empty(&h.group_add)),
        ("cgroup_parent", h.cgroup_parent.is_empty()),
        ("runtime", h.runtime == "runc"),
        ("init", h.init != Some(true)),
        (
            "apparmor_profile",
            matches!(c.app_armor_profile.as_str(), "" | "docker-default"),
        ),
        ("process_label", c.process_label.is_empty()),
        ("mount_label", c.mount_label.is_empty()),
        ("user", matches!(c.config.user.as_str(), "" | "0" | "0:0")),
        (
            "volumes",
            c.config.volumes.as_ref().is_none_or(|v| v.is_empty()),
        ),
    ] {
        configuration(accepted, reason)?;
    }
    // Two exact reviewed profiles only: Docker26's 11 entries and the same
    // list plus /proc/interrupts. No arbitrary subset/superset is accepted.
    let docker26 = [
        "/proc/asound",
        "/proc/acpi",
        "/proc/kcore",
        "/proc/keys",
        "/proc/latency_stats",
        "/proc/timer_list",
        "/proc/timer_stats",
        "/proc/sched_debug",
        "/proc/scsi",
        "/sys/firmware",
        "/sys/devices/virtual/powercap",
    ];
    let mut with_interrupts = docker26.to_vec();
    with_interrupts.push("/proc/interrupts");
    configuration(
        paths(&h.masked_paths, &docker26) || paths(&h.masked_paths, &with_interrupts),
        "masked_paths",
    )?;
    configuration(
        paths(
            &h.readonly_paths,
            &[
                "/proc/bus",
                "/proc/fs",
                "/proc/irq",
                "/proc/sys",
                "/proc/sysrq-trigger",
            ],
        ),
        "readonly_paths",
    )?;
    // Production image must contain its worker. Only the compiled test harness
    // can create synthetic staging evidence and permit this one exact RO bind.
    if stage.artifact_kind == "synthetic_static_probe_v1" {
        let expected = format!(
            "{}:{WORKER}:ro",
            stage.artifact_path.to_str().ok_or(Error::UnsafeInput)?
        );
        if c.mounts.len() != 1
            || !h
                .binds
                .as_ref()
                .is_some_and(|v| v.len() == 1 && v[0] == expected)
        {
            configuration(false, "bind_list")?;
        }
        let m = &c.mounts[0];
        if m.kind != "bind"
            || m.source != stage.artifact_path.to_str().ok_or(Error::UnsafeInput)?
            || m.destination != WORKER
            || m.writable
            || m.propagation != "rprivate"
        {
            configuration(false, "bind_projection")?;
        }
    } else if !c.mounts.is_empty() || !empty(&h.binds) {
        return Err(Error::UnsupportedConfiguration);
    }
    Ok(())
}

#[cfg(test)]
mod platform_tests {
    use super::*;
    use serde_json::json;
    use vprouter_linux::docker::InputValue;

    fn daemon_info(driver: &str, version: &str, os: &str) -> LaunchDaemon {
        serde_json::from_value(json!({
            "SecurityOptions": ["name=seccomp,profile=builtin", "name=cgroupns"],
            "CgroupDriver": driver,
            "CgroupVersion": version,
            "OSType": os,
        }))
        .expect("daemon projection")
    }
    fn value(v: serde_json::Value) -> InputValue {
        serde_json::from_value(v).expect("input value")
    }
    fn tun_device() -> InputValue {
        value(json!({
            "PathOnHost": TUN_PATH,
            "PathInContainer": TUN_PATH,
            "CgroupPermissions": "rwm",
        }))
    }

    #[test]
    fn only_the_two_supported_cgroup_drivers_mint_a_layout() {
        assert_eq!(
            layout(&daemon_info("systemd", "2", "linux")),
            Ok(DockerCgroupLayout::SystemdScope)
        );
        assert_eq!(
            layout(&daemon_info("cgroupfs", "2", "linux")),
            Ok(DockerCgroupLayout::Cgroupfs)
        );
        for driver in ["", "none", "systemd ", "Cgroupfs", "cgroupfs\n", "cgroup"] {
            assert_eq!(
                layout(&daemon_info(driver, "2", "linux")),
                Err(PlatformRefusal::UnsupportedCgroupDriver),
                "{driver:?}"
            );
        }
        for version in ["1", "", "2 ", "02"] {
            assert_eq!(
                layout(&daemon_info("cgroupfs", version, "linux")),
                Err(PlatformRefusal::UnsupportedCgroupVersion),
                "{version:?}"
            );
        }
        for os in ["windows", "", "Linux"] {
            assert_eq!(
                layout(&daemon_info("cgroupfs", "2", os)),
                Err(PlatformRefusal::UnsupportedOsType),
                "{os:?}"
            );
        }
        // Every refusal maps to the one platform error, with a stable reason.
        assert_eq!(
            PlatformRefusal::UnsupportedCgroupDriver.error(),
            Error::UnsupportedPlatform
        );
        assert_eq!(
            serde_json::to_value(PlatformRefusal::RunitRequiresCgroupfsDriver).expect("reason"),
            json!("runit_requires_cgroupfs_driver")
        );
    }
    #[test]
    fn the_service_manager_matrix_refuses_only_runit_with_the_systemd_driver() {
        use ServiceManagerKind::{Runit, Systemd};
        for (manager, driver, expected) in [
            (Systemd, "systemd", Ok(DockerCgroupLayout::SystemdScope)),
            (Systemd, "cgroupfs", Ok(DockerCgroupLayout::Cgroupfs)),
            (Runit, "cgroupfs", Ok(DockerCgroupLayout::Cgroupfs)),
            (
                Runit,
                "systemd",
                Err(PlatformRefusal::RunitRequiresCgroupfsDriver),
            ),
        ] {
            let info = daemon_info(driver, "2", "linux");
            let admitted = layout(&info).and_then(|l| l.admit_manager(manager));
            assert_eq!(admitted, expected, "{driver}");
            assert_eq!(
                platform_for_manager(&info, manager).is_ok(),
                expected.is_ok(),
                "{driver}"
            );
        }
        assert_eq!(
            platform_for_manager(&daemon_info("systemd", "2", "linux"), Runit),
            Err(Error::UnsupportedPlatform)
        );
        // The security profile is still minted by the same exact projection.
        assert_eq!(
            platform(&daemon_info("cgroupfs", "2", "linux")),
            Ok((DaemonSecurity::BuiltinSeccomp, DockerCgroupLayout::Cgroupfs))
        );
        assert_eq!(
            daemon(&daemon_info("cgroupfs", "2", "linux")),
            Ok(DaemonSecurity::BuiltinSeccomp)
        );
    }
    #[test]
    fn each_layout_has_exactly_one_parent_leaf_and_path() {
        let id = "c0ffee";
        assert_eq!(DockerCgroupLayout::SystemdScope.parent(), "system.slice");
        assert_eq!(
            DockerCgroupLayout::SystemdScope.leaf(id),
            "docker-c0ffee.scope"
        );
        assert_eq!(
            DockerCgroupLayout::SystemdScope.path(id),
            "/system.slice/docker-c0ffee.scope"
        );
        assert_eq!(DockerCgroupLayout::Cgroupfs.parent(), "docker");
        assert_eq!(DockerCgroupLayout::Cgroupfs.leaf(id), id);
        assert_eq!(DockerCgroupLayout::Cgroupfs.path(id), "/docker/c0ffee");
        for layout in [
            DockerCgroupLayout::SystemdScope,
            DockerCgroupLayout::Cgroupfs,
        ] {
            // A non-empty CgroupParent is refused under both layouts: neither
            // admits a container nested below its own parent group.
            assert!(layout.admits_cgroup_parent(""));
            for parent in ["/", "docker", "/docker", "system.slice", "/vprouter"] {
                assert!(!layout.admits_cgroup_parent(parent), "{parent}");
            }
        }
    }
    #[test]
    fn the_image_pin_is_selected_by_the_spec_reference_only() {
        let digest = "sha256:".to_owned() + &"a".repeat(64);
        assert_eq!(
            ImagePin::select(&format!("{LOCAL_PIN_NAME}@{digest}")),
            ImagePin::LocalPin
        );
        for name in [
            "tailscale/tailscale",
            "vprouter-v2-lab",
            "vprouter-v2-local-evil",
            "evil/vprouter-v2-local",
            "",
        ] {
            assert_eq!(
                ImagePin::select(&format!("{name}@{digest}")),
                ImagePin::RepoDigest,
                "{name}"
            );
        }
        assert_eq!(
            serde_json::to_value(ImagePin::LocalPin).expect("pin"),
            json!("local_pin")
        );
    }
    #[test]
    fn the_device_allowance_is_an_exact_match_and_nothing_wider() {
        use DeviceAllowance::{None, TunOnly};
        assert!(None.verify_devices(&[]));
        assert!(!None.verify_devices(&[tun_device()]));
        assert!(TunOnly.verify_devices(&[tun_device()]));
        assert!(!TunOnly.verify_devices(&[]));
        // Two entries, even if one of them is the admitted device.
        assert!(!TunOnly.verify_devices(&[tun_device(), tun_device()]));
        for wrong in [
            json!({"PathOnHost": TUN_PATH, "PathInContainer": TUN_PATH, "CgroupPermissions": "rw"}),
            json!({"PathOnHost": TUN_PATH, "PathInContainer": TUN_PATH, "CgroupPermissions": "rwm", "Extra": 1}),
            json!({"PathOnHost": TUN_PATH, "PathInContainer": TUN_PATH}),
            json!({"PathOnHost": "/dev/net/tun2", "PathInContainer": TUN_PATH, "CgroupPermissions": "rwm"}),
            json!({"PathOnHost": TUN_PATH, "PathInContainer": "/dev/tun", "CgroupPermissions": "rwm"}),
            json!({"PathOnHost": "/dev/kvm", "PathInContainer": "/dev/kvm", "CgroupPermissions": "rwm"}),
        ] {
            assert!(!TunOnly.verify_devices(&[value(wrong.clone())]), "{wrong}");
        }
        // Device cgroup rules: none, or exactly the rule for that one device.
        assert!(None.verify_cgroup_rules(&Option::None));
        assert!(None.verify_cgroup_rules(&Some(vec![])));
        assert!(!None.verify_cgroup_rules(&Some(vec![TUN_CGROUP_RULE.into()])));
        assert!(TunOnly.verify_cgroup_rules(&Option::None));
        assert!(TunOnly.verify_cgroup_rules(&Some(vec![TUN_CGROUP_RULE.into()])));
        for rule in [
            "c 10:* rwm",
            "a *:* rwm",
            "c 10:200 rw",
            "c 10:201 rwm",
            "b 10:200 rwm",
            "c 10:200 rwm ",
            "",
        ] {
            assert!(
                !TunOnly.verify_cgroup_rules(&Some(vec![rule.into()])),
                "{rule}"
            );
        }
        assert!(
            !TunOnly
                .verify_cgroup_rules(&Some(vec![TUN_CGROUP_RULE.into(), TUN_CGROUP_RULE.into(),]))
        );
        // Plugin device requests are refused under every allowance.
        for allowance in [None, TunOnly] {
            assert!(allowance.verify_requests::<InputValue>(&Option::None));
            assert!(allowance.verify_requests(&Some(Vec::<InputValue>::new())));
            assert!(!allowance.verify_requests(&Some(vec![value(json!({"Driver": "nvidia"}))])));
        }
        assert_eq!(
            serde_json::to_value(TunOnly).expect("allowance"),
            json!("tun_only")
        );
        assert_eq!((TUN_PATH, TUN_MAJOR, TUN_MINOR), ("/dev/net/tun", 10, 200));
        assert_eq!(TUN_CGROUP_RULE, "c 10:200 rwm");
    }
}

#[cfg(test)]
mod sysctl_tests {
    use super::gateway_sysctls;
    use std::collections::BTreeMap;
    use vprouter_linux::docker::{InputString, lifecycle::FORWARD_SYSCTL};

    fn map(entries: &[(&str, &str)]) -> Option<BTreeMap<InputString, InputString>> {
        Some(
            entries
                .iter()
                .map(|(k, v)| (InputString::from(*k), InputString::from(*v)))
                .collect(),
        )
    }

    #[test]
    fn only_the_gateway_kind_carries_exactly_the_forward_sysctl() {
        let (_, mut stage) = super::super::tests::fixture();
        // Non-gateway kinds: absent or empty only.
        assert!(gateway_sysctls(&stage, &None));
        assert!(gateway_sysctls(&stage, &map(&[])));
        assert!(!gateway_sysctls(&stage, &map(&[(FORWARD_SYSCTL, "1")])));

        stage.artifact_kind = super::super::spec::GATEWAY_KIND.into();
        assert!(gateway_sysctls(&stage, &map(&[(FORWARD_SYSCTL, "1")])));
        // Missing, disabled, extra or substituted entries are all refused.
        assert!(!gateway_sysctls(&stage, &None));
        assert!(!gateway_sysctls(&stage, &map(&[])));
        assert!(!gateway_sysctls(&stage, &map(&[(FORWARD_SYSCTL, "0")])));
        assert!(!gateway_sysctls(
            &stage,
            &map(&[(FORWARD_SYSCTL, "1"), ("net.ipv4.conf.all.rp_filter", "0")])
        ));
        assert!(!gateway_sysctls(
            &stage,
            &map(&[("net.ipv6.conf.all.forwarding", "1")])
        ));
    }
}
