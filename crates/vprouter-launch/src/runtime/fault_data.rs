//! Guest-side, read-only witness around 6b. No namespace FD survives either
//! command, so observation cannot prolong the old DATA namespace's lifetime.
use super::super::super::super::{owned::Identity, process::stat_start, spec::LaunchSpec};
use super::super::super::{staging, status};
use super::{Lab, output, require};
use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::path::Path;

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Sample {
    allocation: String,
    exit: String,
    container: String,
    boot: String,
    started_at: String,
    pid: u32,
    start: u64,
    namespace: Identity,
    wireguard: Option<String>,
}

fn sample(digest: &str, exit: &str) -> Lab<Sample> {
    sample_spec(digest, exit, staging::load(digest, exit)?, None)
}

fn sample_spec(
    digest: &str,
    exit: &str,
    spec: LaunchSpec,
    fixture_label: Option<&str>,
) -> Lab<Sample> {
    require(
        vprouter_core::status_document::deployment_digest(&spec.allocation.deployment_id) == digest,
        "foreign deployment",
    )?;
    let expected_wg = spec
        .exit
        .wireguard_interface
        .as_deref()
        .ok_or("Mullvad exit required")?;
    let template = concat!(
        "{{.Id}} {{.State.Pid}} {{.State.StartedAt}} {{.State.Running}} {{.HostConfig.NetworkMode}} ",
        "{{index .Config.Labels \"io.vprouter.role\"}} {{index .Config.Labels \"io.vprouter.deployment\"}} ",
        "{{index .Config.Labels \"io.vprouter.exit\"}} {{index .Config.Labels \"io.vprouter.generation\"}}"
    );
    let inspect = || {
        output(
            "docker",
            &[
                "--host",
                "unix:///var/run/docker.sock",
                "inspect",
                "--type",
                "container",
                "--format",
                template,
                &spec.container_id,
            ],
        )
    };
    let original = inspect()?;
    let fields: Vec<_> = original.split_whitespace().collect();
    let [
        id,
        pid,
        started,
        "true",
        "none",
        "gateway",
        deployment,
        member,
        generation,
    ] = fields[..]
    else {
        return Err("unexpected gateway inspect".into());
    };
    require(
        id == spec.container_id
            && started == spec.started_at
            && deployment == spec.allocation.deployment_id
            && member == exit
            && generation.parse::<u64>()? == spec.generation,
        "staged gateway mismatch",
    )?;
    let pid: u32 = pid.parse()?;
    require(pid > 1, "invalid init pid")?;
    let start = || -> Lab<u64> {
        Ok(stat_start(
            &fs::read_to_string(format!("/proc/{pid}/stat"))?,
            pid,
        )?)
    };
    require(start()? == spec.process_start_time, "init start mismatch")?;
    let net = || File::open(format!("/proc/{pid}/ns/net"));
    let pin = net()?;
    let namespace = Identity::network(&pin)?;
    require(
        namespace != Identity::network(File::open("/proc/self/ns/net")?)?
            && namespace != Identity::network(File::open("/proc/1/ns/net")?)?,
        "refusing host namespace",
    )?;
    let pinned = format!("--net=/proc/{}/fd/{}", std::process::id(), pin.as_raw_fd());
    // Only the newly created, nonce-labelled fixture gets a test link.
    // Operational guest witnesses use the read-only path.
    if let Some(label) = fixture_label {
        let tag = output(
            "docker",
            &[
                "--host",
                "unix:///var/run/docker.sock",
                "inspect",
                "--type",
                "container",
                "-f",
                "{{index .Config.Labels \"vprouter.test\"}}",
                &spec.container_id,
            ],
        )?;
        require(
            tag.trim() == label && start()? == spec.process_start_time && inspect()? == original,
            "fixture ownership changed before WG control",
        )?;
        output(
            "nsenter",
            &[
                &pinned,
                "--",
                "ip",
                "link",
                "add",
                "dev",
                expected_wg,
                "type",
                "wireguard",
            ],
        )?;
    }
    let text = output(
        "nsenter",
        &[&pinned, "--", "ip", "-j", "-d", "link", "show"],
    )?;
    #[derive(serde::Deserialize)]
    struct Link {
        ifname: String,
        linkinfo: Option<Kind>,
    }
    #[derive(serde::Deserialize)]
    struct Kind {
        info_kind: Option<String>,
    }
    let links: Vec<Link> = serde_json::from_str(&text)?;
    require(
        links.iter().any(|l| l.ifname == "lo"),
        "DATA link inventory missing loopback",
    )?;
    let mut wireguard = None;
    for link in links {
        if link.linkinfo.and_then(|info| info.info_kind).as_deref() == Some("wireguard") {
            require(
                link.ifname == expected_wg && wireguard.is_none(),
                "foreign WG link in DATA",
            )?;
            wireguard = Some(link.ifname);
        } else if link.ifname == expected_wg {
            return Err("expected WG name occupied by a different link kind".into());
        }
    }
    require(
        inspect()? == original
            && start()? == spec.process_start_time
            && Identity::network(net()?)? == namespace,
        "gateway changed during readback",
    )?;
    Ok(Sample {
        allocation: vprouter_worker::bootstrap::digest(&serde_json::to_vec(&spec.allocation)?),
        exit: exit.into(),
        container: spec.container_id,
        boot: status::boot_id()?,
        started_at: spec.started_at,
        pid,
        start: spec.process_start_time,
        namespace,
        wireguard,
    })
}

pub(super) fn run(digest: &str, exit: &str, before: Option<&Path>) -> Lab<()> {
    let current = sample(digest, exit)?;
    if let Some(path) = before {
        let bytes =
            vprouter_linux::storage::read(path, vprouter_linux::storage::Kind::SecretFile, 4096)
                .map_err(|e| format!("receipt: {e:?}"))?;
        let old: Sample = serde_json::from_slice(&bytes)?;
        let expected = staging::load(digest, exit)?
            .exit
            .wireguard_interface
            .ok_or("missing WG allocation")?;
        restarted(&old, &current, &expected)?;
    } else {
        require(
            current.wireguard.is_some(),
            "old DATA has no WG positive control",
        )?;
    }
    println!("{}", serde_json::to_string(&current)?);
    Ok(())
}

pub(super) fn fixture(dir: &Path, before: bool, label: &str) -> Lab<()> {
    let spec = LaunchSpec::parse(&fs::read(dir.join(if before {
        "old.spec"
    } else {
        "new.spec"
    }))?)?;
    let expected = spec
        .exit
        .wireguard_interface
        .clone()
        .ok_or("missing WG allocation")?;
    let digest = vprouter_core::status_document::deployment_digest(&spec.allocation.deployment_id);
    let exit = spec.exit.exit_id.clone();
    let current = sample_spec(&digest, &exit, spec, before.then_some(label))?;
    if before {
        require(
            current.wireguard.as_deref() == Some(&expected),
            "missing old DATA WG control",
        )?;
    } else {
        let old: Sample = serde_json::from_slice(&fs::read(dir.join("old-data"))?)?;
        restarted(&old, &current, &expected)?;
    }
    fs::write(
        dir.join(if before { "old-data" } else { "new-data" }),
        serde_json::to_vec(&current)?,
    )?;
    Ok(())
}

pub(super) fn fixture_clean(dir: &Path) -> Lab<()> {
    let namespaces = output("lsns", &["-n", "-t", "net", "-o", "NS"])?;
    let namespaces: Vec<u64> = namespaces
        .lines()
        .map(|s| s.trim().parse())
        .collect::<Result<_, _>>()?;
    require(
        namespaces.contains(&Identity::network(File::open("/proc/self/ns/net")?)?.ino),
        "namespace cleanup baseline missing",
    )?;
    for name in ["old-data", "new-data"] {
        let s: Sample = serde_json::from_slice(&fs::read(dir.join(name))?)?;
        require(
            !namespaces.contains(&s.namespace.ino)
                && super::no_entry(Path::new(&format!("/proc/{}", s.pid))),
            "old or replacement gateway init or DATA remains",
        )?;
    }
    Ok(())
}

fn restarted(old: &Sample, current: &Sample, expected: &str) -> Lab<()> {
    require(
        old.allocation == current.allocation
            && old.container == current.container
            && old.exit == current.exit,
        "recovery changed allocation, staged container or exit",
    )?;
    require(
        old.wireguard.as_deref() == Some(expected) && current.wireguard.is_none(),
        "stale WG removal unverified",
    )?;
    require(
        super::super::boot_uuid(&old.boot)
            && old.boot == current.boot
            && old.pid > 1
            && old.start > 0
            && old.namespace.ino > 0
            && super::super::super::super::spec::valid_start(&old.started_at)
            && current.started_at != old.started_at
            && current.namespace != old.namespace
            && current.start != old.start,
        "same-boot fresh DATA or process identity unverified",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn replacement_needs_the_positive_control_new_data_and_fresh_init() {
        let old = Sample {
            allocation: "a".repeat(64),
            exit: "e".into(),
            container: "c".repeat(64),
            boot: "12345678-1234-1234-1234-123456789abc".into(),
            started_at: "2026-11-27T10:00:00Z".into(),
            pid: 5,
            start: 10,
            namespace: Identity { dev: 4, ino: 10 },
            wireguard: Some("wg0".into()),
        };
        let mut new: Sample = serde_json::from_value(serde_json::to_value(&old).unwrap()).unwrap();
        assert!(restarted(&old, &new, "wg0").is_err());
        new.pid += 1;
        new.started_at = "2026-11-27T11:00:00Z".into();
        new.namespace.ino += 1;
        assert!(restarted(&old, &new, "wg0").is_err());
        new.wireguard = None;
        assert!(restarted(&old, &new, "wg0").is_err());
        new.start += 1;
        assert!(restarted(&old, &new, "wg0").is_ok());
        assert!(restarted(&old, &new, "other").is_err());
        new.namespace = old.namespace;
        assert!(restarted(&old, &new, "wg0").is_err());
    }
}
