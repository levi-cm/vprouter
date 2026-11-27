//! Docker checkpoints for fault_matrix_lab. The witness is private to the lab.
//! Only a created record or the staged pair is supplied to replacement 6b.
use super::super::super::super::evidence::LOCAL_PIN_NAME;
use super::*;
use std::fs;
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fault {
    UnrecordedCreate,
    RemovedBeforeClear,
    RunningWithoutJournal,
}

struct FaultHost<'a> {
    dir: &'a Path,
    record: &'a AllocationRecord,
    checkpoint: Option<Fault>,
}
impl FaultHost<'_> {
    fn wait(&self, id: &str) -> Result<()> {
        fs::write(self.dir.join("docker-witness"), id).map_err(|_| Error::Interrupted)?;
        fs::write(self.dir.join("checkpoint"), b"ready").map_err(|_| Error::Interrupted)?;
        std::thread::sleep(Duration::from_secs(30));
        Err(Error::Deadline)
    }
    fn with_disk<T>(&self, read: impl FnOnce(&mut Disk<'_>) -> Result<T>) -> Result<T> {
        let store = AllocationStore::open(self.dir, &self.record.deployment_id)
            .map_err(|_| Error::AllocationMismatch)?;
        read(&mut Disk { store: &store })
    }
}
impl Host for FaultHost<'_> {
    fn pin_record(&mut self, content: &str) -> Result<Option<PinRecord>> {
        self.with_disk(|disk| disk.pin_record(content))
    }
    fn staged(&mut self, digest: &str, exit: &str) -> Result<Option<LaunchSpec>> {
        self.with_disk(|disk| disk.staged(digest, exit))
    }
    fn created(&mut self, digest: &str, exit: &str) -> Result<Option<String>> {
        self.with_disk(|disk| disk.created(digest, exit))
    }
    fn record_created(&mut self, digest: &str, exit: &str, id: &ContainerId) -> Result<()> {
        if self.checkpoint == Some(Fault::UnrecordedCreate) {
            return self.wait(id.as_str());
        }
        self.with_disk(|disk| disk.record_created(digest, exit, id))
    }
    fn clear_created(&mut self, digest: &str, exit: &str) -> Result<()> {
        if self.checkpoint == Some(Fault::RemovedBeforeClear) {
            let id = self
                .created(digest, exit)?
                .ok_or(Error::OwnershipMismatch)?;
            return self.wait(&id);
        }
        self.with_disk(|disk| disk.clear_created(digest, exit))
    }
    fn write(&mut self, digest: &str, spec: &LaunchSpec, ev: &StagingEvidence) -> Result<()> {
        self.with_disk(|disk| disk.write(digest, spec, ev))
    }
    fn load_accept(
        &mut self,
        digest: &str,
        exit: &str,
        ev: &StagingEvidence,
        id: &ContainerId,
    ) -> Result<LaunchSpec> {
        self.with_disk(|disk| disk.load_accept(digest, exit, ev, id))
    }
}

pub(crate) fn digest(record: &AllocationRecord) -> String {
    vprouter_core::status_document::deployment_digest(&record.deployment_id)
}

fn fixture<'a>(
    dir: &'a Path,
    record: &'a AllocationRecord,
) -> std::result::Result<(Plan, LabDocker, FaultHost<'a>), String> {
    let image = docker_cli(&["image", "inspect", "--format", "{{.Id}}", IMAGE])?;
    let repos = docker_cli(&[
        "image",
        "inspect",
        "--format",
        "{{json .RepoDigests}}",
        IMAGE,
    ])?;
    let repos: Option<Vec<String>> = serde_json::from_str(&repos).map_err(|e| e.to_string())?;
    let image_ref = if repos.as_deref().unwrap_or_default().is_empty() {
        format!("{LOCAL_PIN_NAME}@{image}")
    } else {
        format!("vprouter-gateway-lab@{image}")
    };
    let digest = digest(record);
    let plan = Plan::new(&digest, record, &image_ref).map_err(|e| format!("plan: {e:?}"))?;
    let nonce = LabelValue::parse(&digest[..16]).map_err(|_| "label")?;
    Ok((
        plan,
        LabDocker {
            inner: Confined,
            nonce,
            log: vec![],
            created: vec![],
        },
        FaultHost {
            record,
            dir,
            checkpoint: None,
        },
    ))
}

pub(crate) fn before(
    fault: Fault,
    dir: &Path,
    record: &AllocationRecord,
) -> std::result::Result<(), String> {
    let (plan, mut docker, mut host) = fixture(dir, record)?;
    let exit = plan.exit_id();
    if fault == Fault::RunningWithoutJournal {
        let old = stage(&plan, Outcome::Fresh, &mut docker, &mut host)
            .map_err(|e| format!("fresh: {e:?}"))?;
        fs::write(
            dir.join("old.spec"),
            serde_json::to_vec(&old).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        let state = docker_cli(&["inspect", "-f", "{{.State.Running}}", &old.container_id])?;
        require(state == "true", "old gateway not running at the checkpoint")?;
        fs::write(dir.join("docker-witness"), old.container_id).map_err(|e| e.to_string())?;
        return Ok(());
    }
    if fault == Fault::RemovedBeforeClear {
        let id = docker
            .create(plan.create().map_err(|e| format!("{e:?}"))?)
            .map_err(|e| format!("create: {e:?}"))?;
        host.record_created(&plan.digest, exit, &id)
            .map_err(|e| format!("record: {e:?}"))?;
    }
    host.checkpoint = Some(fault);
    let result = stage(&plan, Outcome::Fresh, &mut docker, &mut host);
    Err(format!(
        "6b returned before SIGKILL at {fault:?}: {:?} via {:?}",
        result.err(), docker.log
    ))
}

pub(crate) fn recover(
    fault: Fault,
    dir: &Path,
    record: &AllocationRecord,
    next: Outcome,
) -> std::result::Result<(), String> {
    let (plan, mut docker, mut host) = fixture(dir, record)?;
    let witness = fs::read_to_string(dir.join("docker-witness")).map_err(|e| e.to_string())?;
    let expected = ContainerId::parse(&witness).map_err(|_| "bad lab witness")?;
    let created = |host: &mut FaultHost<'_>| {
        host.created(&plan.digest, plan.exit_id())
            .map_err(|e| format!("created: {e:?}"))
    };
    match fault {
        Fault::UnrecordedCreate => {
            require(next == Outcome::Fresh, "wrong unrecorded-create decision")?;
            let result = stage(&plan, next, &mut docker, &mut host);
            require(
                result.err() == Some(lifecycle())
                    && created(&mut host)?.as_deref() == Some(expected.as_str()),
                &format!("name lookup did not recover the original ID via {:?}", docker.log),
            )?;
            let result = stage(&plan, next, &mut docker, &mut host);
            require(
                result.err() == Some(lifecycle()) && created(&mut host)?.is_none(),
                "recovered leftover not cleared",
            )?;
        }
        Fault::RemovedBeforeClear => {
            require(
                created(&mut host)?.as_deref() == Some(expected.as_str()),
                "created record differs from witness",
            )?;
            let result = stage(&plan, next, &mut docker, &mut host);
            require(
                result.err() == Some(lifecycle())
                    && created(&mut host)?.is_none()
                    && docker.writes().is_empty(),
                "exact-ID absence did not clear the record without a Docker write",
            )?;
        }
        Fault::RunningWithoutJournal => {
            require(
                next == Outcome::RestartContainer,
                "journal-less restart decision absent",
            )?;
            let old = host
                .staged(&plan.digest, plan.exit_id())
                .map_err(|e| format!("{e:?}"))?
                .ok_or("old spec")?;
            let spec = stage(&plan, next, &mut docker, &mut host)
                .map_err(|e| format!("restart: {e:?}"))?;
            require(
                spec.container_id == expected.as_str()
                    && spec.started_at != old.started_at
                    && spec.process_start_time != old.process_start_time
                    && docker.writes() == [format!("stop {witness}"), format!("start {witness}")],
                "running stage reused",
            )?;
            fs::write(
                dir.join("new.spec"),
                serde_json::to_vec(&spec).map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
        }
    }
    if fault != Fault::RunningWithoutJournal {
        let filter = format!("label=vprouter.test={}", &plan.digest[..16]);
        require(
            docker_cli(&["ps", "-aq", "--no-trunc", "--filter", &filter])?.is_empty(),
            "created record cleared while its container still exists",
        )?;
    }
    pristine("recovery")
}

/// Reclaim only the exact ID bearing this invocation's test label, fixed name
/// and network mode. The final inventory also runs when the case failed.
pub(crate) fn cleanup(dir: &Path, record: &AllocationRecord) -> std::result::Result<(), String> {
    let digest = digest(record);
    let label = &digest[..16];
    let filter = format!("label=vprouter.test={label}");
    let inventory = || docker_cli(&["ps", "-aq", "--no-trunc", "--filter", &filter]);
    let expected_name = format!("/vprouter-v2-gw-{label}-{}", record.exits[0].exit_id);
    for raw in inventory()?.lines() {
        let id = ContainerId::parse(raw).map_err(|_| "invalid cleanup ID")?;
        let check = docker_cli(&[
            "inspect",
            "--type",
            "container",
            "-f",
            "{{.Id}} {{.Name}} {{.HostConfig.NetworkMode}} {{index .Config.Labels \"vprouter.test\"}}",
            raw,
        ])?;
        require(
            check == format!("{raw} {expected_name} none {label}"),
            "foreign cleanup object",
        )?;
        Confined
            .stop(&id)
            .and_then(|()| Confined.remove(&id))
            .map_err(|e| format!("cleanup: {e:?}"))?;
    }
    require(
        inventory()?.is_empty(),
        "Docker cleanup inventory not empty",
    )?;
    match fs::read_to_string(dir.join("docker-witness")) {
        Ok(witness) => {
            let id = ContainerId::parse(&witness).map_err(|_| "invalid cleanup witness")?;
            for path in [
                format!("/sys/fs/cgroup/docker/{}", id.as_str()),
                format!("/sys/fs/cgroup/system.slice/docker-{}.scope", id.as_str()),
            ] {
                require(
                    matches!(fs::symlink_metadata(path), Err(e) if e.kind() == std::io::ErrorKind::NotFound),
                    "gateway cgroup still present or unreadable",
                )?;
            }
        }
        // A failed setup might never have reached its checkpoint. Cleanup
        // still runs above, then the caller reports the failed case.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => return Err(e.to_string()),
    }
    Ok(())
}
