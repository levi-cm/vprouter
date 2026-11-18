#![forbid(unsafe_code)]
//! systemd backend: authenticated PID1 D-Bus plumbing, moved verbatim from the
//! former single-file `supervision.rs`. Behaviour is unchanged: transient
//! scopes receive PIDFDs (never numeric PIDs) and every reply is re-read.
use super::super::{Error, Result};
use std::{os::fd::AsFd, time::Duration};

/// Zero-sized systemd backend handle. Every call re-authenticates PID1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub(crate) struct Systemd;

/// `Unit.InvocationID` and `Service.MainPID` readback for the owner service.
pub(super) fn owner_invocation(unit: String, pid: u32) -> Result<String> {
    let requested = unit;
    let invocation = manager(|connection| {
        Box::pin(async move {
            let path = unit_path(connection, &requested).await?;
            let invocation: Vec<u8> = property(
                connection,
                &path,
                "org.freedesktop.systemd1.Unit",
                "InvocationID",
            )
            .await?;
            let main: u32 = property(
                connection,
                &path,
                "org.freedesktop.systemd1.Service",
                "MainPID",
            )
            .await?;
            if invocation.len() != 16 || main != pid {
                return Err(Error::OwnershipMismatch);
            }
            Ok(invocation
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>())
        })
    })?;
    Ok(invocation)
}
/// Owner service `ControlGroup`, `MainPID` and `KillMode` readback.
pub(super) fn verify_owner_service(unit: String) -> Result<()> {
    manager(|connection| {
        Box::pin(async move {
            let path = unit_path(connection, &unit).await?;
            let group: String = property(
                connection,
                &path,
                "org.freedesktop.systemd1.Service",
                "ControlGroup",
            )
            .await?;
            let pid: u32 = property(
                connection,
                &path,
                "org.freedesktop.systemd1.Service",
                "MainPID",
            )
            .await?;
            let kill: String = property(
                connection,
                &path,
                "org.freedesktop.systemd1.Service",
                "KillMode",
            )
            .await?;
            if group != format!("/system.slice/{unit}")
                || pid != std::process::id()
                || kill != "control-group"
            {
                return Err(Error::CgroupMismatch);
            }
            Ok(())
        })
    })
}
/// StartTransientUnit with the child's PIDFD, then exact property readback in
/// the SAME manager deadline.
pub(super) fn start_transient_scope(
    unit: &str,
    pidfd: std::rc::Rc<std::os::fd::OwnedFd>,
) -> Result<()> {
    let requested = unit.to_owned();
    let request_pidfd = pidfd;
    manager(move |connection| {
        Box::pin(async move {
            let unit = requested;
            use zbus::{OwnedObjectPath, Variant as Value};
            let properties = transient_scope_properties(request_pidfd.as_ref().as_fd());
            let auxiliary: Vec<(&str, Vec<(&str, Value<'_>)>)> = Vec::new();
            let _: OwnedObjectPath = connection
                .call_method(
                    "/org/freedesktop/systemd1",
                    "org.freedesktop.systemd1.Manager",
                    "StartTransientUnit",
                    &(&unit, "fail", properties, auxiliary),
                )
                .await
                .map_err(|_| Error::CgroupMismatch)?
                .body()
                .deserialize()
                .map_err(|_| Error::CgroupMismatch)?;
            let path = unit_path(connection, &unit).await?;
            // StartTransientUnit returns a job, not completed placement.
            // Keep this inside the SAME original manager deadline.
            loop {
                let state: String = property(
                    connection,
                    &path,
                    "org.freedesktop.systemd1.Unit",
                    "ActiveState",
                )
                .await?;
                if state == "active" {
                    break;
                }
                if state == "failed" {
                    return Err(Error::CgroupMismatch);
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let unit_properties =
                all_properties(connection, &path, "org.freedesktop.systemd1.Unit").await?;
            let scope_properties =
                all_properties(connection, &path, "org.freedesktop.systemd1.Scope").await?;
            verify_scope_properties(&unit, unit_properties, scope_properties)
        })
    })
}
/// Stop a transient scope. systemd applies the readback-verified
/// `KillMode=control-group`/`SIGKILL`/2 s policy and removes the cgroup.
pub(super) fn stop_unit(unit: &str) -> Result<()> {
    let requested = unit.to_owned();
    manager(move |connection| {
        Box::pin(async move {
            let _: zbus::OwnedObjectPath = connection
                .call_method(
                    "/org/freedesktop/systemd1",
                    "org.freedesktop.systemd1.Manager",
                    "StopUnit",
                    &(requested.as_str(), "fail"),
                )
                .await
                .map_err(|_| Error::CgroupMismatch)?
                .body()
                .deserialize()
                .map_err(|_| Error::CgroupMismatch)?;
            Ok(())
        })
    })
}

fn transient_scope_properties(
    pidfd: std::os::fd::BorrowedFd<'_>,
) -> Vec<(&'static str, zbus::Variant<'_>)> {
    use zbus::Variant as Value;
    vec![
        ("Description", Value::from("vprouter-v2 isolated lifecycle")),
        ("PIDFDs", Value::from(vec![zbus::Fd::from(pidfd)])),
        ("Slice", Value::from("system.slice")),
        ("Delegate", Value::from(false)),
        ("KillMode", Value::from("control-group")),
        ("KillSignal", Value::from(libc::SIGKILL)),
        ("TimeoutStopUSec", Value::from(2_000_000u64)),
        ("SendSIGHUP", Value::from(false)),
        ("SendSIGKILL", Value::from(true)),
    ]
}

// The protected root-owned endpoint may be socket-activated by PID1; its peer
// credentials identify the listener creator, not the eventual bus dispatcher.
// Resolve the manager's unique connection and authenticate that connection's
// bus credentials separately. Never address a mutable well-known name for work.
struct Manager<'a> {
    connection: &'a zbus::Connection,
    owner: zbus::names::OwnedUniqueName,
}
impl Manager<'_> {
    async fn call_method<B: serde::Serialize + zbus::wire::DynamicType>(
        &self,
        path: &str,
        interface: &str,
        method: &str,
        body: &B,
    ) -> Result<zbus::Message> {
        let reply = self
            .connection
            .call_method(
                Some(self.owner.as_str()),
                path,
                Some(interface),
                method,
                body,
            )
            .await
            .map_err(|_| Error::CgroupMismatch)?;
        if reply.header().sender().map(|name| name.as_str()) != Some(self.owner.as_str()) {
            return Err(Error::ProcessChanged);
        }
        Ok(reply)
    }
}
async fn bus_method<B: serde::Serialize + zbus::wire::DynamicType>(
    connection: &zbus::Connection,
    method: &str,
    body: &B,
) -> Result<zbus::Message> {
    let reply = connection
        .call_method(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            Some("org.freedesktop.DBus"),
            method,
            body,
        )
        .await
        .map_err(|_| Error::UnsupportedPlatform)?;
    if reply.header().sender().map(|name| name.as_str()) != Some("org.freedesktop.DBus") {
        return Err(Error::ProcessChanged);
    }
    Ok(reply)
}
fn manager_credentials(credentials: &zbus::fdo::ConnectionCredentials) -> Result<()> {
    if credentials.process_id() != Some(1) || credentials.unix_user_id() != Some(0) {
        return Err(Error::ProcessChanged);
    }
    Ok(())
}
async fn systemd_owner(connection: &zbus::Connection) -> Result<zbus::names::OwnedUniqueName> {
    let owner: zbus::names::OwnedUniqueName =
        bus_method(connection, "GetNameOwner", &("org.freedesktop.systemd1",))
            .await?
            .body()
            .deserialize()
            .map_err(|_| Error::ProcessChanged)?;
    let credentials: zbus::fdo::ConnectionCredentials =
        bus_method(connection, "GetConnectionCredentials", &(owner.as_str(),))
            .await?
            .body()
            .deserialize()
            .map_err(|_| Error::ProcessChanged)?;
    manager_credentials(&credentials)?;
    Ok(owner)
}
type ManagerFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = Result<T>> + 'a>>;
fn manager<T>(call: impl for<'a> FnOnce(&'a Manager<'a>) -> ManagerFuture<'a, T>) -> Result<T> {
    super::super::process::single_threaded()?;
    super::super::inventory::verify()?;
    let end = std::time::Instant::now() + Duration::from_secs(2);
    let result = {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .map_err(|_| Error::UnsupportedPlatform)?;
        runtime.block_on(async {
            tokio::time::timeout_at(tokio::time::Instant::from_std(end), async {
                let before = vprouter_linux::storage::metadata(
                    std::path::Path::new("/run/dbus/system_bus_socket"),
                    vprouter_linux::storage::Kind::DockerSocket,
                )
                .map_err(|_| Error::UnsafeInput)?;
                let stream = tokio::net::UnixStream::connect("/run/dbus/system_bus_socket")
                    .await
                    .map_err(|_| Error::UnsupportedPlatform)?;
                let peer = stream.peer_cred().map_err(|_| Error::UnsupportedPlatform)?;
                let after = vprouter_linux::storage::metadata(
                    std::path::Path::new("/run/dbus/system_bus_socket"),
                    vprouter_linux::storage::Kind::DockerSocket,
                )
                .map_err(|_| Error::UnsafeInput)?;
                if (before.device, before.inode) != (after.device, after.inode)
                    || peer.pid() != Some(1)
                    || peer.uid() != 0
                    || peer.gid() != 0
                {
                    return Err(Error::UnsupportedPlatform);
                }
                let connection = zbus::connection::Builder::unix_stream(
                    stream.into_std().map_err(|_| Error::UnsupportedPlatform)?,
                )
                .build()
                .await
                .map_err(|_| Error::UnsupportedPlatform)?;
                let owner = systemd_owner(&connection).await?;
                let manager = Manager {
                    connection: &connection,
                    owner,
                };
                let result = call(&manager).await;
                let current = systemd_owner(&connection).await?;
                if current != manager.owner {
                    return Err(Error::ProcessChanged);
                }
                let final_endpoint = vprouter_linux::storage::metadata(
                    std::path::Path::new("/run/dbus/system_bus_socket"),
                    vprouter_linux::storage::Kind::DockerSocket,
                )
                .map_err(|_| Error::UnsafeInput)?;
                if (before.device, before.inode) != (final_endpoint.device, final_endpoint.inode) {
                    return Err(Error::ProcessChanged);
                }
                connection
                    .close()
                    .await
                    .map_err(|_| Error::UnsupportedPlatform)?;
                result
            })
            .await
            .unwrap_or(Err(Error::Deadline))
        })
    };
    super::super::process::single_threaded()?;
    super::super::inventory::verify()?;
    if std::time::Instant::now() >= end {
        return Err(Error::Deadline);
    }
    result
}
async fn unit_path(connection: &Manager<'_>, unit: &str) -> Result<zbus::wire::OwnedObjectPath> {
    connection
        .call_method(
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
            "GetUnit",
            &(unit,),
        )
        .await
        .map_err(|_| Error::CgroupMismatch)?
        .body()
        .deserialize()
        .map_err(|_| Error::CgroupMismatch)
}
type Properties = std::collections::HashMap<String, zbus::OwnedVariant>;
async fn all_properties(
    connection: &Manager<'_>,
    path: &zbus::OwnedObjectPath,
    interface: &str,
) -> Result<Properties> {
    connection
        .call_method(
            path.as_str(),
            "org.freedesktop.DBus.Properties",
            "GetAll",
            &(interface,),
        )
        .await?
        .body()
        .deserialize()
        .map_err(|_| Error::CgroupMismatch)
}
fn required<T: TryFrom<zbus::OwnedVariant>>(properties: &mut Properties, name: &str) -> Result<T> {
    properties
        .remove(name)
        .ok_or(Error::CgroupMismatch)?
        .try_into()
        .map_err(|_| Error::CgroupMismatch)
}
fn verify_scope_properties(
    unit: &str,
    mut common: Properties,
    mut scope: Properties,
) -> Result<()> {
    let group: String = required(&mut scope, "ControlGroup")?;
    let id: String = required(&mut common, "Id")?;
    let transient: bool = required(&mut common, "Transient")?;
    let bound: Vec<String> = required(&mut common, "BindsTo")?;
    let part: Vec<String> = required(&mut common, "PartOf")?;
    let kill_mode: String = required(&mut scope, "KillMode")?;
    let kill_signal: i32 = required(&mut scope, "KillSignal")?;
    let stop_usec: u64 = required(&mut scope, "TimeoutStopUSec")?;
    let send_hup: bool = required(&mut scope, "SendSIGHUP")?;
    let delegate: bool = required(&mut scope, "Delegate")?;
    let slice: String = required(&mut scope, "Slice")?;
    let send_kill: bool = required(&mut scope, "SendSIGKILL")?;
    if group != format!("/system.slice/{unit}")
        || id != unit
        || !transient
        || !bound.is_empty()
        || !part.is_empty()
        || kill_mode != "control-group"
        || kill_signal != libc::SIGKILL
        || stop_usec != 2_000_000
        || send_hup
        || delegate
        || slice != "system.slice"
        || !send_kill
    {
        return Err(Error::CgroupMismatch);
    }
    #[cfg(test)]
    eprintln!(
        "LAB_SCOPE_POLICY_READBACK {}",
        serde_json::json!({
            "Id":id, "ControlGroup":group, "Transient":transient, "BindsTo":bound, "PartOf":part,
            "KillMode":kill_mode, "KillSignal":kill_signal, "TimeoutStopUSec":stop_usec,
            "SendSIGHUP":send_hup, "Delegate":delegate, "Slice":slice, "SendSIGKILL":send_kill,
        })
    );
    Ok(())
}
async fn property<T>(
    connection: &Manager<'_>,
    path: &zbus::wire::OwnedObjectPath,
    interface: &str,
    name: &str,
) -> Result<T>
where
    T: TryFrom<zbus::OwnedVariant>,
{
    let value: zbus::OwnedVariant = connection
        .call_method(
            path.as_str(),
            "org.freedesktop.DBus.Properties",
            "Get",
            &(interface, name),
        )
        .await
        .map_err(|_| Error::CgroupMismatch)?
        .body()
        .deserialize()
        .map_err(|_| Error::CgroupMismatch)?;
    value.try_into().map_err(|_| Error::CgroupMismatch)
}

#[cfg(test)]
mod tests {
    use super::super::super::owned::Identity;
    use super::super::{Domains, Role};
    use super::*;
    fn scope_fixture() -> (String, Properties, Properties) {
        use zbus::Variant as V;
        let (spec, _) = super::super::super::tests::fixture();
        let unit = Domains::new(&spec, &"a".repeat(64))
            .unwrap()
            .unit(Role::Guard);
        let common = [
            ("Id", V::from(unit.as_str())),
            ("Transient", V::from(true)),
            ("BindsTo", V::from(Vec::<String>::new())),
            ("PartOf", V::from(Vec::<String>::new())),
        ]
        .into_iter()
        .map(|(k, v)| (k.into(), v.try_into().unwrap()))
        .collect();
        let group = format!("/system.slice/{unit}");
        let scope = [
            ("ControlGroup", V::from(group.as_str())),
            ("KillMode", V::from("control-group")),
            ("KillSignal", V::from(libc::SIGKILL)),
            ("TimeoutStopUSec", V::from(2_000_000u64)),
            ("SendSIGHUP", V::from(false)),
            ("Delegate", V::from(false)),
            ("Slice", V::from("system.slice")),
            ("SendSIGKILL", V::from(true)),
        ]
        .into_iter()
        .map(|(k, v)| (k.into(), v.try_into().unwrap()))
        .collect();
        (unit, common, scope)
    }
    #[test]
    fn actual_scope_policy_readback_rejects_wrong_missing_and_mistyped_properties() {
        use zbus::Variant as V;
        let (unit, common, scope) = scope_fixture();
        assert_eq!(verify_scope_properties(&unit, common, scope), Ok(()));
        for (name, value) in [
            ("KillMode", V::from("process")),
            ("KillSignal", V::from(libc::SIGTERM)),
            ("TimeoutStopUSec", V::from(90_000_000u64)),
            ("SendSIGHUP", V::from(true)),
            ("Delegate", V::from(true)),
            ("Slice", V::from("user.slice")),
            ("SendSIGKILL", V::from(false)),
        ] {
            let (unit, common, mut scope) = scope_fixture();
            scope.insert(name.into(), value.try_into().unwrap());
            assert_eq!(
                verify_scope_properties(&unit, common, scope),
                Err(Error::CgroupMismatch),
                "{name}"
            );
            let (unit, common, mut scope) = scope_fixture();
            scope.remove(name);
            assert_eq!(
                verify_scope_properties(&unit, common, scope),
                Err(Error::CgroupMismatch),
                "missing {name}"
            );
            let (unit, common, mut scope) = scope_fixture();
            scope.insert(
                name.into(),
                V::from(Vec::<String>::new()).try_into().unwrap(),
            );
            assert_eq!(
                verify_scope_properties(&unit, common, scope),
                Err(Error::CgroupMismatch),
                "mistyped {name}"
            );
        }
        for (name, value) in [
            ("Id", V::from("foreign.scope")),
            ("Transient", V::from(false)),
            ("BindsTo", V::from(vec!["foreign.service"])),
            ("PartOf", V::from(vec!["foreign.service"])),
        ] {
            let (unit, mut common, scope) = scope_fixture();
            common.insert(name.into(), value.try_into().unwrap());
            assert_eq!(
                verify_scope_properties(&unit, common, scope),
                Err(Error::CgroupMismatch),
                "{name}"
            );
        }
        let (unit, mut common, mut scope) = scope_fixture();
        // ControlGroup belongs to Scope, not generic Unit; wrong-interface
        // replies must never accidentally supply this authority.
        common.insert("ControlGroup".into(), scope.remove("ControlGroup").unwrap());
        assert_eq!(
            verify_scope_properties(&unit, common, scope),
            Err(Error::CgroupMismatch)
        );
    }
    #[test]
    fn transient_scope_request_transfers_exact_pidfd_and_never_numeric_pid() {
        let pidfd = rustix::process::pidfd_open(
            rustix::process::Pid::from_raw(std::process::id() as i32).unwrap(),
            rustix::process::PidfdFlags::NONBLOCK,
        )
        .unwrap();
        let properties = transient_scope_properties(pidfd.as_fd());
        assert!(properties.iter().all(|(name, _)| *name != "PIDs"));
        let fds = properties
            .iter()
            .find(|(name, _)| *name == "PIDFDs")
            .unwrap();
        assert_eq!(fds.1.value_signature().to_string(), "ah");
        let auxiliary: Vec<(&str, Vec<(&str, zbus::Variant<'_>)>)> = vec![];
        let message = zbus::Message::method_call("/org/freedesktop/systemd1", "StartTransientUnit")
            .build(&("vpr-test.scope", "fail", properties, auxiliary))
            .unwrap();
        assert_eq!(message.header().unix_fds(), Some(1));
        assert_eq!(message.data().fds().len(), 1);
        assert_eq!(
            Identity::of(&pidfd).unwrap(),
            Identity::of(&message.data().fds()[0]).unwrap()
        );
        let fd = message.data().fds()[0].as_fd();
        use std::os::fd::AsRawFd;
        let info =
            std::fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd())).unwrap();
        assert!(
            info.lines()
                .any(|line| line == format!("Pid:\t{}", std::process::id()))
        );
    }
    #[test]
    fn manager_connection_requires_both_pid1_and_root_bus_credentials() {
        use zbus::fdo::ConnectionCredentials;
        assert_eq!(
            manager_credentials(
                &ConnectionCredentials::default()
                    .set_process_id(1)
                    .set_unix_user_id(0)
            ),
            Ok(())
        );
        for credentials in [
            ConnectionCredentials::default(),
            ConnectionCredentials::default().set_process_id(1),
            ConnectionCredentials::default().set_unix_user_id(0),
            ConnectionCredentials::default()
                .set_process_id(2)
                .set_unix_user_id(0),
            ConnectionCredentials::default()
                .set_process_id(1)
                .set_unix_user_id(1),
        ] {
            assert_eq!(
                manager_credentials(&credentials),
                Err(Error::ProcessChanged)
            );
        }
    }
}
