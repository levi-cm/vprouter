//! Privileged `ladder_lab` (harness = false, `--ignored` only): the widened A5
//! `PublicAudit` over REAL kernel evidence, including a real `tailscale0`.
//!
//! What this target adds to `activation_lab`, which it drives:
//!
//! 1. The non-persistent TUN the daemon-shape grammar demands. A pinned
//!    daemon's `tailscale0` must report `IFLA_TUN_PERSIST = 0`, `PI = 0` and
//!    `VNET_HDR = 1` (`vprouter_network::project::fixed_tun_info`), which
//!    `ip tuntap add` cannot produce: some process has to hold the descriptor.
//!    That is one `ioctl(TUNSETIFF)`, and `vprouter-network` is
//!    `forbid(unsafe_code)`, so the hook is supplied by this target's runner
//!    (`ladder_lab_main.rs`, since `attachment.rs` is `forbid(unsafe_code)`
//!    too) and called on a thread joined into the chain's disposable DATA
//!    namespace.
//! 2. The launch-side half of WP-R: each real evidence/baseline pair is put
//!    into a real widened [`PublicAudit`] and re-judged HERE, in the crate
//!    that owns `audit.rs`, with exactly the calls `PublicStructure::{audit,
//!    pin, verify, health}` make - after every holder, `BoundLinks`,
//!    `HostAuthority` and `Enforcement` of the collecting chain is gone. That
//!    is the position the operational continuation is in, and the reason the
//!    audit was widened to carry its evidence at all.
//!
//! NOT reached here, and NOT faked (see the WP-R report): `PublicStructure`
//! itself, because an `ActivatedOwner` can only be built by
//! `PendingActivation::with_driver`, which is private to
//! `attachment/operational/activation.rs`; and every O2-O5 fault case, because
//! they need a real `Unenrolled` daemon, which needs the pinned tailscaled
//! image and an admissible host.
use super::super::super::kernel::activation::PublicAudit;
use vprouter_network::activation_lab::{LadderPair, TunHook, ladder_chain};

type LabResult<T> = std::result::Result<T, String>;

fn case(name: &str, detail: &str) {
    println!("{{\"case\":\"{name}\",\"result\":\"pass\",\"detail\":\"{detail}\"}}");
}
fn not_run(name: &str, detail: &str) {
    println!("{{\"case\":\"{name}\",\"result\":\"NOT_RUN\",\"detail\":\"{detail}\"}}");
}
fn digest_of(evidence: &vprouter_network::PublicEvidence) -> [u8; 32] {
    use sha2::Digest;
    // Stands in for `kernel::audit_public`'s digest over the same public
    // observation: a pure function of the evidence, so structural drift
    // changes it and `PublicStructure`'s digest fence would fire.
    sha2::Sha256::digest(format!("{evidence:?}").as_bytes()).into()
}

/// The launch-side verdicts over one real pair, through a real widened audit.
///
/// Every call below is the body of a `PublicStructure` method with its fences
/// (digest, two-second window, `pristine()`) already satisfied: `audit` for
/// O1, `pin` for O3, `verify` for O4 and `health` for O5.
fn judge(pair: &LadderPair) -> LabResult<()> {
    let digest = digest_of(&pair.evidence);
    let audit = PublicAudit::lab_observed(
        digest,
        pair.evidence.observed_at(),
        pair.baseline.clone(),
        pair.evidence.clone(),
    );
    if audit.digest() != digest || audit.observed_at() != pair.evidence.observed_at() {
        return Err("the audit lost its digest or its observation anchor".into());
    }
    if audit.clone() != audit {
        return Err("a cloned audit is not equal to itself".into());
    }
    let public = audit
        .public()
        .ok_or("a widened audit must carry its evidence")?;
    if public.evidence() != &pair.evidence {
        return Err("the audit altered the evidence it carries".into());
    }
    let (base, evidence) = (public.baseline(), public.evidence());
    let daemon = pair.daemon.as_ref();
    // `Structure::audit` (O1): the A4 bootstrap verdict. It holds before a
    // daemon exists and MUST refuse once one has put a TUN in DATA.
    match (base.audit_observed(evidence), daemon.is_some()) {
        (Ok(_), false) | (Err(vprouter_network::Error::DataDrift), true) => (),
        (got, _) => return Err(format!("{} audit_observed: {got:?}", pair.stage)),
    }
    // `Structure::pin` (O3) over two agreeing samples, then `verify` (O4) and
    // `health` (O5) over the shape it pinned.
    match (base.pin_daemon_observed(evidence, None), daemon.is_some()) {
        (Err(vprouter_network::Error::DataDrift), false) => (),
        (Err(e), _) => return Err(format!("{} pin_daemon_observed: {e:?}", pair.stage)),
        (Ok(_), false) => {
            return Err(format!("{}: pinned a daemon with no TUN", pair.stage));
        }
        (Ok(pinned), true) => {
            base.audit_daemon_observed(evidence, &pinned)
                .map_err(|e| format!("verify: {e:?}"))?;
            // O5's health verdict also needs a last handshake inside the
            // 180s horizon; a synthetic device has no peer to handshake with,
            // so its typed refusal is the honest outcome, not a failure.
            match base.audit_daemon_observed_health(evidence, &pinned) {
                Ok((anchor, age)) if anchor == evidence.observed_at() && age.is_finite() => (),
                Err(vprouter_network::Error::Drifted) => not_run(
                    "launch_judges_daemon_health",
                    "no handshake: a synthetic WireGuard device never handshakes",
                ),
                other => return Err(format!("health: {other:?}")),
            }
            // The shape the collecting chain pinned is the shape pinned here.
            let same = daemon.ok_or("daemon")?;
            base.audit_daemon_observed(evidence, same)
                .map_err(|e| format!("verify against the chain's pin: {e:?}"))?;
        }
    }
    let age = vprouter_core::health::boot_seconds() - evidence.observed_at();
    case(
        &format!("launch_judges_{}", pair.stage),
        &format!(
            "{} samples re-judged after the chain ended, {age:.3}s after collection",
            evidence.samples()
        ),
    );
    Ok(())
}

/// A synthesized audit carries no evidence, so it can project nothing: this is
/// the `LaunchUnavailable` refusal `PublicStructure::observed` returns for a
/// fake driver, and the reason the fallback is never a tainting read.
fn judge_refuses_without_evidence() -> LabResult<()> {
    let audit = PublicAudit::lab([9; 32], 1.5);
    if audit.public().is_some() || audit.evidence().is_some() {
        return Err("a lab audit must carry no evidence".into());
    }
    case(
        "launch_refuses_without_evidence",
        "a synthesized audit projects nothing and can pin nothing",
    );
    Ok(())
}

fn percentile(sorted: &[u64], p: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let last = sorted.len() - 1;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let index = ((p * last as f64).round() as usize).min(last);
    sorted[index]
}

pub(crate) fn run(tun: TunHook<'_>) -> LabResult<()> {
    if !rustix::process::geteuid().is_root() {
        return Err("ladder_lab must run as uid 0 inside a disposable user+net namespace".into());
    }
    let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    println!("ladder_lab: loadavg before {}", load.trim());
    let (evidence, pairs) = ladder_chain(tun)?;
    println!("ladder_lab: chain {evidence:?}");
    if pairs.len() != 2 {
        return Err(format!(
            "{} evidence pairs; want the bootstrap and the daemon shape",
            pairs.len()
        ));
    }
    if digest_of(&pairs[0].evidence) == digest_of(&pairs[1].evidence) {
        return Err("a daemon-shaped DATA namespace digested the same as the bootstrap".into());
    }
    for pair in &pairs {
        judge(pair)?;
    }
    judge_refuses_without_evidence()?;
    if !vprouter_core::secret_boundary::pristine() {
        return Err("the lab tainted its own process".into());
    }
    let mut micros = evidence.ladder_micros.clone();
    micros.sort_unstable();
    println!(
        "ladder_lab: two-sample collections n={} p50={}us p99={}us max={}us \
         (wall time of a WHOLE collection: host + transport metadata and two \
         confined DATA samples; the 5ms SAMPLE_BUDGET is per observation_lab \
         sample, reported separately)",
        micros.len(),
        percentile(&micros, 0.5),
        percentile(&micros, 0.99),
        micros.last().copied().unwrap_or(0),
    );
    println!(
        "ladder_lab: loadavg after {}",
        std::fs::read_to_string("/proc/loadavg")
            .unwrap_or_default()
            .trim()
    );
    not_run(
        "unenrolled_park_with_a_real_daemon",
        "no pinned tailscaled image is reviewable on this host and O3's \
         gateway container is refused at admission (iptables 1.8.11 legacy, \
         host_firewall_legacy_unsupported); never bypassed",
    );
    not_run(
        "o2_o5_fault_cases",
        "monitor kill, guard SIGSTOP, stale lease and replay all need a live \
         OperationalExit, which needs that same daemon and an enrollment",
    );
    println!("ladder_lab: passed");
    Ok(())
}
