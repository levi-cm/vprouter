//! Pure reconciliation (P55 §3.5) over journal × boot × scope population ×
//! container. Runs after journal replay, before any guard/executor fork.
//!
//! Invariant: **old processes are never adopted.** No outcome hands a
//! previous generation's guard, executor or container process to this owner;
//! the best case for surviving state is "wait for the old scopes to drain,
//! then restart the container under a fresh guard".
//!
//! | journal   | boot     | scopes      | container | outcome                         |
//! |-----------|----------|-------------|-----------|---------------------------------|
//! | ambiguous | *        | *           | *         | Blocked(ambiguous_resources)    |
//! | *         | *        | unreadable  | *         | Blocked(ambiguous_resources)    |
//! | *         | *        | *           | foreign   | Blocked(ambiguous_resources)    |
//! | none      | *        | populated   | *         | Blocked(ambiguous_resources)    |
//! | none      | *        | absent/quiet| absent    | Fresh                           |
//! | none      | *        | absent/quiet| stopped/running | RestartContainer (6b verifies the pair and object) |
//! | terminal/live | previous | populated | *       | Blocked (contradiction)         |
//! | terminal/live | previous | absent/quiet | *    | TerminalByReboot                |
//! | terminal  | same     | populated   | *         | WaitOldScopes; Blocked at deadline without proven drain |
//! | live      | same     | populated   | *         | WaitOldScopes{no kill}; Blocked at deadline |
//! | terminal/live | same | absent/quiet | stopped/running | RestartContainer         |
//! | terminal/live | same | absent/quiet | absent  | Fresh                           |
//!
//! `WaitOldScopes` is bounded by [`WAIT_OLD_SCOPES`]; once `deadline_passed`
//! is set the same inputs resolve to a terminal decision, so the owner never
//! waits forever.
use std::time::Duration;

/// Upper bound on waiting for a previous generation's scopes to drain: two
/// heartbeat periods, so an old guard that is still alive must have missed
/// its own heartbeat at least once before we act.
pub(crate) const WAIT_OLD_SCOPES: Duration = Duration::from_secs(90);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Journal {
    /// No durable record for this deployment.
    None,
    /// A proven completed terminal sequence. BeginTerminal alone is live.
    Terminal,
    /// The last record is a live (non-terminal) generation.
    Live,
    /// Torn, unreadable, foreign or mixed-generation records.
    Ambiguous,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Boot {
    /// Journal boot_id equals the current boot.
    Same,
    /// Journal was written in an earlier boot.
    Previous,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Scopes {
    /// No role scope exists.
    Absent,
    /// Role scopes exist but none is populated.
    Quiescent,
    /// At least one role scope still holds a process.
    Populated,
    /// Population could not be read (unpinned, foreign identity, EACCES).
    Unreadable,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Container {
    Absent,
    Stopped,
    Running,
    /// A container with our name/label but not our recorded id or image.
    Foreign,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Inputs {
    pub(crate) journal: Journal,
    pub(crate) boot: Boot,
    pub(crate) scopes: Scopes,
    pub(crate) container: Container,
    /// `WAIT_OLD_SCOPES` has elapsed since reconciliation first waited.
    pub(crate) deadline_passed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Outcome {
    /// Nothing to recover: create from scratch.
    Fresh,
    /// The journal's generation ended with the previous boot; record it
    /// terminal and start fresh (a surviving container is restarted, never
    /// adopted, by the lifecycle's create-or-start).
    TerminalByReboot,
    /// Same boot, old scopes still populated: wait at most until the bound.
    /// `kill_at_deadline` is only true when the journal proves the old
    /// generation already reached terminal (its processes are orphans).
    WaitOldScopes { kill_at_deadline: bool },
    /// Same boot, old scopes drained, container present: restart it under a
    /// fresh guard (same container_id, `Origin::ExistingAdmitted`).
    RestartContainer,
    /// Refuse to touch anything: `ambiguous_resources`.
    Blocked,
}

pub(crate) fn reconcile(i: Inputs) -> Outcome {
    use Outcome::*;
    if i.journal == Journal::Ambiguous
        || i.scopes == Scopes::Unreadable
        || i.container == Container::Foreign
    {
        return Blocked;
    }
    let populated = i.scopes == Scopes::Populated;
    match (i.journal, i.boot) {
        (Journal::None, _) => {
            if populated {
                Blocked
            } else if i.container != Container::Absent {
                RestartContainer
            } else {
                Fresh
            }
        }
        (Journal::Terminal | Journal::Live, Boot::Previous) => {
            // A previous boot's processes cannot be alive in this boot.
            if populated { Blocked } else { TerminalByReboot }
        }
        (journal, Boot::Same) => {
            if populated {
                let kill = journal == Journal::Terminal;
                // A deadline and a history classification are never native stop
                // authority. If an original scope is still populated at the
                // deadline, refuse until a recovery stop can prove its drain.
                if i.deadline_passed {
                    Blocked
                } else {
                    WaitOldScopes {
                        kill_at_deadline: kill,
                    }
                }
            } else if i.container == Container::Absent {
                Fresh
            } else {
                RestartContainer
            }
        }
        (Journal::Ambiguous, _) => Blocked,
    }
}

/// A wait belongs to the recorded boot and the original lifecycle scope set.
/// The manager may restart the owner at its 60 s readiness bound. Keep the
/// first observation in the deployment's private /run directory so another
/// invocation cannot renew the 90 s wait. This stamp only measures time.
pub(super) fn wait_elapsed(
    dir: &super::dir::RuntimeDir,
    key: &str,
    now: Duration,
) -> Result<bool, super::status::Blocked> {
    use super::status::Blocked::Ambiguous;
    const FILE: &str = "old-scopes-wait.json";
    #[derive(serde::Serialize, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Stamp {
        lifecycle_set: String,
        first_boottime: Duration,
    }
    // Serialize the first observation even if two manager invocations
    // overlap. A fresh open-file description releases the lock on return.
    let lock = rustix::fs::openat(
        dir.fd(),
        ".",
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|_| Ambiguous)?;
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive)
        .map_err(|_| Ambiguous)?;
    if let Some(bytes) = dir.read_small(FILE).map_err(|_| Ambiguous)? {
        let stamp: Stamp = serde_json::from_slice(&bytes).map_err(|_| Ambiguous)?;
        if !super::super::spec::digest(&stamp.lifecycle_set) {
            return Err(Ambiguous);
        }
        if stamp.lifecycle_set == key {
            let age = now.checked_sub(stamp.first_boottime).ok_or(Ambiguous)?;
            return Ok(age >= WAIT_OLD_SCOPES);
        }
    }
    let bytes = serde_json::to_vec(&Stamp {
        lifecycle_set: key.into(),
        first_boottime: now,
    })
    .map_err(|_| Ambiguous)?;
    dir.write_atomic(FILE, &bytes, 0o600)
        .map_err(|_| Ambiguous)?;
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    const JOURNALS: [Journal; 4] = [
        Journal::None,
        Journal::Terminal,
        Journal::Live,
        Journal::Ambiguous,
    ];
    const BOOTS: [Boot; 2] = [Boot::Same, Boot::Previous];
    const SCOPES: [Scopes; 4] = [
        Scopes::Absent,
        Scopes::Quiescent,
        Scopes::Populated,
        Scopes::Unreadable,
    ];
    const CONTAINERS: [Container; 4] = [
        Container::Absent,
        Container::Stopped,
        Container::Running,
        Container::Foreign,
    ];

    fn all() -> Vec<Inputs> {
        let mut v = Vec::new();
        for journal in JOURNALS {
            for boot in BOOTS {
                for scopes in SCOPES {
                    for container in CONTAINERS {
                        for deadline_passed in [false, true] {
                            v.push(Inputs {
                                journal,
                                boot,
                                scopes,
                                container,
                                deadline_passed,
                            });
                        }
                    }
                }
            }
        }
        v
    }

    /// Independent restatement of the table in the module docs, row by row.
    fn expected(i: Inputs) -> Outcome {
        use Outcome::*;
        let quiet = matches!(i.scopes, Scopes::Absent | Scopes::Quiescent);
        if i.journal == Journal::Ambiguous {
            return Blocked;
        }
        if i.scopes == Scopes::Unreadable {
            return Blocked;
        }
        if i.container == Container::Foreign {
            return Blocked;
        }
        if i.journal == Journal::None {
            return match (quiet, i.container) {
                (false, _) => Blocked,
                (true, Container::Absent) => Fresh,
                (true, _) => RestartContainer,
            };
        }
        if i.boot == Boot::Previous {
            return if quiet { TerminalByReboot } else { Blocked };
        }
        if !quiet {
            return match (i.journal, i.deadline_passed) {
                (Journal::Terminal, false) => WaitOldScopes {
                    kill_at_deadline: true,
                },
                (_, false) => WaitOldScopes {
                    kill_at_deadline: false,
                },
                (_, true) => Blocked,
            };
        }
        match i.container {
            Container::Absent => Fresh,
            _ => RestartContainer,
        }
    }

    #[test]
    fn table_is_exhaustive_and_matches_the_documented_rows() {
        let inputs = all();
        assert_eq!(inputs.len(), 4 * 2 * 4 * 4 * 2);
        let mut seen = std::collections::HashSet::new();
        for i in inputs {
            let got = reconcile(i);
            assert_eq!(got, expected(i), "{i:?}");
            seen.insert(got);
        }
        // Every outcome is reachable.
        for outcome in [
            Outcome::Fresh,
            Outcome::TerminalByReboot,
            Outcome::WaitOldScopes {
                kill_at_deadline: true,
            },
            Outcome::WaitOldScopes {
                kill_at_deadline: false,
            },
            Outcome::RestartContainer,
            Outcome::Blocked,
        ] {
            assert!(seen.contains(&outcome), "{outcome:?} unreachable");
        }
    }

    #[test]
    fn wait_deadline_survives_reopen_and_only_a_new_generation_gets_a_new_window() {
        use super::super::dir::{
            RuntimeDir,
            tests::{D, Scratch},
        };
        let scratch = Scratch::new("wait");
        let dir = || RuntimeDir::at(&scratch.runtime(), D).unwrap();
        let key = "a".repeat(64);
        let start = Duration::from_secs(100);
        assert_eq!(wait_elapsed(&dir(), &key, start), Ok(false));
        assert_eq!(
            wait_elapsed(
                &dir(),
                &key,
                start + WAIT_OLD_SCOPES - Duration::from_nanos(1)
            ),
            Ok(false)
        );
        assert_eq!(
            wait_elapsed(&dir(), &key, start + WAIT_OLD_SCOPES),
            Ok(true)
        );
        assert_eq!(
            wait_elapsed(&dir(), &key, Duration::ZERO),
            Err(super::super::status::Blocked::Ambiguous)
        );
        assert_eq!(
            wait_elapsed(&dir(), &"b".repeat(64), start + WAIT_OLD_SCOPES),
            Ok(false)
        );
        dir()
            .write_atomic("old-scopes-wait.json", b"{", 0o600)
            .unwrap();
        assert_eq!(
            wait_elapsed(&dir(), &key, start),
            Err(super::super::status::Blocked::Ambiguous)
        );
    }

    #[test]
    fn invariants_hold_for_every_input() {
        for i in all() {
            let got = reconcile(i);
            // Never adopt: a populated scope never yields a start or restart.
            if i.scopes == Scopes::Populated {
                assert!(
                    matches!(got, Outcome::Blocked | Outcome::WaitOldScopes { .. }),
                    "{i:?} -> {got:?}"
                );
            }
            // Only a terminal journal ever authorizes killing old scopes.
            if let Outcome::WaitOldScopes {
                kill_at_deadline: true,
            } = got
            {
                assert_eq!(i.journal, Journal::Terminal);
                assert_eq!(i.boot, Boot::Same);
            }
            // Bounded: no generation waits again at or after the deadline.
            if i.deadline_passed {
                assert!(!matches!(got, Outcome::WaitOldScopes { .. }), "{i:?}");
            }
            // Anything unreadable or foreign blocks.
            if i.journal == Journal::Ambiguous
                || i.scopes == Scopes::Unreadable
                || i.container == Container::Foreign
            {
                assert_eq!(got, Outcome::Blocked);
            }
            // A restart needs a staged object and no old-boot journal.
            if got == Outcome::RestartContainer {
                assert!(matches!(
                    i.container,
                    Container::Stopped | Container::Running
                ));
                assert!(i.journal == Journal::None || i.boot == Boot::Same);
            }
        }
        assert_eq!(WAIT_OLD_SCOPES, Duration::from_secs(90));
    }
}
