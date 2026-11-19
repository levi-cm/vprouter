//! Strict argv grammar:
//!
//! ```text
//! vprouter-owner run    --manager {systemd,runit} --deployment <64-hex>
//! vprouter-owner check  --manager {systemd,runit} --deployment <64-hex>
//! vprouter-owner finish --manager systemd         --deployment <64-hex>
//! vprouter-owner finish --manager runit           --deployment <64-hex> <code> <status>
//! ```
//!
//! Flags take a separate value (`--flag value`, never `--flag=value`), each
//! appears exactly once, and the order of the two flags is free. Positionals
//! are accepted only as the runit `./finish "$1" "$2"` pair, after both flags.
//! Argv never carries a secret, a path or a profile.
use super::super::supervision::ManagerKind;
use std::ffi::OsString;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Argv {
    pub(super) command: Command,
    pub(super) manager: ManagerKind,
    /// `deployment_digest(deployment_id)`: 64 lowercase hex.
    pub(super) deployment: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Command {
    Run,
    Check,
    /// runit passes runsv's `"$1" "$2"`; systemd passes nothing.
    Finish(Option<FinishArgs>),
}

/// The raw runsv `./finish` pair, shape-checked only. WP-A's
/// `runit::parse_finish_args` owns the meaning (see `manager.rs`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FinishArgs {
    pub(crate) code: String,
    pub(crate) status: String,
}
impl FinishArgs {
    pub(crate) fn as_array(&self) -> [&str; 2] {
        [&self.code, &self.status]
    }
}

/// Typed argv refusal. Nothing from argv is ever echoed back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ArgvRefusal {
    MissingCommand,
    UnknownCommand,
    NotUtf8,
    UnknownFlag,
    DuplicateFlag,
    MissingValue,
    MissingManager,
    MissingDeployment,
    InvalidManager,
    InvalidDeployment,
    UnexpectedPositional,
    InvalidFinishArgs,
}
impl ArgvRefusal {
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::MissingCommand => "missing_command",
            Self::UnknownCommand => "unknown_command",
            Self::NotUtf8 => "not_utf8",
            Self::UnknownFlag => "unknown_flag",
            Self::DuplicateFlag => "duplicate_flag",
            Self::MissingValue => "missing_value",
            Self::MissingManager => "missing_manager",
            Self::MissingDeployment => "missing_deployment",
            Self::InvalidManager => "invalid_manager",
            Self::InvalidDeployment => "invalid_deployment",
            Self::UnexpectedPositional => "unexpected_positional",
            Self::InvalidFinishArgs => "invalid_finish_args",
        }
    }
}

pub(crate) fn deployment_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// runsv passes a decimal exit code (or -1) and a wait-status byte.
fn finish_number(value: &str) -> bool {
    let digits = value.strip_prefix('-').unwrap_or(value);
    !digits.is_empty() && digits.len() <= 4 && digits.bytes().all(|c| c.is_ascii_digit())
}

/// `args` excludes argv[0].
pub(super) fn parse(args: &[OsString]) -> Result<Argv, ArgvRefusal> {
    let mut words = Vec::with_capacity(args.len());
    for arg in args {
        words.push(arg.to_str().ok_or(ArgvRefusal::NotUtf8)?);
    }
    let (command, rest) = words.split_first().ok_or(ArgvRefusal::MissingCommand)?;
    let command = match *command {
        "run" => Command::Run,
        "check" => Command::Check,
        "finish" => Command::Finish(None),
        _ => return Err(ArgvRefusal::UnknownCommand),
    };
    let mut manager = None;
    let mut deployment = None;
    let mut positionals = Vec::new();
    let mut index = 0;
    while index < rest.len() {
        let word = rest[index];
        let slot = match word {
            "--manager" => &mut manager,
            "--deployment" => &mut deployment,
            flag if flag.starts_with('-') && !finish_number(flag) => {
                return Err(ArgvRefusal::UnknownFlag);
            }
            positional => {
                positionals.push(positional);
                index += 1;
                continue;
            }
        };
        // Flags are only valid before any positional.
        if !positionals.is_empty() {
            return Err(ArgvRefusal::UnexpectedPositional);
        }
        if slot.is_some() {
            return Err(ArgvRefusal::DuplicateFlag);
        }
        let value = *rest.get(index + 1).ok_or(ArgvRefusal::MissingValue)?;
        if value.starts_with("--") {
            return Err(ArgvRefusal::MissingValue);
        }
        *slot = Some(value);
        index += 2;
    }
    let manager = ManagerKind::parse(manager.ok_or(ArgvRefusal::MissingManager)?)
        .map_err(|_| ArgvRefusal::InvalidManager)?;
    let deployment = deployment.ok_or(ArgvRefusal::MissingDeployment)?;
    if !deployment_digest(deployment) {
        return Err(ArgvRefusal::InvalidDeployment);
    }
    let command = match (command, manager, positionals.as_slice()) {
        (command, _, []) if command != Command::Finish(None) => command,
        (Command::Finish(None), ManagerKind::Systemd, []) => Command::Finish(None),
        (Command::Finish(None), ManagerKind::Runit, [code, status]) => {
            if !finish_number(code) || !finish_number(status) {
                return Err(ArgvRefusal::InvalidFinishArgs);
            }
            Command::Finish(Some(FinishArgs {
                code: (*code).into(),
                status: (*status).into(),
            }))
        }
        (Command::Finish(None), ManagerKind::Runit, _) => {
            return Err(ArgvRefusal::InvalidFinishArgs);
        }
        _ => return Err(ArgvRefusal::UnexpectedPositional),
    };
    Ok(Argv {
        command,
        manager,
        deployment: deployment.into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const D: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn p(words: &[&str]) -> Result<Argv, ArgvRefusal> {
        parse(&words.iter().map(OsString::from).collect::<Vec<_>>())
    }

    #[test]
    fn accepts_the_exact_grammar() {
        for (cmd, expect) in [("run", Command::Run), ("check", Command::Check)] {
            for manager in ["systemd", "runit"] {
                let got = p(&[cmd, "--manager", manager, "--deployment", D]).unwrap();
                assert_eq!(got.command, expect);
                assert_eq!(got.deployment, D);
                // Flag order is free.
                assert_eq!(
                    p(&[cmd, "--deployment", D, "--manager", manager]).unwrap(),
                    got
                );
            }
        }
        assert_eq!(
            p(&["finish", "--manager", "systemd", "--deployment", D])
                .unwrap()
                .command,
            Command::Finish(None)
        );
        let runit = p(&[
            "finish",
            "--manager",
            "runit",
            "--deployment",
            D,
            "-1",
            "15",
        ])
        .unwrap();
        assert_eq!(
            runit.command,
            Command::Finish(Some(FinishArgs {
                code: "-1".into(),
                status: "15".into()
            }))
        );
        assert_eq!(runit.manager, ManagerKind::Runit);
    }

    #[test]
    fn refuses_unknown_missing_duplicate_and_malformed() {
        use ArgvRefusal::*;
        let cases: &[(&[&str], ArgvRefusal)] = &[
            (&[], MissingCommand),
            (&["serve"], UnknownCommand),
            (
                &["RUN", "--manager", "runit", "--deployment", D],
                UnknownCommand,
            ),
            (&["run", "--deployment", D], MissingManager),
            (&["run", "--manager", "runit"], MissingDeployment),
            (&["run", "--manager"], MissingValue),
            (&["run", "--manager", "--deployment", D], MissingValue),
            (
                &[
                    "run",
                    "--manager",
                    "runit",
                    "--manager",
                    "runit",
                    "--deployment",
                    D,
                ],
                DuplicateFlag,
            ),
            (
                &[
                    "run",
                    "--manager",
                    "runit",
                    "--deployment",
                    D,
                    "--deployment",
                    D,
                ],
                DuplicateFlag,
            ),
            (&["run", "--manager=runit", "--deployment", D], UnknownFlag),
            (
                &[
                    "run",
                    "--manager",
                    "runit",
                    "--deployment",
                    D,
                    "--config",
                    "/x",
                ],
                UnknownFlag,
            ),
            (
                &["run", "--manager", "openrc", "--deployment", D],
                InvalidManager,
            ),
            (
                &["run", "--manager", "runit", "--deployment", "abc"],
                InvalidDeployment,
            ),
            (
                &[
                    "run",
                    "--manager",
                    "runit",
                    "--deployment",
                    &D.to_uppercase(),
                ],
                InvalidDeployment,
            ),
            (
                &["run", "--manager", "runit", "--deployment", &D[..63]],
                InvalidDeployment,
            ),
            (
                &["run", "--manager", "runit", "--deployment", D, "x"],
                UnexpectedPositional,
            ),
            (
                &["check", "--manager", "runit", "--deployment", D, "0", "0"],
                UnexpectedPositional,
            ),
            (
                &[
                    "finish",
                    "--manager",
                    "systemd",
                    "--deployment",
                    D,
                    "0",
                    "0",
                ],
                UnexpectedPositional,
            ),
            (
                &["finish", "--manager", "runit", "--deployment", D],
                InvalidFinishArgs,
            ),
            (
                &["finish", "--manager", "runit", "--deployment", D, "0"],
                InvalidFinishArgs,
            ),
            (
                &[
                    "finish",
                    "--manager",
                    "runit",
                    "--deployment",
                    D,
                    "0",
                    "0",
                    "0",
                ],
                InvalidFinishArgs,
            ),
            (
                &["finish", "--manager", "runit", "--deployment", D, "x", "0"],
                InvalidFinishArgs,
            ),
            (
                &[
                    "finish",
                    "--manager",
                    "runit",
                    "--deployment",
                    D,
                    "123456",
                    "0",
                ],
                InvalidFinishArgs,
            ),
            // Flags after a positional are refused.
            (
                &["finish", "0", "--manager", "runit", "--deployment", D],
                UnexpectedPositional,
            ),
        ];
        for (words, expect) in cases {
            assert_eq!(p(words), Err(*expect), "{words:?}");
        }
    }

    #[test]
    fn refuses_non_utf8() {
        use std::os::unix::ffi::OsStringExt;
        let args = vec![
            OsString::from("run"),
            OsString::from("--manager"),
            OsString::from_vec(vec![0xff, 0xfe]),
        ];
        assert_eq!(parse(&args), Err(ArgvRefusal::NotUtf8));
    }
}
