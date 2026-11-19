#![forbid(unsafe_code)]
mod service;

use clap::{Parser, Subcommand, error::ErrorKind};
use serde_json::{Value, json};
use service::Runtime;
use std::{path::PathBuf, process::ExitCode};
use vprouter_linux::{
    Error, Result, capabilities, failure, host, load_configuration, load_public_configuration,
    migration, storage,
};

#[derive(Parser)]
#[command(
    version,
    about = "Read-only native vprouter preparation; activation is unavailable"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// Validate schema, protected profiles and observational host prerequisites.
    Validate {
        #[arg(long)]
        config: PathBuf,
    },
    /// Report the owner's published status. Public-only and entirely passive.
    Status {
        #[arg(long)]
        config: PathBuf,
        /// Emit the machine-readable document instead of a short summary.
        #[arg(long)]
        json: bool,
    },
    /// Ask the running owner for exactly one fresh sample over control.sock.
    Probe {
        #[arg(long)]
        config: PathBuf,
        /// Emit the machine-readable document instead of a short summary.
        #[arg(long)]
        json: bool,
    },
    /// Per-exit operations.
    Exit {
        #[command(subcommand)]
        command: ExitCommand,
    },
    /// Inspect legacy metadata or produce a non-applicable review plan.
    Migrate {
        #[command(subcommand)]
        command: Migration,
    },
    /// Emit a sanitized support report and unperformed acceptance manifest.
    Diagnose {
        #[arg(long)]
        config: PathBuf,
    },
}
#[derive(Subcommand)]
enum ExitCommand {
    /// Hand one exit's Tailscale auth key to the owner as a file descriptor.
    ///
    /// The file is checked by `fstat` only and is never read by this process:
    /// the key cannot appear in argv, the environment, the logs or the output.
    Enroll {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        exit: String,
        /// A root-owned, 0600 or 0400 regular file holding the auth key.
        #[arg(long)]
        auth_key_file: PathBuf,
        /// Emit the machine-readable result instead of a short summary.
        #[arg(long)]
        json: bool,
    },
}
#[derive(Subcommand)]
enum Migration {
    Inspect {
        #[arg(long)]
        legacy_config: PathBuf,
    },
    Plan {
        #[arg(long)]
        legacy_config: PathBuf,
        #[arg(long)]
        site: String,
        #[arg(long)]
        expected_server: String,
        #[arg(long)]
        deployment_id: String,
        /// Create a new root-owned 0600 review artifact; never overwrite.
        #[arg(long)]
        output: Option<PathBuf>,
    },
}

/// What the CLI prints. Machine output stays a single compact JSON document,
/// as every existing consumer expects; the short human rendering is only ever
/// reached by omitting `--json` on `status`, `probe` or `exit enroll`.
enum Output {
    Json(Value),
    Text(String),
}
impl Output {
    fn emit(&self) {
        match self {
            Self::Json(value) => println!("{value}"),
            // The text rendering already ends in a newline.
            Self::Text(text) => print!("{text}"),
        }
    }
}
fn render(as_json: bool, value: Value, text: String) -> Output {
    if as_json {
        Output::Json(value)
    } else {
        Output::Text(text)
    }
}

async fn execute(cli: Cli) -> Result<(Output, u8)> {
    match cli.command {
        Command::Validate { config } => {
            let cfg = load_configuration(&config)?;
            let preflight = host::preflight(&cfg).await;
            let failed = preflight
                .checks
                .iter()
                .any(|check| check.state == host::CheckState::Fail);
            Ok((
                Output::Json(
                    json!({"ok":!failed,"reason":if failed {Some("preflight_failed")} else {None},"schema_valid":true,"host_supported":preflight.host_supported,"activation_ready":false,"exit_count":cfg.exits().len(),"preflight":preflight,"capabilities":capabilities()}),
                ),
                if failed { 2 } else { 0 },
            ))
        }
        // `status`, `probe` and `exit enroll` are public-only: they use
        // `load_public_configuration` (structure only, no profile read), so
        // they never cross the secret boundary. They also report no host
        // preflight, because that needs the profile-validated configuration;
        // `validate` and `diagnose` remain the commands that report it.
        Command::Status { config, json } => {
            let cfg = load_public_configuration(&config)?;
            let observation = Runtime::production().status(&cfg);
            Ok((
                render(json, observation.json(), observation.text()),
                observation.code(),
            ))
        }
        Command::Probe { config, json } => {
            let cfg = load_public_configuration(&config)?;
            let observation = Runtime::production().probe(&cfg);
            Ok((
                render(json, observation.json(), observation.text()),
                observation.code(),
            ))
        }
        Command::Exit {
            command:
                ExitCommand::Enroll {
                    config,
                    exit,
                    auth_key_file,
                    json,
                },
        } => {
            let cfg = load_public_configuration(&config)?;
            let outcome = Runtime::production().enroll(&cfg, &exit, &auth_key_file);
            Ok((render(json, outcome.json(), outcome.text()), outcome.code()))
        }
        Command::Diagnose { config } => {
            let cfg = load_configuration(&config)?;
            Ok((
                Output::Json(
                    json!({"ok":false,"reason":"verification_incomplete","activation_ready":false,"capabilities":capabilities(),"preflight":host::preflight(&cfg).await,"acceptance":host::acceptance_manifest()}),
                ),
                2,
            ))
        }
        Command::Migrate {
            command: Migration::Inspect { legacy_config },
        } => {
            let (legacy, _) = migration::load_legacy(&legacy_config)?;
            let inspection = migration::inspect(legacy).await;
            let complete = inspection.container_inventory_reason.is_none()
                && inspection.release_inventory_reason.is_none()
                && inspection.profile_identity.metadata.is_some()
                && inspection.state_identity.metadata.is_some()
                && inspection.compose_release.directory.metadata.is_some()
                && inspection
                    .compose_release
                    .files
                    .iter()
                    .all(|file| file.sha256.is_some())
                && inspection.releases.iter().all(|release| {
                    release.directory.metadata.is_some()
                        && release.files.iter().all(|file| file.sha256.is_some())
                })
                && inspection.unit_files.iter().any(|f| f.sha256.is_some());
            let mut result = migration::inspection_json(inspection);
            result["ok"] = json!(complete);
            if !complete {
                result["reason"] = json!("inspection_incomplete");
            }
            Ok((Output::Json(result), if complete { 0 } else { 2 }))
        }
        Command::Migrate {
            command:
                Migration::Plan {
                    legacy_config,
                    site,
                    expected_server,
                    deployment_id,
                    output,
                },
        } => {
            let (legacy, bytes) = migration::load_legacy(&legacy_config)?;
            let inspection = migration::inspect(legacy).await;
            let plan = migration::plan(
                &legacy_config,
                &bytes,
                &inspection,
                &site,
                &expected_server,
                &deployment_id,
            )?;
            if let Some(output) = output {
                let bytes =
                    serde_json::to_vec_pretty(&plan).map_err(|_| Error::InvalidConfiguration)?;
                storage::write_plan(&output, &bytes)?;
            }
            Ok((
                Output::Json(
                    json!({"ok":false,"reason":"plan_not_applicable","activation_ready":false,"plan":plan,"capabilities":capabilities()}),
                ),
                2,
            ))
        }
    }
}
#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) =>
        {
            // This is explicitly requested static help, never invalid argv text.
            print!("{error}");
            return ExitCode::SUCCESS;
        }
        Err(_) => {
            println!("{}", failure(Error::InvalidArguments));
            return ExitCode::from(2);
        }
    };
    // A failure is always machine-readable: an operator who asked for text
    // still gets the typed reason rather than a bare message.
    let (output, code) = match execute(cli).await {
        Ok(result) => result,
        Err(error) => (Output::Json(failure(error)), 2),
    };
    output.emit();
    ExitCode::from(code)
}
