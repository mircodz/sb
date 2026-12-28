use std::ffi::OsString;
use std::io;
use std::path::PathBuf;
use std::process::{ExitCode, ExitStatus};

use clap::{Args, Parser};

#[cfg(any(target_os = "macos", target_os = "linux"))]
mod audit;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod broker;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod network;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod policy;

#[derive(Args)]
struct Options {
    /// Directory in which to start the command
    #[arg(long)]
    workspace: PathBuf,
    /// Trusted TOML policy (without one, the workspace is writable)
    #[arg(long)]
    config: Option<PathBuf>,
    /// Select one named policy from the config
    #[arg(long, value_name = "NAME")]
    profile: Option<String>,
}

#[derive(Parser)]
#[command(version, about = "Run a command in a workspace sandbox")]
enum Cli {
    /// Start a sandboxed command
    Run {
        #[command(flatten)]
        options: Options,
        /// Deny network access
        #[arg(long, required_unless_present = "broker", conflicts_with = "broker")]
        offline: bool,
        /// Allow only policy-approved requests via the private request broker
        #[arg(long)]
        broker: bool,
        /// Create a private JSON-lines audit log outside sandbox grants
        #[arg(long)]
        log: Option<PathBuf>,
        #[arg(last = true, required = true, num_args = 1.., value_name = "COMMAND")]
        command: Vec<OsString>,
    },
    /// Check the policy and paths without launching a sandbox
    Validate(Options),
    /// Show the policy and host-to-sandbox paths
    Explain(Options),
    /// Make one policy-checked request from inside a broker-enabled sandbox
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    Request(broker::RequestArgs),
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[command(hide = true, name = "__broker")]
    Worker,
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn run(cli: Cli) -> io::Result<Option<ExitStatus>> {
    #[cfg(target_os = "linux")]
    use linux as backend;
    #[cfg(target_os = "macos")]
    use macos as backend;

    use serde_json::json;
    let options = match &cli {
        Cli::Run { options, .. } | Cli::Validate(options) | Cli::Explain(options) => options,
        Cli::Request(args) => return broker::request(args).map(|()| None),
        Cli::Worker => return broker::worker().map(|()| None),
    };
    let policy = policy::Policy::resolve(
        &options.workspace,
        options.config.as_deref(),
        options.profile.as_deref(),
    )?;
    match cli {
        Cli::Run {
            command,
            broker,
            log,
            options,
            ..
        } => {
            if broker != policy.network.is_some() {
                return Err(io::Error::other(
                    "--broker requires a network policy; --offline requires a policy without network access",
                ));
            }
            let audit = audit::Audit::open(log.as_deref(), &policy)?;
            let helper = policy
                .network
                .as_ref()
                .map(|rules| broker::Broker::start(rules, &audit))
                .transpose()?;
            audit.event(
                "launch",
                json!({
                    "profile": options.profile,
                    "network": if broker {"broker"} else {"offline"}
                }),
            )?;
            let result = backend::run(&policy, &command, helper.as_ref().map(|h| &h.channel));
            let cleanup = helper.map(broker::Broker::finish).transpose();
            audit.event("exit", json!({
                "code": if cleanup.is_err() { 125 } else { result.as_ref().map(exit_code).unwrap_or(125) },
                "launcher_error": result.is_err(),
                "broker_error": cleanup.is_err()
            }))?;
            cleanup?;
            return result.map(Some);
        }
        Cli::Validate(_) => println!(
            "valid {} policy",
            if policy.network.is_some() {
                "broker"
            } else {
                "offline"
            }
        ),
        Cli::Explain(_) => policy.explain(),
        Cli::Request(_) | Cli::Worker => unreachable!(),
    }
    Ok(None)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn run(_: Cli) -> io::Result<Option<ExitStatus>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "no sandbox backend for this platform",
    ))
}

fn exit_code(status: &ExitStatus) -> u8 {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return (128 + signal) as u8;
        }
    }
    status.code().unwrap_or(1) as u8
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(None) => ExitCode::SUCCESS,
        Ok(Some(status)) => ExitCode::from(exit_code(&status)),
        Err(error) => {
            eprintln!("tether: {error}");
            ExitCode::from(125)
        }
    }
}
