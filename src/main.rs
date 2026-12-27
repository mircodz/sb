use std::ffi::OsString;
use std::io;
use std::path::PathBuf;
use std::process::{ExitCode, ExitStatus};

use clap::Parser;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;

#[derive(Parser)]
#[command(version, about = "Run a command in an offline workspace sandbox")]
enum Cli {
    Run {
        /// Directory to grant read and write access to
        #[arg(long)]
        workspace: PathBuf,
        /// Deny network access (currently required)
        #[arg(long, required = true)]
        offline: bool,
        #[arg(last = true, required = true, num_args = 1.., value_name = "COMMAND")]
        command: Vec<OsString>,
    },
}

fn run() -> io::Result<ExitStatus> {
    let Cli::Run {
        workspace, command, ..
    } = Cli::parse();
    let workspace = workspace.canonicalize()?;
    if !workspace.is_dir() || workspace.parent().is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "workspace must be a non-root directory",
        ));
    }
    #[cfg(target_os = "macos")]
    return macos::run(&workspace, &command);

    #[cfg(target_os = "linux")]
    return linux::run(&workspace, &command);

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = command;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "no sandbox backend for this platform",
        ))
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(status) => {
            #[cfg(unix)]
            {
                use std::os::unix::process::ExitStatusExt;
                if let Some(signal) = status.signal() {
                    return ExitCode::from((128 + signal) as u8);
                }
            }
            ExitCode::from(status.code().unwrap_or(1) as u8)
        }
        Err(error) => {
            eprintln!("tether: {error}");
            ExitCode::from(125)
        }
    }
}
