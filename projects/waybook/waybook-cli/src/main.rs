//! Waybook CLI: validate and inspect executable SOP files in CI or locally.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use waybook_spec::parse_sop;

#[derive(Debug, Parser)]
#[command(name = "waybook", version)]
#[command(about = "Executable Living SOP validator & inspector")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Parse and statically validate an SOP markdown file.
    Check { path: PathBuf },
    /// Print the parsed SOP specification as normalized JSON.
    Inspect { path: PathBuf },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Check { path } => match read_and_parse(&path) {
            Ok(spec) => {
                let id = &spec.id;
                let v = &spec.version;
                let owner = &spec.owner;
                let n = spec.steps.len();
                let t = spec.allowed_tools.len();
                println!("OK: {id} v{v} (owner: {owner}, steps: {n}, allowed_tools: {t})");
                ExitCode::SUCCESS
            }
            Err(msg) => {
                eprintln!("ERROR: {msg}");
                ExitCode::FAILURE
            }
        },
        Command::Inspect { path } => match read_and_parse(&path) {
            Ok(spec) => match serde_json::to_string_pretty(&spec) {
                Ok(json) => {
                    println!("{json}");
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("ERROR: failed to serialize SOP: {err}");
                    ExitCode::FAILURE
                }
            },
            Err(msg) => {
                eprintln!("ERROR: {msg}");
                ExitCode::FAILURE
            }
        },
    }
}

fn read_and_parse(path: &Path) -> Result<waybook_spec::SopSpec, String> {
    let content = fs::read_to_string(path)
        .map_err(|err| format!("failed to read '{}': {err}", path.display()))?;
    parse_sop(&content).map_err(|err| format!("invalid SOP '{}': {err}", path.display()))
}
