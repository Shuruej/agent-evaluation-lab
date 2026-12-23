use agent_eval_core::{AssessmentReport, REPORT_SCHEMA_VERSION};
use clap::{Parser, Subcommand};
use std::{fs, path::PathBuf, process::ExitCode};

#[derive(Debug, Parser)]
#[command(\n    name = "agent-eval-rs",\n    version,\n    about = "Rust security foundation for AgentEval Lab"\n)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Print the current serialized assessment-report schema version.
    SchemaVersion,
    /// Parse and structurally validate an assessment report JSON file.
    ValidateReport {
        /// Path to an AgentEval Lab assessment report.
        path: PathBuf,
    },
}

fn run() -> Result<(), String> {
    let cli = Cli::parse();

    match cli.command {
        Command::SchemaVersion => {
            println!("{REPORT_SCHEMA_VERSION}");
        }
        Command::ValidateReport { path } => {
            let content = fs::read_to_string(&path)
                .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
            let report: AssessmentReport = serde_json::from_str(&content)
                .map_err(|error| format!("invalid report JSON: {error}"))?;
            report.validate()?;
            println!(
                "valid assessment report: {} finding(s), schema v{}",
                report.findings.len(),
                report.schema_version
            );
        }
    }

    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_version_is_stable_and_nonzero() {
        assert_eq!(REPORT_SCHEMA_VERSION, 1);
    }
}
