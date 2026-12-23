use agent_eval_core::{
    scan_dependencies, scan_repository, AssessmentReport, DependencyScanConfig, ScanConfig,
    REPORT_SCHEMA_VERSION,
};
use clap::{Parser, Subcommand};
use std::{fs, path::PathBuf, process::ExitCode};

#[derive(Debug, Parser)]
#[command(
    name = "agent-eval-rs",
    version,
    about = "Rust security engine for AgentEval Lab"
)]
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
    /// Run native, read-only repository secret detection.
    Scan {
        /// Repository directory to inspect.
        path: PathBuf,
        /// Write the full JSON assessment report to this path instead of stdout.
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Maximum number of files to analyze.
        #[arg(long, default_value_t = 100_000)]
        max_files: usize,
        /// Maximum size of an individual file in bytes.
        #[arg(long, default_value_t = 1_048_576)]
        max_file_bytes: u64,
    },
    /// Inventory supported lockfiles and query OSV.dev for known vulnerable versions.
    ScanDependencies {
        /// Repository directory to inspect.
        path: PathBuf,
        /// Write the full JSON assessment report to this path instead of stdout.
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Maximum size of an individual lockfile in bytes.
        #[arg(long, default_value_t = 16_777_216)]
        max_lockfile_bytes: u64,
        /// HTTP timeout for each OSV request, in seconds.
        #[arg(long, default_value_t = 20)]
        timeout_seconds: u64,
    },
}

fn write_report(report: &AssessmentReport, output: Option<PathBuf>) -> Result<(), String> {
    report.validate()?;
    let json = serde_json::to_string_pretty(report)
        .map_err(|error| format!("cannot serialize report: {error}"))?;
    if let Some(output_path) = output {
        fs::write(&output_path, json)
            .map_err(|error| format!("cannot write {}: {error}", output_path.display()))?;
        println!(
            "scan complete: {} finding(s); report written to {}",
            report.findings.len(),
            output_path.display()
        );
    } else {
        println!("{json}");
    }
    Ok(())
}

fn run() -> Result<(), String> {
    let cli = Cli::parse();

    match cli.command {
        Command::SchemaVersion => println!("{REPORT_SCHEMA_VERSION}"),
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
        Command::Scan {
            path,
            output,
            max_files,
            max_file_bytes,
        } => {
            if max_files == 0 || max_file_bytes == 0 {
                return Err("--max-files and --max-file-bytes must be greater than zero".to_owned());
            }
            let report = scan_repository(
                &path,
                &ScanConfig {
                    max_files,
                    max_file_bytes,
                },
            )
            .map_err(|error| error.to_string())?;
            write_report(&report, output)?;
        }
        Command::ScanDependencies {
            path,
            output,
            max_lockfile_bytes,
            timeout_seconds,
        } => {
            if max_lockfile_bytes == 0 || timeout_seconds == 0 {
                return Err(
                    "--max-lockfile-bytes and --timeout-seconds must be greater than zero"
                        .to_owned(),
                );
            }
            let report = scan_dependencies(
                &path,
                &DependencyScanConfig {
                    max_lockfile_bytes,
                    request_timeout: std::time::Duration::from_secs(timeout_seconds),
                },
            )
            .map_err(|error| error.to_string())?;
            write_report(&report, output)?;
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
