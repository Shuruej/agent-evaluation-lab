//! Shared, versioned data contracts and native security engines for AgentEval Lab.
//!
//! Findings contain redacted evidence only. A clean scan is not a security
//! certification; engine coverage and limitations are part of every report.

mod report;
mod scanner;

pub use report::{
    AssessmentReport, AssessmentSummary, AssessmentTarget, Confidence, Coverage, EngineState,
    EngineStatus, Finding, FindingLocation, Severity, TargetKind, REPORT_SCHEMA_VERSION,
};
pub use scanner::{scan_repository, ScanConfig, ScanError};
