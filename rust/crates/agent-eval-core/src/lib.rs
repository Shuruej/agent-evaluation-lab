//! Shared, versioned data contracts for AgentEval Lab's Rust security engine.
//!
//! These types describe evidence and coverage. They do not certify that a target
//! is safe, and callers must redact secrets before populating evidence fields.

mod report;

pub use report::{
    AssessmentReport, AssessmentSummary, AssessmentTarget, Confidence, Coverage,
    EngineState, EngineStatus, Finding, FindingLocation, Severity, TargetKind,
    REPORT_SCHEMA_VERSION,
};
