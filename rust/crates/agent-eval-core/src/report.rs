use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Current version of the serialized assessment-report contract.
pub const REPORT_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    Repository,
    Agent,
    TraceSet,
    Artifact,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssessmentTarget {
    pub kind: TargetKind,
    /// A path, repository URL, or other non-secret target identifier.
    pub identifier: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Certain,
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingLocation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// Stable identifier within this report, not a database primary key.
    pub id: String,
    pub engine: String,
    pub category: String,
    pub rule_id: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub title: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<FindingLocation>,
    /// Evidence must already be redacted. Never put raw credentials or tokens here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_redacted: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    #[serde(default)]
    pub references: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineState {
    Completed,
    NoFindings,
    NoPackagesDetected,
    NotInstalled,
    Unsupported,
    Error,
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Coverage {
    #[serde(default)]
    pub files_discovered: u64,
    #[serde(default)]
    pub files_analyzed: u64,
    #[serde(default)]
    pub files_skipped: u64,
    #[serde(default)]
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineStatus {
    pub engine: String,
    pub status: EngineState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default)]
    pub coverage: Coverage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AssessmentSummary {
    pub total_findings: u64,
    pub critical: u64,
    pub high: u64,
    pub medium: u64,
    pub low: u64,
    pub info: u64,
}

impl AssessmentSummary {
    pub fn from_findings(findings: &[Finding]) -> Self {
        let mut summary = Self {
            total_findings: findings.len() as u64,
            ..Self::default()
        };

        for finding in findings {
            match finding.severity {
                Severity::Critical => summary.critical += 1,
                Severity::High => summary.high += 1,
                Severity::Medium => summary.medium += 1,
                Severity::Low => summary.low += 1,
                Severity::Info => summary.info += 1,
            }
        }

        summary
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssessmentReport {
    pub schema_version: u32,
    pub target: AssessmentTarget,
    #[serde(default)]
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub engines: Vec<EngineStatus>,
    #[serde(default)]
    pub limitations: Vec<String>,
    #[serde(default)]
    pub summary: AssessmentSummary,
}

impl AssessmentReport {
    pub fn new(target: AssessmentTarget) -> Self {
        Self {
            schema_version: REPORT_SCHEMA_VERSION,
            target,
            findings: Vec::new(),
            engines: Vec::new(),
            limitations: Vec::new(),
            summary: AssessmentSummary::default(),
        }
    }

    /// Recompute the summary from findings rather than trusting serialized counts.
    pub fn refresh_summary(&mut self) {
        self.summary = AssessmentSummary::from_findings(&self.findings);
    }

    /// Validate structural invariants. This is not a security verdict.
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != REPORT_SCHEMA_VERSION {
            return Err(format!(
                "unsupported report schema version {}; expected {}",
                self.schema_version, REPORT_SCHEMA_VERSION
            ));
        }
        if self.target.identifier.trim().is_empty() {
            return Err("target.identifier must not be empty".to_owned());
        }

        let mut finding_ids = HashSet::with_capacity(self.findings.len());
        for finding in &self.findings {
            if finding.id.trim().is_empty() {
                return Err("finding id must not be empty".to_owned());
            }
            if !finding_ids.insert(&finding.id) {
                return Err(format!("duplicate finding id: {}", finding.id));
            }
            if finding.engine.trim().is_empty() || finding.rule_id.trim().is_empty() {
                return Err(format!(
                    "finding {} must identify its engine and rule",
                    finding.id
                ));
            }
            if finding.title.trim().is_empty() || finding.description.trim().is_empty() {
                return Err(format!(
                    "finding {} must include a title and description",
                    finding.id
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_finding(id: &str, severity: Severity) -> Finding {
        Finding {
            id: id.to_owned(),
            engine: "test-engine".to_owned(),
            category: "agent_security".to_owned(),
            rule_id: "AGENT-001".to_owned(),
            severity,
            confidence: Confidence::High,
            title: "Untrusted input reaches a privileged tool".to_owned(),
            description: "The tool call accepts untrusted input without validation.".to_owned(),
            location: Some(FindingLocation {
                path: Some("src/agent.rs".to_owned()),
                line: Some(42),
                column: None,
            }),
            evidence_redacted: Some("argument: [REDACTED]".to_owned()),
            remediation: Some("Validate and constrain tool arguments.".to_owned()),
            references: vec!["https://example.invalid/rule".to_owned()],
            tags: vec!["prompt-injection".to_owned()],
        }
    }

    #[test]
    fn report_round_trips_as_json() {
        let mut report = AssessmentReport::new(AssessmentTarget {
            kind: TargetKind::Agent,
            identifier: "local-agent".to_owned(),
            revision: Some("abc123".to_owned()),
        });
        report
            .findings
            .push(sample_finding("F-001", Severity::High));
        report.refresh_summary();

        let encoded = serde_json::to_string(&report).expect("serialize report");
        let decoded: AssessmentReport = serde_json::from_str(&encoded).expect("deserialize report");

        assert_eq!(decoded, report);
        assert!(decoded.validate().is_ok());
    }

    #[test]
    fn summary_counts_each_severity() {
        let findings = vec![
            sample_finding("F-1", Severity::Critical),
            sample_finding("F-2", Severity::High),
            sample_finding("F-3", Severity::High),
            sample_finding("F-4", Severity::Info),
        ];

        let summary = AssessmentSummary::from_findings(&findings);
        assert_eq!(summary.total_findings, 4);
        assert_eq!(summary.critical, 1);
        assert_eq!(summary.high, 2);
        assert_eq!(summary.info, 1);
        assert_eq!(summary.medium, 0);
        assert_eq!(summary.low, 0);
    }

    #[test]
    fn validation_rejects_duplicate_finding_ids() {
        let mut report = AssessmentReport::new(AssessmentTarget {
            kind: TargetKind::Repository,
            identifier: "repo".to_owned(),
            revision: None,
        });
        report
            .findings
            .push(sample_finding("duplicate", Severity::Low));
        report
            .findings
            .push(sample_finding("duplicate", Severity::High));

        assert!(report
            .validate()
            .unwrap_err()
            .contains("duplicate finding id"));
    }

    #[test]
    fn validation_rejects_empty_target() {
        let report = AssessmentReport::new(AssessmentTarget {
            kind: TargetKind::Repository,
            identifier: "  ".to_owned(),
            revision: None,
        });

        assert!(report.validate().unwrap_err().contains("target.identifier"));
    }
}
