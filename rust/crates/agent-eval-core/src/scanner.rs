use crate::{
    AssessmentReport, AssessmentTarget, Confidence, Coverage, EngineState, EngineStatus, Finding,
    FindingLocation, Severity, TargetKind,
};
use ignore::WalkBuilder;
use regex::Regex;
use std::{
    fs,
    path::Path,
    sync::OnceLock,
    time::Instant,
};

const ENGINE_ID: &str = "rust-secret-scan";
const MAX_FILE_BYTES: u64 = 1_048_576;
const DEFAULT_MAX_FILES: usize = 100_000;

#[derive(Debug, Clone)]
pub struct ScanConfig {
    pub max_files: usize,
    pub max_file_bytes: u64,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            max_files: DEFAULT_MAX_FILES,
            max_file_bytes: MAX_FILE_BYTES,
        }
    }
}

#[derive(Debug)]
pub enum ScanError {
    InvalidTarget(String),
    Walk(String),
}

impl std::fmt::Display for ScanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidTarget(message) | Self::Walk(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for ScanError {}

struct SecretRule {
    id: &'static str,
    title: &'static str,
    description: &'static str,
    severity: Severity,
    confidence: Confidence,
    regex: Regex,
}

fn rules() -> &'static [SecretRule] {
    static RULES: OnceLock<Vec<SecretRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        [
            (
                "SECRET-PRIVATE-KEY",
                "Private key material in repository",
                "A private-key PEM header was found in a tracked or discovered file.",
                Severity::Critical,
                Confidence::Certain,
                r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
            ),
            (
                "SECRET-AWS-ACCESS-KEY",
                "AWS access key identifier",
                "A string matching the structure of an AWS access key identifier was found.",
                Severity::High,
                Confidence::High,
                r"\bAKIA[0-9A-Z]{16}\b",
            ),
            (
                "SECRET-GITHUB-TOKEN",
                "GitHub token-like credential",
                "A string matching a known GitHub token prefix and length was found.",
                Severity::High,
                Confidence::High,
                r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b",
            ),
            (
                "SECRET-HARDCODED-CREDENTIAL",
                "Hardcoded credential assignment",
                "A credential-like value is assigned directly in source or configuration.",
                Severity::High,
                Confidence::Medium,
                r#"(?i)\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password)\b\s*[:=]\s*["'][^"'\s]{8,}["']"#,
            ),
        ]
        .into_iter()
        .map(|(id, title, description, severity, confidence, pattern)| SecretRule {
            id,
            title,
            description,
            severity,
            confidence,
            regex: Regex::new(pattern).expect("static secret detector regex must compile"),
        })
        .collect()
    })
}

/// Walk a repository using gitignore-aware traversal and run conservative secret
/// heuristics. Raw matches are never copied into reports or terminal output.
pub fn scan_repository(root: &Path, config: &ScanConfig) -> Result<AssessmentReport, ScanError> {
    if !root.exists() || !root.is_dir() {
        return Err(ScanError::InvalidTarget(format!(
            "scan target is not an existing directory: {}",
            root.display()
        )));
    }

    let started = Instant::now();
    let canonical_root = fs::canonicalize(root).map_err(|error| {
        ScanError::InvalidTarget(format!("cannot resolve scan target: {error}"))
    })?;
    let mut report = AssessmentReport::new(AssessmentTarget {
        kind: TargetKind::Repository,
        identifier: canonical_root.display().to_string(),
        revision: None,
    });

    let mut coverage = Coverage::default();
    let mut findings = Vec::new();
    let mut truncated = false;

    let walker = WalkBuilder::new(&canonical_root)
        .filter_entry(|entry| {
            if entry.depth() == 0 || !entry.file_type().is_some_and(|kind| kind.is_dir()) {
                return true;
            }
            let name = entry.file_name().to_string_lossy();
            !matches!(
                name.as_ref(),
                ".git"
                    | "node_modules"
                    | "vendor"
                    | "target"
                    | "dist"
                    | "build"
                    | ".venv"
                    | "venv"
                    | "__pycache__"
                    | ".next"
            )
        })
        .hidden(false)
        .require_git(false)
        .sort_by_file_path(|left, right| left.cmp(right))
        .git_ignore(true)
        .git_global(true)
        .git_exclude(true)
        .parents(true)
        .follow_links(false)
        .build();

    for entry in walker {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                coverage.files_skipped += 1;
                coverage
                    .limitations
                    .push(format!("Traversal issue: {error}"));
                continue;
            }
        };

        let path = entry.path();
        if !entry.file_type().is_some_and(|kind| kind.is_file()) {
            continue;
        }

        coverage.files_discovered += 1;
        if coverage.files_analyzed as usize >= config.max_files {
            truncated = true;
            coverage.files_skipped += 1;
            continue;
        }

        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(_) => {
                coverage.files_skipped += 1;
                continue;
            }
        };
        if metadata.len() > config.max_file_bytes {
            coverage.files_skipped += 1;
            continue;
        }

        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(_) => {
                coverage.files_skipped += 1;
                continue;
            }
        };
        if bytes.contains(&0) {
            coverage.files_skipped += 1;
            continue;
        }
        let content = match std::str::from_utf8(&bytes) {
            Ok(content) => content,
            Err(_) => {
                coverage.files_skipped += 1;
                continue;
            }
        };

        coverage.files_analyzed += 1;
        inspect_file(&canonical_root, path, content, &mut findings);
    }

    if truncated {
        coverage.limitations.push(format!(
            "File limit reached ({}); remaining files were not analyzed.",
            config.max_files
        ));
    }
    if config.max_file_bytes < MAX_FILE_BYTES {
        coverage.limitations.push(format!(
            "Configured per-file size limit: {} bytes.",
            config.max_file_bytes
        ));
    }

    findings.sort_by(|left, right| left.id.cmp(&right.id));
    report.findings = findings;
    let coverage_incomplete = coverage.files_skipped > 0 || !coverage.limitations.is_empty();
    report.engines.push(EngineStatus {
        engine: ENGINE_ID.to_owned(),
        status: if report.findings.is_empty() && !coverage_incomplete {
            EngineState::NoFindings
        } else {
            EngineState::Completed
        },
        message: Some(
            "Heuristic secret detection only; absence of findings is not proof of safety."
                .to_owned(),
        ),
        coverage,
        duration_ms: Some(started.elapsed().as_millis().min(u64::MAX as u128) as u64),
    });
    report.refresh_summary();
    Ok(report)
}

fn inspect_file(root: &Path, path: &Path, content: &str, findings: &mut Vec<Finding>) {
    let relative = relative_path(root, path);
    for (line_index, line) in content.lines().enumerate() {
        for rule in rules() {
            if rule.regex.is_match(line) {
                let id = format!("{}:{}:{}", rule.id, relative, line_index + 1);
                findings.push(Finding {
                    id,
                    engine: ENGINE_ID.to_owned(),
                    category: "secrets".to_owned(),
                    rule_id: rule.id.to_owned(),
                    severity: rule.severity,
                    confidence: rule.confidence,
                    title: rule.title.to_owned(),
                    description: rule.description.to_owned(),
                    location: Some(FindingLocation {
                        path: Some(relative.clone()),
                        line: Some(line_index as u64 + 1),
                        column: None,
                    }),
                    evidence_redacted: Some("[REDACTED: matching credential material]".to_owned()),
                    remediation: Some(
                        "Revoke and rotate the exposed credential, remove it from source history, and load it from a secret manager or environment.".to_owned(),
                    ),
                    references: Vec::new(),
                    tags: vec!["secret-detection".to_owned(), "credential-exposure".to_owned()],
                });
            }
        }
    }
}

fn relative_path(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .components()
        .map(|part| part.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        path::PathBuf,
        time::{SystemTime, UNIX_EPOCH},
    };

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!("agent-eval-scan-{nonce}"));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn detects_credentials_without_leaking_values() {
        let temp = TempDir::new();
        fs::write(
            temp.0.join("config.env"),
            "AWS_ACCESS_KEY_ID=AKIA1234567890ABCDEF\napi_key=\"super-secret-value-123\"\n",
        )
        .unwrap();

        let report = scan_repository(&temp.0, &ScanConfig::default()).unwrap();
        assert_eq!(report.findings.len(), 2);
        let serialized = serde_json::to_string(&report).unwrap();
        assert!(!serialized.contains("AKIA1234567890ABCDEF"));
        assert!(!serialized.contains("super-secret-value-123"));
        assert!(serialized.contains("[REDACTED"));
        assert_eq!(report.summary.high, 2);
    }

    #[test]
    fn respects_gitignore_and_skips_binary_files() {
        let temp = TempDir::new();
        fs::create_dir_all(temp.0.join("ignored")).unwrap();
        fs::write(temp.0.join(".gitignore"), "ignored/\n").unwrap();
        fs::write(
            temp.0.join("ignored/secret.txt"),
            "api_key=\"ignored-secret-value\"",
        )
        .unwrap();
        fs::write(temp.0.join("binary.dat"), [0, 159, 146, 150, 255]).unwrap();
        fs::write(temp.0.join("clean.txt"), "ordinary text").unwrap();

        let report = scan_repository(&temp.0, &ScanConfig::default()).unwrap();
        assert!(report.findings.is_empty());
        assert_eq!(report.engines[0].coverage.files_analyzed, 2);
        assert!(report.engines[0].coverage.files_skipped >= 1);
    }

    #[test]
    fn excludes_common_generated_and_dependency_directories() {
        let temp = TempDir::new();
        for directory in ["node_modules", "target", ".git", "vendor"] {
            fs::create_dir_all(temp.0.join(directory)).unwrap();
            fs::write(
                temp.0.join(directory).join("secret.txt"),
                "api_key=\"generated-secret-value\"",
            )
            .unwrap();
        }
        fs::write(temp.0.join("source.txt"), "ordinary source").unwrap();

        let report = scan_repository(&temp.0, &ScanConfig::default()).unwrap();
        assert!(report.findings.is_empty());
        assert_eq!(report.engines[0].coverage.files_analyzed, 1);
    }

    #[test]
    fn rejects_non_directory_targets() {
        let temp = TempDir::new();
        let file = temp.0.join("file.txt");
        fs::write(&file, "hello").unwrap();
        assert!(scan_repository(&file, &ScanConfig::default()).is_err());
    }

    #[test]
    fn reports_file_limit_as_a_coverage_gap() {
        let temp = TempDir::new();
        fs::write(temp.0.join("a.txt"), "one").unwrap();
        fs::write(temp.0.join("b.txt"), "two").unwrap();
        let report = scan_repository(
            &temp.0,
            &ScanConfig {
                max_files: 1,
                ..ScanConfig::default()
            },
        )
        .unwrap();
        assert!(report.engines[0]
            .coverage
            .limitations
            .iter()
            .any(|item| item.contains("File limit reached")));
    }
}
