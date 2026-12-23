use crate::{
    AssessmentReport, AssessmentTarget, Confidence, Coverage, EngineState, EngineStatus, Finding,
    FindingLocation, Severity, TargetKind,
};
use ignore::WalkBuilder;
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeSet, HashMap},
    fs,
    path::Path,
    time::{Duration, Instant},
};

const ENGINE_ID: &str = "osv-dependency-audit";
const OSV_BATCH_URL: &str = "https://api.osv.dev/v1/querybatch";
const MAX_LOCKFILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_PACKAGES_PER_BATCH: usize = 500;

#[derive(Debug, Clone)]
pub struct DependencyScanConfig {
    pub max_lockfile_bytes: u64,
    pub request_timeout: Duration,
}

impl Default for DependencyScanConfig {
    fn default() -> Self {
        Self {
            max_lockfile_bytes: MAX_LOCKFILE_BYTES,
            request_timeout: Duration::from_secs(20),
        }
    }
}

#[derive(Debug)]
pub enum DependencyScanError {
    InvalidTarget(String),
    Walk(String),
}

impl std::fmt::Display for DependencyScanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidTarget(message) | Self::Walk(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for DependencyScanError {}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Package {
    ecosystem: String,
    name: String,
    version: String,
    lockfile: String,
}

#[derive(Debug, Serialize)]
struct BatchRequest<'a> {
    queries: Vec<BatchQuery<'a>>,
}

#[derive(Debug, Serialize)]
struct BatchQuery<'a> {
    package: PackageQuery<'a>,
    version: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    page_token: Option<&'a str>,
}

#[derive(Debug, Serialize)]
struct PackageQuery<'a> {
    ecosystem: &'a str,
    name: &'a str,
}

#[derive(Debug, Deserialize)]
struct BatchResponse {
    #[serde(default)]
    results: Vec<BatchResult>,
}

#[derive(Debug, Deserialize, Default)]
struct BatchResult {
    #[serde(default)]
    vulns: Vec<VulnerabilityId>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct VulnerabilityId {
    id: String,
}

fn query_batch_pages(
    client: &Client,
    packages: &[Package],
    advisory_ids: &mut BTreeSet<String>,
    coverage: &mut Coverage,
) -> Result<(), String> {
    let mut pending: Vec<(Package, Option<String>)> = packages
        .iter()
        .cloned()
        .map(|package| (package, None))
        .collect();
    let mut page_count = 0usize;

    while !pending.is_empty() {
        if page_count >= 1000 {
            coverage.limitations.push(
                "OSV querybatch pagination safety cap reached; remaining advisory pages were not fetched.".to_owned(),
            );
            break;
        }

        let request = BatchRequest {
            queries: pending
                .iter()
                .map(|(package, page_token)| BatchQuery {
                    package: PackageQuery {
                        ecosystem: &package.ecosystem,
                        name: &package.name,
                    },
                    version: &package.version,
                    page_token: page_token.as_deref(),
                })
                .collect(),
        };
        let response = client
            .post(OSV_BATCH_URL)
            .json(&request)
            .send()
            .map_err(|error| format!("OSV querybatch request failed: {error}"))?;
        if !response.status().is_success() {
            return Err(format!(
                "OSV querybatch returned HTTP {}",
                response.status()
            ));
        }
        let decoded: BatchResponse = response
            .json()
            .map_err(|error| format!("OSV querybatch response was invalid: {error}"))?;
        if decoded.results.len() != pending.len() {
            return Err(format!(
                "OSV querybatch response count mismatch: expected {}, received {}.",
                pending.len(),
                decoded.results.len()
            ));
        }

        let mut next_pending = Vec::new();
        for ((package, _), result) in pending.into_iter().zip(decoded.results) {
            advisory_ids.extend(
                result
                    .vulns
                    .into_iter()
                    .map(|vulnerability| vulnerability.id),
            );
            if let Some(token) = result.next_page_token {
                next_pending.push((package, Some(token)));
            }
        }
        pending = next_pending;
        page_count += 1;
    }

    Ok(())
}

pub fn scan_dependencies(
    root: &Path,
    config: &DependencyScanConfig,
) -> Result<AssessmentReport, DependencyScanError> {
    if !root.exists() || !root.is_dir() {
        return Err(DependencyScanError::InvalidTarget(format!(
            "dependency scan target is not an existing directory: {}",
            root.display()
        )));
    }

    let started = Instant::now();
    let canonical_root = fs::canonicalize(root).map_err(|error| {
        DependencyScanError::InvalidTarget(format!("cannot resolve scan target: {error}"))
    })?;
    let mut report = AssessmentReport::new(AssessmentTarget {
        kind: TargetKind::Repository,
        identifier: canonical_root.display().to_string(),
        revision: None,
    });
    let mut coverage = Coverage::default();
    let mut packages = BTreeSet::new();
    let mut parse_errors = Vec::new();
    let mut unsupported = Vec::new();

    let walker = WalkBuilder::new(&canonical_root)
        .hidden(false)
        .require_git(false)
        .git_ignore(true)
        .git_global(true)
        .git_exclude(true)
        .parents(true)
        .follow_links(false)
        .sort_by_file_path(|left, right| left.cmp(right))
        .filter_entry(|entry| {
            if entry.depth() == 0 || !entry.file_type().is_some_and(|kind| kind.is_dir()) {
                return true;
            }
            !matches!(
                entry.file_name().to_string_lossy().as_ref(),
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
        let filename = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        if filename != "Cargo.lock" && filename != "package-lock.json" {
            continue;
        }
        coverage.files_discovered += 1;
        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(error) => {
                coverage.files_skipped += 1;
                parse_errors.push(format!(
                    "{}: metadata unavailable: {error}",
                    relative_path(&canonical_root, path)
                ));
                continue;
            }
        };
        if metadata.len() > config.max_lockfile_bytes {
            coverage.files_skipped += 1;
            coverage.limitations.push(format!(
                "{} exceeds the configured lockfile size limit ({} bytes).",
                relative_path(&canonical_root, path),
                config.max_lockfile_bytes
            ));
            continue;
        }
        let content = match fs::read_to_string(path) {
            Ok(content) => content,
            Err(error) => {
                coverage.files_skipped += 1;
                parse_errors.push(format!(
                    "{}: cannot read lockfile: {error}",
                    relative_path(&canonical_root, path)
                ));
                continue;
            }
        };
        let lockfile_path = relative_path(&canonical_root, path);
        let parsed = if filename == "Cargo.lock" {
            parse_cargo_lock(&content, &lockfile_path)
        } else {
            parse_package_lock(&content, &lockfile_path)
        };
        match parsed {
            Ok(found) => {
                coverage.files_analyzed += 1;
                packages.extend(found);
            }
            Err(ParseLockError::Unsupported(message)) => {
                coverage.files_skipped += 1;
                unsupported.push(format!("{lockfile_path}: {message}"));
            }
            Err(ParseLockError::Invalid(message)) => {
                coverage.files_skipped += 1;
                parse_errors.push(format!("{lockfile_path}: {message}"));
            }
        }
    }

    if !unsupported.is_empty() {
        coverage.limitations.extend(unsupported);
    }
    if !parse_errors.is_empty() {
        coverage.limitations.extend(parse_errors);
    }

    if packages.is_empty() {
        let status = if coverage.files_discovered == 0 {
            EngineState::NoPackagesDetected
        } else if !coverage.limitations.is_empty() && coverage.files_analyzed == 0 {
            EngineState::Unsupported
        } else {
            EngineState::NoPackagesDetected
        };
        report.engines.push(EngineStatus {
            engine: ENGINE_ID.to_owned(),
            status,
            message: Some(
                "No supported, resolved package versions were available for advisory lookup."
                    .to_owned(),
            ),
            coverage,
            duration_ms: Some(elapsed_ms(started)),
        });
        report.limitations.push(
            "Dependency coverage is limited to Cargo.lock (crates.io packages) and npm package-lock.json v2/v3. Other ecosystems and lockfile versions are not assessed.".to_owned()
        );
        report.refresh_summary();
        return Ok(report);
    }

    let client = Client::builder()
        .timeout(config.request_timeout)
        .user_agent(concat!("agent-eval-lab/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|error| {
            DependencyScanError::Walk(format!("cannot initialize OSV HTTP client: {error}"))
        })?;

    let package_list: Vec<Package> = packages.into_iter().collect();
    let mut advisory_ids = BTreeSet::new();
    let mut api_error = None;

    for chunk in package_list.chunks(MAX_PACKAGES_PER_BATCH) {
        if let Err(error) = query_batch_pages(&client, chunk, &mut advisory_ids, &mut coverage) {
            api_error = Some(error);
            break;
        }
    }

    if let Some(error) = api_error {
        coverage.limitations.push(error.clone());
        report.engines.push(EngineStatus {
            engine: ENGINE_ID.to_owned(),
            status: EngineState::Error,
            message: Some(
                "Dependency inventory completed, but OSV advisory lookup did not.".to_owned(),
            ),
            coverage,
            duration_ms: Some(elapsed_ms(started)),
        });
        report.limitations.push(error);
        report.limitations.push(
            "No vulnerability-free conclusion can be drawn because advisory lookup failed."
                .to_owned(),
        );
        report.refresh_summary();
        return Ok(report);
    }

    let package_by_key: HashMap<(String, String, String), Vec<&Package>> = {
        let mut map: HashMap<(String, String, String), Vec<&Package>> = HashMap::new();
        for package in &package_list {
            map.entry((
                package.ecosystem.clone(),
                package.name.clone(),
                package.version.clone(),
            ))
            .or_default()
            .push(package);
        }
        map
    };

    let mut findings = Vec::new();
    for advisory_id in advisory_ids {
        let url = format!("https://api.osv.dev/v1/vulns/{advisory_id}");
        let response = match client.get(&url).send() {
            Ok(response) => response,
            Err(error) => {
                coverage
                    .limitations
                    .push(format!("Could not fetch advisory {advisory_id}: {error}"));
                continue;
            }
        };
        if !response.status().is_success() {
            coverage.limitations.push(format!(
                "Could not fetch advisory {advisory_id}: HTTP {}",
                response.status()
            ));
            continue;
        }
        let advisory: Value = match response.json() {
            Ok(advisory) => advisory,
            Err(error) => {
                coverage
                    .limitations
                    .push(format!("Advisory {advisory_id} was invalid JSON: {error}"));
                continue;
            }
        };
        let summary = advisory
            .get("summary")
            .and_then(Value::as_str)
            .unwrap_or("Known vulnerability in dependency");
        let details = advisory
            .get("details")
            .and_then(Value::as_str)
            .unwrap_or(summary);
        let severity = advisory_severity(&advisory);
        let references = advisory
            .get("references")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|reference| reference.get("url").and_then(Value::as_str))
            .take(8)
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let affected = advisory
            .get("affected")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        for affected_package in affected {
            let package_name = affected_package
                .pointer("/package/name")
                .and_then(Value::as_str)
                .unwrap_or("");
            let ecosystem = affected_package
                .pointer("/package/ecosystem")
                .and_then(Value::as_str)
                .unwrap_or("");
            let versions = affected_package.get("versions").and_then(Value::as_array);
            let ranges = affected_package.get("ranges").and_then(Value::as_array);
            for package in &package_list {
                if package.name != package_name || package.ecosystem != ecosystem {
                    continue;
                }
                let version_listed = versions.is_some_and(|items| {
                    items
                        .iter()
                        .any(|item| item.as_str() == Some(&package.version))
                });
                let range_listed =
                    ranges.is_some_and(|items| version_in_affected_range(&package.version, items));
                if !version_listed && !range_listed {
                    continue;
                }
                let key = (
                    package.ecosystem.clone(),
                    package.name.clone(),
                    package.version.clone(),
                );
                let instances = package_by_key.get(&key).cloned().unwrap_or_default();
                for instance in instances {
                    let fixed = fixed_versions(&affected_package);
                    let remediation = if fixed.is_empty() {
                        "Review the advisory and upgrade to a vendor-confirmed patched release when available.".to_owned()
                    } else {
                        format!(
                            "Upgrade to a fixed release where compatible: {}.",
                            fixed.join(", ")
                        )
                    };
                    let location = Some(FindingLocation {
                        path: Some(instance.lockfile.clone()),
                        line: None,
                        column: None,
                    });
                    findings.push(Finding {
                        id: format!(
                            "OSV:{}:{}:{}:{}:{}",
                            advisory_id,
                            instance.ecosystem,
                            instance.name,
                            instance.version,
                            instance.lockfile
                        ),
                        engine: ENGINE_ID.to_owned(),
                        category: "dependency_vulnerability".to_owned(),
                        rule_id: advisory_id.clone(),
                        severity,
                        confidence: Confidence::High,
                        title: format!("{advisory_id}: {summary}"),
                        description: format!(
                            "{}\nAffected dependency: {} {} ({})",
                            details, instance.name, instance.version, instance.ecosystem
                        ),
                        location,
                        evidence_redacted: Some(format!(
                            "Resolved package coordinate: {}@{}",
                            instance.name, instance.version
                        )),
                        remediation: Some(remediation),
                        references: references.clone(),
                        tags: vec![
                            "osv".to_owned(),
                            "known-vulnerability".to_owned(),
                            instance.ecosystem.clone(),
                        ],
                    });
                }
            }
        }
    }

    findings.sort_by(|left, right| left.id.cmp(&right.id));
    findings.dedup_by(|left, right| left.id == right.id && left.location == right.location);
    report.findings = findings;
    let lookup_incomplete = !coverage.limitations.is_empty();
    report.engines.push(EngineStatus {
        engine: ENGINE_ID.to_owned(),
        status: if report.findings.is_empty() && !lookup_incomplete {
            EngineState::NoFindings
        } else {
            EngineState::Completed
        },
        message: Some(format!(
            "Inventoried {} resolved package instances and checked known advisories using OSV.dev. This does not detect unknown vulnerabilities or malicious packages without advisories.",
            package_list.len()
        )),
        coverage,
        duration_ms: Some(elapsed_ms(started)),
    });
    report.limitations.push(
        "Supported formats: Cargo.lock (crates.io packages) and npm package-lock.json v2/v3. Git dependencies, alternate Cargo registries, npm lockfile v1, yarn, pnpm, Python, Go, Java and other ecosystems are not assessed.".to_owned()
    );
    report.refresh_summary();
    Ok(report)
}

#[derive(Debug)]
enum ParseLockError {
    Invalid(String),
    Unsupported(String),
}

fn parse_cargo_lock(content: &str, lockfile: &str) -> Result<Vec<Package>, ParseLockError> {
    let document: toml::Value = toml::from_str(content)
        .map_err(|error| ParseLockError::Invalid(format!("invalid TOML: {error}")))?;
    let packages = document
        .get("package")
        .and_then(toml::Value::as_array)
        .ok_or_else(|| ParseLockError::Invalid("missing [[package]] entries".to_owned()))?;
    let mut result = Vec::new();
    for package in packages {
        let name = package
            .get("name")
            .and_then(toml::Value::as_str)
            .unwrap_or("");
        let version = package
            .get("version")
            .and_then(toml::Value::as_str)
            .unwrap_or("");
        let source = package
            .get("source")
            .and_then(toml::Value::as_str)
            .unwrap_or("");
        if name.is_empty()
            || version.is_empty()
            || !source.starts_with("registry+")
            || !source.contains("crates.io")
        {
            continue;
        }
        result.push(Package {
            ecosystem: "crates.io".to_owned(),
            name: name.to_owned(),
            version: version.to_owned(),
            lockfile: lockfile.to_owned(),
        });
    }
    Ok(result)
}

fn parse_package_lock(content: &str, lockfile: &str) -> Result<Vec<Package>, ParseLockError> {
    let document: Value = serde_json::from_str(content)
        .map_err(|error| ParseLockError::Invalid(format!("invalid JSON: {error}")))?;
    let version = document
        .get("lockfileVersion")
        .and_then(Value::as_u64)
        .unwrap_or(1);
    if !(2..=3).contains(&version) {
        return Err(ParseLockError::Unsupported(format!(
            "npm lockfileVersion {version} is not supported; only v2/v3 are parsed."
        )));
    }
    let packages = document
        .get("packages")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            ParseLockError::Invalid("missing packages object in npm lockfile".to_owned())
        })?;
    let mut result = Vec::new();
    for (path, metadata) in packages {
        if path.is_empty() || metadata.get("link").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        let name = metadata
            .get("name")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| npm_name_from_path(path));
        let version = metadata.get("version").and_then(Value::as_str);
        if let (Some(name), Some(version)) = (name, version) {
            if !name.is_empty() && !version.is_empty() {
                result.push(Package {
                    ecosystem: "npm".to_owned(),
                    name,
                    version: version.to_owned(),
                    lockfile: lockfile.to_owned(),
                });
            }
        }
    }
    Ok(result)
}

fn npm_name_from_path(path: &str) -> Option<String> {
    let tail = path.rsplit("node_modules/").next()?;
    let mut parts = tail.split('/');
    let first = parts.next()?;
    if first.starts_with('@') {
        Some(format!("{}/{}", first, parts.next()?))
    } else {
        Some(first.to_owned())
    }
}

fn version_in_affected_range(version: &str, ranges: &[Value]) -> bool {
    let normalized = version.strip_prefix('v').unwrap_or(version);
    let Ok(candidate) = semver::Version::parse(normalized) else {
        return false;
    };

    for range in ranges {
        let range_type = range.get("type").and_then(Value::as_str).unwrap_or("");
        if range_type != "SEMVER" && range_type != "ECOSYSTEM" {
            continue;
        }
        let Some(events) = range.get("events").and_then(Value::as_array) else {
            continue;
        };
        let mut lower: Option<semver::Version> = None;
        for event in events {
            if let Some(introduced) = event.get("introduced").and_then(Value::as_str) {
                lower = if introduced == "0" {
                    Some(semver::Version::new(0, 0, 0))
                } else {
                    semver::Version::parse(introduced.strip_prefix('v').unwrap_or(introduced)).ok()
                };
            }
            if let Some(fixed) = event.get("fixed").and_then(Value::as_str) {
                if let Ok(upper) = semver::Version::parse(fixed.strip_prefix('v').unwrap_or(fixed))
                {
                    let after_lower = lower.as_ref().map_or(true, |start| candidate >= *start);
                    if after_lower && candidate < upper {
                        return true;
                    }
                }
                lower = None;
            }
            if let Some(last_affected) = event.get("last_affected").and_then(Value::as_str) {
                if let Ok(upper) =
                    semver::Version::parse(last_affected.strip_prefix('v').unwrap_or(last_affected))
                {
                    let after_lower = lower.as_ref().map_or(true, |start| candidate >= *start);
                    if after_lower && candidate <= upper {
                        return true;
                    }
                }
                lower = None;
            }
            if let Some(limit) = event.get("limit").and_then(Value::as_str) {
                if let Ok(upper) = semver::Version::parse(limit.strip_prefix('v').unwrap_or(limit))
                {
                    let after_lower = lower.as_ref().map_or(true, |start| candidate >= *start);
                    if after_lower && candidate < upper {
                        return true;
                    }
                }
                lower = None;
            }
        }
        if lower.as_ref().is_some_and(|start| candidate >= *start) {
            return true;
        }
    }
    false
}

fn fixed_versions(affected: &Value) -> Vec<String> {
    let mut fixed = BTreeSet::new();
    for range in affected
        .get("ranges")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        for event in range
            .get("events")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(version) = event.get("fixed").and_then(Value::as_str) {
                fixed.insert(version.to_owned());
            }
        }
    }
    fixed.into_iter().collect()
}

fn advisory_severity(advisory: &Value) -> Severity {
    let database_severity = advisory
        .pointer("/database_specific/severity")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_uppercase();
    match database_severity.as_str() {
        "CRITICAL" => return Severity::Critical,
        "HIGH" => return Severity::High,
        "MEDIUM" | "MODERATE" => return Severity::Medium,
        "LOW" => return Severity::Low,
        _ => {}
    }
    let score = advisory
        .get("severity")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|item| item.get("score").and_then(Value::as_str))
        .filter_map(|score| score.parse::<f32>().ok())
        .fold(0.0_f32, f32::max);
    if score >= 9.0 {
        Severity::Critical
    } else if score >= 7.0 {
        Severity::High
    } else if score >= 4.0 {
        Severity::Medium
    } else if score > 0.0 {
        Severity::Low
    } else {
        Severity::Medium
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    started.elapsed().as_millis().min(u64::MAX as u128) as u64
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

    #[test]
    fn batch_response_keeps_per_query_page_tokens() {
        let response: BatchResponse = serde_json::from_value(serde_json::json!({
            "results": [
                {
                    "vulns": [{"id": "GHSA-example"}],
                    "next_page_token": "page-two"
                },
                {"vulns": []}
            ]
        }))
        .unwrap();
        assert_eq!(response.results.len(), 2);
        assert_eq!(
            response.results[0].next_page_token.as_deref(),
            Some("page-two")
        );
        assert!(response.results[1].next_page_token.is_none());
    }

    #[test]
    fn parses_cargo_lock_registry_packages_only() {
        let content = r#"
version = 3

[[package]]
name = "serde"
version = "1.0.200"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "abc"

[[package]]
name = "workspace-app"
version = "0.1.0"

[[package]]
name = "private-crate"
version = "2.0.0"
source = "git+https://example.invalid/private-crate#deadbeef"
"#;
        let packages = parse_cargo_lock(content, "Cargo.lock").unwrap();
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].name, "serde");
        assert_eq!(packages[0].version, "1.0.200");
        assert_eq!(packages[0].ecosystem, "crates.io");
    }

    #[test]
    fn parses_npm_lockfile_v3_and_scoped_packages() {
        let content = r#"{
          "name": "demo",
          "lockfileVersion": 3,
          "packages": {
            "": {"name": "demo", "version": "1.0.0"},
            "node_modules/lodash": {"version": "4.17.20"},
            "node_modules/@scope/tool": {"version": "2.1.0"}
          }
        }"#;
        let packages = parse_package_lock(content, "package-lock.json").unwrap();
        assert_eq!(packages.len(), 2);
        assert!(packages.iter().any(|package| package.name == "lodash"));
        assert!(packages.iter().any(|package| package.name == "@scope/tool"));
    }

    #[test]
    fn rejects_unsupported_npm_lockfile_version() {
        let content = r#"{"lockfileVersion":1,"dependencies":{}}"#;
        assert!(matches!(
            parse_package_lock(content, "package-lock.json"),
            Err(ParseLockError::Unsupported(_))
        ));
    }

    #[test]
    fn parses_invalid_lockfile_as_an_error() {
        assert!(matches!(
            parse_cargo_lock("not = [valid", "Cargo.lock"),
            Err(ParseLockError::Invalid(_))
        ));
    }

    #[test]
    fn matches_semver_advisory_ranges_with_exclusive_fixed_version() {
        let ranges = vec![serde_json::json!({
            "type": "SEMVER",
            "events": [{"introduced": "1.0.0"}, {"fixed": "1.2.0"}]
        })];
        assert!(version_in_affected_range("1.0.0", &ranges));
        assert!(version_in_affected_range("1.1.9", &ranges));
        assert!(!version_in_affected_range("1.2.0", &ranges));
        assert!(!version_in_affected_range("0.9.9", &ranges));
    }

    #[test]
    fn supports_multiple_affected_version_intervals() {
        let ranges = vec![serde_json::json!({
            "type": "ECOSYSTEM",
            "events": [
                {"introduced": "0"}, {"fixed": "1.0.0"},
                {"introduced": "1.5.0"}, {"last_affected": "1.5.2"}
            ]
        })];
        assert!(version_in_affected_range("0.8.0", &ranges));
        assert!(!version_in_affected_range("1.2.0", &ranges));
        assert!(version_in_affected_range("1.5.2", &ranges));
        assert!(!version_in_affected_range("1.5.3", &ranges));
    }

    #[test]
    fn maps_advisory_severity_from_database_specific_field() {
        let advisory = serde_json::json!({"database_specific":{"severity":"CRITICAL"}});
        assert_eq!(advisory_severity(&advisory), Severity::Critical);
    }

    #[test]
    fn extracts_fixed_versions() {
        let affected = serde_json::json!({
          "ranges":[{"events":[{"introduced":"0"},{"fixed":"1.2.3"}]}]
        });
        assert_eq!(fixed_versions(&affected), vec!["1.2.3".to_owned()]);
    }
}
