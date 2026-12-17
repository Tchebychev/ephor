use std::collections::{BTreeMap, HashMap};
use std::time::Instant;

use rayon::prelude::*;

use crate::baseline::Baseline;
use crate::model::{
    EngineOutcome, EngineStatus, Finding, Pillar, ScanReport, ScanSummary, SuppressedFinding,
    SuppressionSource,
};
use crate::scanner::{EngineError, ScanRequest, Scanner};
use crate::suppression::{check_finding_suppression, current_utc_date_ymd};

/// Runtime options controlling orchestration and post-processing.
#[derive(Debug, Clone)]
pub struct RunOptions {
    pub request: ScanRequest,
    pub pillars: Vec<Pillar>,
    pub honor_legacy_ignores: bool,
    pub baseline: Option<Baseline>,
    pub today_ymd: Option<String>,
}

/// Orchestrates all active scanners in parallel and applies normalization, deduplication,
/// inline suppressions, and baseline filtering.
#[derive(Debug, Default)]
pub struct Runner;

impl Runner {
    pub fn run(&self, scanners: &[Box<dyn Scanner>], options: &RunOptions) -> ScanReport {
        let active_scanners: Vec<&dyn Scanner> = scanners
            .iter()
            .map(AsRef::as_ref)
            .filter(|s| options.pillars.contains(&s.pillar()))
            .collect();

        let results: Vec<(EngineOutcome, Vec<Finding>)> = active_scanners
            .par_iter()
            .map(|scanner| execute_one(*scanner, &options.request))
            .collect();

        let mut outcomes = Vec::with_capacity(results.len());
        let mut raw_findings = Vec::new();
        for (outcome, findings) in results {
            outcomes.push(outcome);
            raw_findings.extend(findings);
        }

        // Deduplicate by stable fingerprint, retaining the highest severity instance.
        let mut deduped: HashMap<String, Finding> = HashMap::with_capacity(raw_findings.len());
        for finding in raw_findings {
            match deduped.get(&finding.fingerprint) {
                Some(existing) if existing.severity >= finding.severity => {}
                _ => {
                    deduped.insert(finding.fingerprint.clone(), finding);
                }
            }
        }

        let today = options
            .today_ymd
            .clone()
            .unwrap_or_else(current_utc_date_ymd);

        let mut active = Vec::new();
        let mut suppressed = Vec::new();

        for finding in deduped.into_values() {
            if let Some((source, reason)) = check_finding_suppression(
                &options.request.target,
                &finding,
                options.honor_legacy_ignores,
                &today,
            ) {
                suppressed.push(SuppressedFinding {
                    finding,
                    source,
                    reason,
                });
                continue;
            }

            if options
                .baseline
                .as_ref()
                .is_some_and(|b| b.contains(&finding.fingerprint))
            {
                suppressed.push(SuppressedFinding {
                    finding,
                    source: SuppressionSource::Baseline,
                    reason: "matched baseline fingerprint".to_string(),
                });
                continue;
            }

            active.push(finding);
        }

        active.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.pillar.cmp(&b.pillar))
                .then_with(|| a.location.file.cmp(&b.location.file))
                .then_with(|| a.location.start_line.cmp(&b.location.start_line))
                .then_with(|| a.rule_id.cmp(&b.rule_id))
        });

        let summary = build_summary(&active, &suppressed, &outcomes);

        ScanReport {
            schema_version: ScanReport::CURRENT_SCHEMA_VERSION,
            target: options.request.target.display().to_string(),
            findings: active,
            suppressed,
            outcomes,
            summary,
        }
    }
}

fn execute_one(scanner: &dyn Scanner, request: &ScanRequest) -> (EngineOutcome, Vec<Finding>) {
    let start = Instant::now();
    let result = scanner.scan(request);
    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);

    match result {
        Ok(findings) => {
            let outcome = EngineOutcome {
                engine: scanner.name().to_string(),
                pillar: scanner.pillar(),
                status: EngineStatus::Succeeded,
                findings_count: findings.len(),
                duration_ms,
            };
            (outcome, findings)
        }
        Err(EngineError::Skipped(reason)) => {
            let outcome = EngineOutcome {
                engine: scanner.name().to_string(),
                pillar: scanner.pillar(),
                status: EngineStatus::Skipped { reason },
                findings_count: 0,
                duration_ms,
            };
            (outcome, Vec::new())
        }
        Err(err) => {
            let outcome = EngineOutcome {
                engine: scanner.name().to_string(),
                pillar: scanner.pillar(),
                status: EngineStatus::Failed {
                    reason: err.to_string(),
                },
                findings_count: 0,
                duration_ms,
            };
            (outcome, Vec::new())
        }
    }
}

fn build_summary(
    active: &[Finding],
    suppressed: &[SuppressedFinding],
    outcomes: &[EngineOutcome],
) -> ScanSummary {
    let mut by_severity = BTreeMap::new();
    let mut by_pillar = BTreeMap::new();

    for finding in active {
        *by_severity.entry(finding.severity).or_insert(0) += 1;
        *by_pillar.entry(finding.pillar).or_insert(0) += 1;
    }

    let mut engines_succeeded = 0;
    let mut engines_failed = 0;
    let mut engines_skipped = 0;

    for outcome in outcomes {
        match outcome.status {
            EngineStatus::Succeeded => engines_succeeded += 1,
            EngineStatus::Failed { .. } => engines_failed += 1,
            EngineStatus::Skipped { .. } => engines_skipped += 1,
        }
    }

    ScanSummary {
        total_active: active.len(),
        total_suppressed: suppressed.len(),
        by_severity,
        by_pillar,
        engines_succeeded,
        engines_failed,
        engines_skipped,
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::model::{Location, Severity};
    use crate::scanner::{Capabilities, EngineKind, ScanMode};

    struct FakeScanner {
        name: &'static str,
        pillar: Pillar,
        findings: Vec<Finding>,
        fail: bool,
    }

    impl Scanner for FakeScanner {
        fn name(&self) -> &str {
            self.name
        }

        fn pillar(&self) -> Pillar {
            self.pillar
        }

        fn capabilities(&self) -> Capabilities {
            Capabilities {
                supports_offline: true,
                supports_diff: true,
                supports_staged: true,
                kind: EngineKind::Native,
            }
        }

        fn scan(&self, _request: &ScanRequest) -> Result<Vec<Finding>, EngineError> {
            if self.fail {
                return Err(EngineError::ExecutionFailed("boom".to_string()));
            }
            Ok(self.findings.clone())
        }
    }

    fn make_finding(fp: &str, severity: Severity, pillar: Pillar) -> Finding {
        Finding {
            pillar,
            rule_id: "r1".to_string(),
            title: "title".to_string(),
            message: "msg".to_string(),
            severity,
            location: Location {
                file: "nonexistent.py".to_string(),
                start_line: 1,
                end_line: None,
                start_column: None,
                end_column: None,
            },
            fingerprint: fp.to_string(),
            engine: "fake".to_string(),
            snippet: None,
            remediation: None,
            metadata: BTreeMap::new(),
        }
    }

    #[test]
    fn deduplicates_baselines_and_sorts_findings() {
        let scanners: Vec<Box<dyn Scanner>> = vec![
            Box::new(FakeScanner {
                name: "s1",
                pillar: Pillar::Sast,
                findings: vec![
                    make_finding("fp-dup", Severity::Medium, Pillar::Sast),
                    make_finding("fp-dup", Severity::Critical, Pillar::Sast),
                    make_finding("fp-baselined", Severity::High, Pillar::Sast),
                ],
                fail: false,
            }),
            Box::new(FakeScanner {
                name: "s2",
                pillar: Pillar::Sca,
                findings: Vec::new(),
                fail: true,
            }),
        ];

        let mut baseline = Baseline::default();
        baseline.fingerprints.insert("fp-baselined".to_string());

        let report = Runner.run(
            &scanners,
            &RunOptions {
                request: ScanRequest {
                    target: PathBuf::from("."),
                    mode: ScanMode::Full,
                    diff_scope: None,
                    excludes: Vec::new(),
                    offline: true,
                },
                pillars: vec![Pillar::Sast, Pillar::Sca],
                honor_legacy_ignores: false,
                baseline: Some(baseline),
                today_ymd: Some("2026-12-17".to_string()),
            },
        );

        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].severity, Severity::Critical);
        assert_eq!(report.suppressed.len(), 1);
        assert_eq!(report.summary.engines_succeeded, 1);
        assert_eq!(report.summary.engines_failed, 1);
    }
}
