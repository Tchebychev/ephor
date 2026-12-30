use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::AtomicBool;
use std::time::Instant;

use rayon::prelude::*;

use crate::baseline::Baseline;
use crate::exclude::ExcludeMatcher;
use crate::model::{
    EngineOutcome, EngineStatus, Finding, Pillar, ScanReport, ScanSummary, SuppressedFinding,
    SuppressionSource,
};
use crate::scanner::{EngineError, ScanRequest, Scanner};
use crate::suppression::{current_utc_date_ymd, SuppressionCheck, SuppressionFileCache};

/// Runtime options controlling orchestration and post-processing.
#[derive(Debug, Clone)]
pub struct RunOptions {
    pub request: ScanRequest,
    pub pillars: Vec<Pillar>,
    pub honor_legacy_ignores: bool,
    pub baseline: Option<Baseline>,
    pub today_ymd: Option<String>,
}

/// Orchestrates all active scanners in parallel and applies normalization, exclusion filtering,
/// deduplication, inline suppressions, and baseline filtering.
#[derive(Debug, Default)]
pub struct Runner;

/// Progress notifications emitted around each active engine execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunnerEvent {
    ScannerStarted {
        engine: String,
        pillar: Pillar,
    },
    ScannerFinished {
        engine: String,
        pillar: Pillar,
        status: RunnerEventStatus,
        findings_count: usize,
        duration_ms: u64,
    },
}

/// Outcome of an individual scanner, without exposing engine error text to observers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunnerEventStatus {
    Succeeded,
    Failed,
    Skipped,
}

impl Runner {
    pub fn run(&self, scanners: &[Box<dyn Scanner>], options: &RunOptions) -> ScanReport {
        self.run_cancellable(scanners, options, None)
    }

    pub fn run_cancellable(
        &self,
        scanners: &[Box<dyn Scanner>],
        options: &RunOptions,
        cancel: Option<&AtomicBool>,
    ) -> ScanReport {
        self.run_cancellable_with_events(scanners, options, cancel, |_| {})
    }

    /// Runs every active scanner while reporting start/finish events to a thread-safe observer.
    ///
    /// Error details are deliberately excluded from [`RunnerEvent`] so callers can safely
    /// persist progress without accidentally exposing scanner output or source data.
    pub fn run_cancellable_with_events<F>(
        &self,
        scanners: &[Box<dyn Scanner>],
        options: &RunOptions,
        cancel: Option<&AtomicBool>,
        observer: F,
    ) -> ScanReport
    where
        F: Fn(RunnerEvent) + Send + Sync,
    {
        let (exclude_matcher, mut warnings) =
            ExcludeMatcher::from_patterns(&options.request.excludes);

        let active_scanners: Vec<&dyn Scanner> = scanners
            .iter()
            .map(AsRef::as_ref)
            .filter(|s| options.pillars.contains(&s.pillar()))
            .collect();

        let results: Vec<(EngineOutcome, Vec<Finding>)> = active_scanners
            .par_iter()
            .map(|scanner| execute_one(*scanner, &options.request, cancel, &observer))
            .collect();

        let target = &options.request.target;
        let mut outcomes = Vec::with_capacity(results.len());
        let mut raw_findings = Vec::new();
        for (mut outcome, findings) in results {
            let kept: Vec<Finding> = findings
                .into_iter()
                .filter(|f| !exclude_matcher.is_excluded_under(target, &f.location.file))
                .collect();
            outcome.findings_count = kept.len();
            outcomes.push(outcome);
            raw_findings.extend(kept);
        }

        let deduped = deduplicate_findings(raw_findings);
        let today = options
            .today_ymd
            .clone()
            .unwrap_or_else(current_utc_date_ymd);

        let (mut active, mut suppressed) =
            apply_suppressions_and_baseline(deduped, options, &today, &mut warnings);

        active.sort_by(compare_findings);
        suppressed.sort_by(|a, b| compare_findings(&a.finding, &b.finding));
        warnings.sort();
        warnings.dedup();

        let summary = build_summary(&active, &suppressed, &outcomes);

        ScanReport {
            schema_version: ScanReport::CURRENT_SCHEMA_VERSION,
            target: options.request.target.display().to_string(),
            findings: active,
            suppressed,
            outcomes,
            warnings,
            dependency_graphs: None,
            summary,
        }
    }
}

fn deduplicate_findings(raw_findings: Vec<Finding>) -> Vec<Finding> {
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
    deduped.into_values().collect()
}

fn apply_suppressions_and_baseline(
    findings: Vec<Finding>,
    options: &RunOptions,
    today: &str,
    warnings: &mut Vec<String>,
) -> (Vec<Finding>, Vec<SuppressedFinding>) {
    let mut active = Vec::new();
    let mut suppressed = Vec::new();
    let mut file_cache = SuppressionFileCache::default();

    for finding in findings {
        match file_cache.check(
            &options.request.target,
            &finding,
            options.honor_legacy_ignores,
            today,
        ) {
            SuppressionCheck::Suppressed { source, reason } => {
                suppressed.push(SuppressedFinding {
                    finding,
                    source,
                    reason,
                });
                continue;
            }
            SuppressionCheck::Expired {
                rule_id,
                expires,
                file,
                line,
            } => {
                warnings.push(format!(
                    "expired inline waiver for '{rule_id}' at {file}:{line} (expired on {expires})"
                ));
            }
            SuppressionCheck::None => {}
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

    (active, suppressed)
}

fn compare_findings(a: &Finding, b: &Finding) -> Ordering {
    b.severity
        .cmp(&a.severity)
        .then_with(|| a.pillar.cmp(&b.pillar))
        .then_with(|| a.location.file.cmp(&b.location.file))
        .then_with(|| a.location.start_line.cmp(&b.location.start_line))
        .then_with(|| a.rule_id.cmp(&b.rule_id))
}

fn execute_one(
    scanner: &dyn Scanner,
    request: &ScanRequest,
    cancel: Option<&AtomicBool>,
    observer: &(dyn Fn(RunnerEvent) + Sync),
) -> (EngineOutcome, Vec<Finding>) {
    let start = Instant::now();
    let engine = scanner.name().to_string();
    let pillar = scanner.pillar();
    observer(RunnerEvent::ScannerStarted {
        engine: engine.clone(),
        pillar,
    });
    let result = scanner.scan_cancellable(request, cancel);
    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);

    let (outcome, findings) = match result {
        Ok(findings) => {
            let outcome = EngineOutcome {
                engine: engine.clone(),
                pillar,
                status: EngineStatus::Succeeded,
                findings_count: findings.len(),
                duration_ms,
            };
            (outcome, findings)
        }
        Err(EngineError::Skipped(reason)) => {
            let outcome = EngineOutcome {
                engine: engine.clone(),
                pillar,
                status: EngineStatus::Skipped { reason },
                findings_count: 0,
                duration_ms,
            };
            (outcome, Vec::new())
        }
        Err(err) => {
            let outcome = EngineOutcome {
                engine: engine.clone(),
                pillar,
                status: EngineStatus::Failed {
                    reason: err.to_string(),
                },
                findings_count: 0,
                duration_ms,
            };
            (outcome, Vec::new())
        }
    };

    let status = match outcome.status {
        EngineStatus::Succeeded => RunnerEventStatus::Succeeded,
        EngineStatus::Failed { .. } => RunnerEventStatus::Failed,
        EngineStatus::Skipped { .. } => RunnerEventStatus::Skipped,
    };
    observer(RunnerEvent::ScannerFinished {
        engine,
        pillar,
        status,
        findings_count: outcome.findings_count,
        duration_ms,
    });

    (outcome, findings)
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
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::model::{Location, Severity};
    use crate::scanner::{Capabilities, EngineKind, ScanMode};

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("ephor-runner-{label}-{pid}-{seq}"));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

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

    fn make_finding_at(
        fp: &str,
        severity: Severity,
        pillar: Pillar,
        file: &str,
        start_line: u32,
    ) -> Finding {
        Finding {
            pillar,
            rule_id: "r1".to_string(),
            title: "title".to_string(),
            message: "msg".to_string(),
            severity,
            location: Location {
                file: file.to_string(),
                start_line,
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

    fn make_finding(fp: &str, severity: Severity, pillar: Pillar) -> Finding {
        make_finding_at(fp, severity, pillar, "nonexistent.py", 1)
    }

    fn finding_in(fp: &str, severity: Severity, pillar: Pillar, file: &str) -> Finding {
        make_finding_at(fp, severity, pillar, file, 1)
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
        assert_eq!(report.warnings, Vec::<String>::new());
        assert_eq!(report.summary.engines_succeeded, 1);
        assert_eq!(report.summary.engines_failed, 1);
    }

    #[test]
    fn notifies_observer_when_each_active_scanner_starts_and_finishes() {
        let scanners: Vec<Box<dyn Scanner>> = vec![
            Box::new(FakeScanner {
                name: "sast-engine",
                pillar: Pillar::Sast,
                findings: Vec::new(),
                fail: false,
            }),
            Box::new(FakeScanner {
                name: "sca-engine",
                pillar: Pillar::Sca,
                findings: Vec::new(),
                fail: true,
            }),
        ];
        let events = Arc::new(Mutex::new(Vec::new()));
        let observed_events = Arc::clone(&events);

        let report = Runner.run_cancellable_with_events(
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
                baseline: None,
                today_ymd: Some("2026-12-17".to_string()),
            },
            None,
            move |event| observed_events.lock().expect("lock events").push(event),
        );

        assert_eq!(report.outcomes.len(), 2);
        let events = events.lock().expect("lock events");
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(event, RunnerEvent::ScannerStarted { .. }))
                .count(),
            2
        );
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(event, RunnerEvent::ScannerFinished { .. }))
                .count(),
            2
        );
        assert!(events.iter().any(|event| matches!(
            event,
            RunnerEvent::ScannerFinished {
                engine,
                status: RunnerEventStatus::Failed,
                findings_count: 0,
                ..
            } if engine == "sca-engine"
        )));
        for engine in ["sast-engine", "sca-engine"] {
            let started = events
                .iter()
                .position(|event| matches!(event, RunnerEvent::ScannerStarted { engine: name, .. } if name == engine))
                .expect("scanner start event");
            let finished = events
                .iter()
                .position(|event| matches!(event, RunnerEvent::ScannerFinished { engine: name, .. } if name == engine))
                .expect("scanner finish event");
            assert!(
                started < finished,
                "each scanner must finish after it starts"
            );
        }
    }

    #[test]
    fn applies_global_excludes_across_all_pillars() {
        let scanners: Vec<Box<dyn Scanner>> = vec![
            Box::new(FakeScanner {
                name: "opengrep",
                pillar: Pillar::Sast,
                findings: vec![
                    finding_in("sast-ex", Severity::High, Pillar::Sast, "vendor/a.py"),
                    finding_in("sast-ok", Severity::High, Pillar::Sast, "src/app.py"),
                ],
                fail: false,
            }),
            Box::new(FakeScanner {
                name: "osv-scanner",
                pillar: Pillar::Sca,
                findings: vec![
                    finding_in("sca-ex", Severity::High, Pillar::Sca, "src/vendor/go.mod"),
                    finding_in("sca-ok", Severity::High, Pillar::Sca, "go.mod"),
                ],
                fail: false,
            }),
            Box::new(FakeScanner {
                name: "gitleaks",
                pillar: Pillar::Secrets,
                findings: vec![
                    finding_in("sec-ex", Severity::Critical, Pillar::Secrets, "a.min.js"),
                    finding_in("sec-ok", Severity::Critical, Pillar::Secrets, "prod.env"),
                ],
                fail: false,
            }),
        ];

        let excludes = vec![
            "**/vendor/**".to_string(),
            "*.min.js".to_string(),
            "[broken".to_string(),
        ];
        let report = Runner.run(
            &scanners,
            &RunOptions {
                request: ScanRequest {
                    target: PathBuf::from("."),
                    mode: ScanMode::Full,
                    diff_scope: None,
                    excludes,
                    offline: true,
                },
                pillars: Pillar::all().to_vec(),
                honor_legacy_ignores: false,
                baseline: None,
                today_ymd: Some("2026-12-17".to_string()),
            },
        );

        let kept_fps: Vec<&str> = report
            .findings
            .iter()
            .map(|f| f.fingerprint.as_str())
            .collect();
        assert_eq!(kept_fps.len(), 3);
        assert!(kept_fps.contains(&"sast-ok"));
        assert!(kept_fps.contains(&"sca-ok"));
        assert!(kept_fps.contains(&"sec-ok"));
        assert!(report.outcomes.iter().all(|o| o.findings_count == 1));
        assert_eq!(report.warnings.len(), 1);
        assert!(report.warnings[0].contains("[broken"));
    }

    #[test]
    fn expired_waiver_keeps_finding_active_and_emits_warning() {
        let dir = temp_dir("expired-waiver");
        let source = concat!(
            "# ephor:ignore[r1] reason=\"Still valid\" expires=\"2099-01-01\"\n",
            "active_suppressed()\n",
            "# ephor:ignore[r1] reason=\"Expired\" expires=\"2020-01-01\"\n",
            "still_reported()\n",
        );
        fs::write(dir.join("app.py"), source).expect("write source");

        let scanners: Vec<Box<dyn Scanner>> = vec![Box::new(FakeScanner {
            name: "opengrep",
            pillar: Pillar::Sast,
            findings: vec![
                make_finding_at("fp-valid", Severity::High, Pillar::Sast, "app.py", 2),
                make_finding_at("fp-expired", Severity::High, Pillar::Sast, "app.py", 4),
            ],
            fail: false,
        })];

        let report = Runner.run(
            &scanners,
            &RunOptions {
                request: ScanRequest {
                    target: dir.clone(),
                    mode: ScanMode::Full,
                    diff_scope: None,
                    excludes: Vec::new(),
                    offline: true,
                },
                pillars: vec![Pillar::Sast],
                honor_legacy_ignores: false,
                baseline: None,
                today_ymd: Some("2026-12-17".to_string()),
            },
        );

        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].fingerprint, "fp-expired");
        assert_eq!(report.suppressed.len(), 1);
        assert_eq!(report.suppressed[0].source, SuppressionSource::Inline);
        assert_eq!(report.warnings.len(), 1);
        assert!(report.warnings[0].contains("expired inline waiver"));
        assert!(report.warnings[0].contains("2020-01-01"));

        let _ = fs::remove_dir_all(&dir);
    }
}
