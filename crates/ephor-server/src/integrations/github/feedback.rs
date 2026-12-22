//! Asynchronous GitHub PR feedback worker (`github_pr_feedback`): publishes Check Runs
//! with paginated inline annotations (batches of 50, capped at 100) and idempotently upserts
//! 1 PR summary comment (`<!-- ephor:pr-summary -->`) with zero raw secrets.

use std::fmt::Write as _;

use ephor_core::model::{EngineOutcome, EngineStatus};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

use crate::audit::{self, AuditEvent};
use crate::ingestion::redaction::scrub_text_for_secrets;
use crate::integrations::github::client::{
    split_repo_full_name, CheckRunAnnotation, CheckRunOutput, CreateCheckRunRequest,
    GitHubApiClient, GitHubClientError, UpdateCheckRunRequest, DEFAULT_MAX_PR_ANNOTATIONS,
    GITHUB_MAX_ANNOTATIONS_PER_REQUEST,
};
use crate::integrations::github::{GitHubInstallationRow, GitHubRuntime};
use crate::worker::Job;

/// Canonical PostgreSQL `jobs.job_type` key for asynchronous GitHub PR feedback delivery.
pub const JOB_TYPE_GITHUB_PR_FEEDBACK: &str = "github_pr_feedback";

/// Default retry attempts for `github_pr_feedback` jobs (backs off on rate limits / transient 5xx).
pub const GITHUB_PR_FEEDBACK_MAX_ATTEMPTS: i32 = 5;

/// Stable HTML marker embedded in the single idempotent `ephor` PR summary comment.
pub const PR_COMMENT_MARKER: &str = "<!-- ephor:pr-summary -->";

/// Check Run name published on pull requests.
pub const CHECK_RUN_NAME: &str = "ephor Security";

/// Maximum rows included in the PR comment's top-findings markdown table.
const MAX_PR_COMMENT_TOP_FINDINGS: usize = 10;

/// Safe maximum length for Check Run `output.summary` (GitHub hard limit is 65,535 chars).
const MAX_CHECK_RUN_SUMMARY_CHARS: usize = 60_000;

/// Safe maximum length for Check Run `annotation.title` (GitHub hard limit is 255 chars).
const MAX_ANNOTATION_TITLE_CHARS: usize = 250;

/// Safe maximum length for Check Run `annotation.message` (GitHub hard limit is 64 KB).
const MAX_ANNOTATION_MESSAGE_CHARS: usize = 8_000;

#[derive(Debug, sqlx::FromRow)]
struct FeedbackContextRow {
    scan_run_id: Uuid,
    project_id: Uuid,
    organization_id: Uuid,
    organization_slug: String,
    project_slug: String,
    project_name: String,
    commit_sha: String,
    pr_number: Option<i32>,
    quality_gate_status: String,
    outcomes_json: Value,
    summary_json: Value,
    installation_uuid: Uuid,
    repo_full_name: String,
    link_pr_comment_enabled: Option<bool>,
}

#[derive(Debug, sqlx::FromRow)]
struct PrAlertRow {
    id: Uuid,
    pillar: String,
    rule_id: String,
    title: String,
    message: String,
    severity: String,
    file_path: String,
    start_line: i32,
    end_line: Option<i32>,
    start_column: Option<i32>,
    end_column: Option<i32>,
    presence: String,
    remediation_summary: Option<String>,
    active_triage_decision: Option<String>,
}

/// Executes a claimed `github_pr_feedback` background job from PostgreSQL `jobs`.
#[allow(clippy::too_many_lines)]
pub async fn process_github_pr_feedback_job(
    pool: PgPool,
    job: Job,
    runtime: GitHubRuntime,
) -> Result<(), String> {
    let scan_run_id = job
        .payload
        .get("scan_run_id")
        .and_then(Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or_else(|| {
            "github_pr_feedback job payload missing valid UUID `scan_run_id`".to_string()
        })?;

    let Some(ctx) = load_feedback_context(&pool, scan_run_id)
        .await
        .map_err(|err| format!("database error loading GitHub PR feedback context: {err}"))?
    else {
        tracing::info!(
            %scan_run_id,
            "skipping github_pr_feedback: scan_run or GitHub project link no longer exists"
        );
        return Ok(());
    };

    let Some(pr_number) = ctx.pr_number else {
        tracing::debug!(%scan_run_id, "skipping github_pr_feedback: scan is not a PR scan");
        return Ok(());
    };

    let Some((owner, repo)) = split_repo_full_name(&ctx.repo_full_name) else {
        tracing::warn!(
            %scan_run_id,
            repo_full_name = %ctx.repo_full_name,
            "skipping github_pr_feedback: invalid repo_full_name format"
        );
        return Ok(());
    };

    let Some(inst) = load_installation_by_id(&pool, ctx.installation_uuid)
        .await
        .map_err(|err| format!("database error loading GitHub installation: {err}"))?
    else {
        tracing::info!(
            %scan_run_id,
            installation_id = %ctx.installation_uuid,
            "skipping github_pr_feedback: GitHub installation was deleted"
        );
        return Ok(());
    };

    let http = runtime
        .build_http_client(inst.custom_ca_pem.as_deref())
        .map_err(|err| format!("failed to build GitHub HTTP client: {err}"))?;
    let api = GitHubApiClient::new(&inst.api_base_url, http);

    let alerts = load_pr_alerts(&pool, ctx.project_id, pr_number)
        .await
        .map_err(|err| format!("database error loading PR alerts: {err}"))?;

    let conclusion = map_check_run_conclusion(&ctx.quality_gate_status, &ctx.outcomes_json);
    let ui_pr_url = build_pr_ui_url(
        runtime.public_base_url.as_deref(),
        &ctx.organization_slug,
        &ctx.project_slug,
        pr_number,
    );

    let active_alerts: Vec<&PrAlertRow> = alerts
        .iter()
        .filter(|a| a.presence == "open" && a.active_triage_decision.is_none())
        .collect();

    let suppressed_count = compute_suppressed_count(&alerts, &ctx.summary_json);
    let triaged_count = alerts
        .iter()
        .filter(|a| a.presence != "fixed" && a.active_triage_decision.is_some())
        .count();

    let all_annotations: Vec<CheckRunAnnotation> = active_alerts
        .iter()
        .take(DEFAULT_MAX_PR_ANNOTATIONS)
        .map(|alert| {
            build_check_run_annotation(
                alert,
                runtime.public_base_url.as_deref(),
                &ctx.organization_slug,
                &ctx.project_slug,
            )
        })
        .collect();

    let output_title = build_check_run_title(conclusion, active_alerts.len(), suppressed_count);
    let output_summary = build_check_run_summary(
        conclusion,
        &ctx,
        &active_alerts,
        suppressed_count,
        triaged_count,
        all_annotations.len(),
        ui_pr_url.as_deref(),
    );

    let check_run_id = publish_check_run_with_pagination(
        &pool,
        &runtime,
        &inst,
        &api,
        owner,
        repo,
        &ctx.commit_sha,
        ctx.scan_run_id,
        conclusion,
        ui_pr_url.as_deref(),
        &output_title,
        &output_summary,
        &all_annotations,
    )
    .await?;

    let pr_comment_enabled = ctx
        .link_pr_comment_enabled
        .unwrap_or(inst.pr_comment_enabled_default);

    let comment_id = if pr_comment_enabled {
        let comment_body = build_pr_comment_markdown(
            conclusion,
            &ctx,
            &active_alerts,
            suppressed_count,
            triaged_count,
            ui_pr_url.as_deref(),
        );
        let id = upsert_pr_comment(
            &pool,
            &runtime,
            &inst,
            &api,
            ctx.project_id,
            owner,
            repo,
            pr_number,
            &comment_body,
        )
        .await?;
        Some(id)
    } else {
        None
    };

    let target_id = ctx.scan_run_id.to_string();
    let _ = audit::record_event(
        &pool,
        AuditEvent {
            organization_id: ctx.organization_id,
            actor_user_id: None,
            actor_label: "system:github-feedback",
            action: "github.pr_feedback.published",
            target_type: "scan_run",
            target_id: Some(&target_id),
            metadata: json!({
                "project_slug": ctx.project_slug,
                "repo_full_name": ctx.repo_full_name,
                "pr_number": pr_number,
                "commit_sha": ctx.commit_sha,
                "conclusion": conclusion,
                "check_run_id": check_run_id,
                "annotations_published": all_annotations.len(),
                "pr_comment_id": comment_id,
                "suppressed_in_code_count": suppressed_count,
            }),
        },
    )
    .await;

    Ok(())
}

/// Maps `ephor Server`'s Security Gate status + engine outcomes to a GitHub Check Run conclusion.
///
/// - `fail` -> `"failure"`
/// - `pass` with all executed engines succeeding -> `"success"`
/// - `pass` with any failed engine or empty outcomes (partial coverage) or `pending` -> `"neutral"`
pub fn map_check_run_conclusion(quality_gate_status: &str, outcomes_json: &Value) -> &'static str {
    match quality_gate_status.trim().to_ascii_lowercase().as_str() {
        "fail" => "failure",
        "pass" => {
            let outcomes: Vec<EngineOutcome> =
                serde_json::from_value(outcomes_json.clone()).unwrap_or_default();
            if outcomes.is_empty() {
                return "neutral";
            }
            let any_failed = outcomes
                .iter()
                .any(|o| matches!(o.status, EngineStatus::Failed { .. }));
            if any_failed {
                "neutral"
            } else {
                "success"
            }
        }
        _ => "neutral",
    }
}

#[allow(clippy::too_many_arguments)]
async fn publish_check_run_with_pagination(
    pool: &PgPool,
    runtime: &GitHubRuntime,
    inst: &GitHubInstallationRow,
    api: &GitHubApiClient,
    owner: &str,
    repo: &str,
    commit_sha: &str,
    scan_run_id: Uuid,
    conclusion: &str,
    details_url: Option<&str>,
    title: &str,
    summary: &str,
    annotations: &[CheckRunAnnotation],
) -> Result<i64, String> {
    let mut chunks = annotations.chunks(GITHUB_MAX_ANNOTATIONS_PER_REQUEST);
    let first_batch: Vec<CheckRunAnnotation> = chunks.next().unwrap_or(&[]).to_vec();

    let create_req = CreateCheckRunRequest {
        name: CHECK_RUN_NAME.to_string(),
        head_sha: commit_sha.to_string(),
        status: "completed".to_string(),
        conclusion: conclusion.to_string(),
        details_url: details_url.map(str::to_string),
        external_id: Some(scan_run_id.to_string()),
        output: CheckRunOutput {
            title: title.to_string(),
            summary: summary.to_string(),
            text: None,
            annotations: first_batch,
        },
    };

    let created = call_with_fresh_iat(pool, runtime, inst, api, |token| {
        let req = create_req.clone();
        async move { api.create_check_run(&token, owner, repo, &req).await }
    })
    .await?;

    let check_run_id = created.id;

    for next_batch in chunks {
        let patch_req = UpdateCheckRunRequest {
            output: CheckRunOutput {
                title: title.to_string(),
                summary: summary.to_string(),
                text: None,
                annotations: next_batch.to_vec(),
            },
        };
        call_with_fresh_iat(pool, runtime, inst, api, |token| {
            let req = patch_req.clone();
            async move {
                api.update_check_run(&token, owner, repo, check_run_id, &req)
                    .await
            }
        })
        .await?;
    }

    Ok(check_run_id)
}

#[allow(clippy::too_many_arguments)]
async fn upsert_pr_comment(
    pool: &PgPool,
    runtime: &GitHubRuntime,
    inst: &GitHubInstallationRow,
    api: &GitHubApiClient,
    project_id: Uuid,
    owner: &str,
    repo: &str,
    pr_number: i32,
    body: &str,
) -> Result<i64, String> {
    let stored_comment_id: Option<i64> = sqlx::query_scalar(
        "SELECT comment_id
         FROM github_pr_comments
         WHERE project_id = $1 AND pr_number = $2",
    )
    .bind(project_id)
    .bind(pr_number)
    .fetch_optional(pool)
    .await
    .map_err(|err| format!("database error reading github_pr_comments: {err}"))?;

    if let Some(comment_id) = stored_comment_id {
        let patch_res = call_with_fresh_iat_raw(pool, runtime, inst, api, |token| async move {
            api.update_issue_comment(&token, owner, repo, comment_id, body)
                .await
        })
        .await;

        match patch_res {
            Ok(updated) => {
                save_pr_comment_id(pool, project_id, pr_number, updated.id).await?;
                return Ok(updated.id);
            }
            Err(err) if err.is_not_found() => {
                tracing::info!(
                    %project_id,
                    pr_number,
                    comment_id,
                    "previously stored PR comment no longer exists on GitHub; recreating"
                );
            }
            Err(err) => return Err(format!("failed to update GitHub PR comment: {err}")),
        }
    }

    // Fallback scan for an existing marked comment (handles races or manual DB resets).
    let existing_comments = call_with_fresh_iat(pool, runtime, inst, api, |token| async move {
        api.list_issue_comments(&token, owner, repo, pr_number)
            .await
    })
    .await?;

    if let Some(found) = existing_comments.into_iter().find(|c| {
        c.body
            .as_deref()
            .is_some_and(|b| b.contains(PR_COMMENT_MARKER))
    }) {
        let updated = call_with_fresh_iat(pool, runtime, inst, api, |token| async move {
            api.update_issue_comment(&token, owner, repo, found.id, body)
                .await
        })
        .await?;
        save_pr_comment_id(pool, project_id, pr_number, updated.id).await?;
        return Ok(updated.id);
    }

    let created = call_with_fresh_iat(pool, runtime, inst, api, |token| async move {
        api.create_issue_comment(&token, owner, repo, pr_number, body)
            .await
    })
    .await?;
    save_pr_comment_id(pool, project_id, pr_number, created.id).await?;
    Ok(created.id)
}

async fn save_pr_comment_id(
    pool: &PgPool,
    project_id: Uuid,
    pr_number: i32,
    comment_id: i64,
) -> Result<(), String> {
    sqlx::query(
        "INSERT INTO github_pr_comments (project_id, pr_number, comment_id)
         VALUES ($1, $2, $3)
         ON CONFLICT (project_id, pr_number)
         DO UPDATE SET comment_id = EXCLUDED.comment_id, updated_at = now()",
    )
    .bind(project_id)
    .bind(pr_number)
    .bind(comment_id)
    .execute(pool)
    .await
    .map_err(|err| format!("database error upserting github_pr_comments: {err}"))?;
    Ok(())
}

async fn call_with_fresh_iat<T, F, Fut>(
    pool: &PgPool,
    runtime: &GitHubRuntime,
    inst: &GitHubInstallationRow,
    api: &GitHubApiClient,
    op: F,
) -> Result<T, String>
where
    F: Fn(String) -> Fut,
    Fut: std::future::Future<Output = Result<T, GitHubClientError>>,
{
    call_with_fresh_iat_raw(pool, runtime, inst, api, op)
        .await
        .map_err(|err| err.to_string())
}

async fn call_with_fresh_iat_raw<T, F, Fut>(
    pool: &PgPool,
    runtime: &GitHubRuntime,
    inst: &GitHubInstallationRow,
    api: &GitHubApiClient,
    op: F,
) -> Result<T, GitHubClientError>
where
    F: Fn(String) -> Fut,
    Fut: std::future::Future<Output = Result<T, GitHubClientError>>,
{
    let token = runtime
        .get_installation_token(pool, inst, api)
        .await
        .map_err(GitHubClientError::InvalidResponse)?;

    match op((*token).clone()).await {
        Ok(val) => Ok(val),
        Err(err) if err.is_unauthorized() => {
            runtime.iat_cache.invalidate(inst.id).await;
            let refreshed = runtime
                .get_installation_token(pool, inst, api)
                .await
                .map_err(GitHubClientError::InvalidResponse)?;
            op((*refreshed).clone()).await
        }
        Err(err) => Err(err),
    }
}

fn build_check_run_annotation(
    alert: &PrAlertRow,
    public_base_url: Option<&str>,
    org_slug: &str,
    project_slug: &str,
) -> CheckRunAnnotation {
    let start_line = alert.start_line.max(1);
    let end_line = alert.end_line.unwrap_or(start_line).max(start_line);

    // GitHub Check Runs API accepts start_column/end_column ONLY when start_line == end_line.
    let (start_column, end_column) = if start_line == end_line {
        match (alert.start_column, alert.end_column) {
            (Some(sc), Some(ec)) if sc >= 1 && ec >= sc => (Some(sc), Some(ec)),
            (Some(sc), None) if sc >= 1 => (Some(sc), Some(sc)),
            _ => (None, None),
        }
    } else {
        (None, None)
    };

    let annotation_level = match alert.severity.as_str() {
        "critical" | "high" => "failure",
        "medium" => "warning",
        _ => "notice",
    }
    .to_string();

    let safe_title = scrub_text_for_secrets(&alert.title);
    let safe_message = scrub_text_for_secrets(&alert.message);
    let pillar_tag = alert.pillar.to_ascii_uppercase();

    let title = truncate_chars(
        &format!("[{pillar_tag}] {} — {safe_title}", alert.rule_id),
        MAX_ANNOTATION_TITLE_CHARS,
    );

    let mut msg = format!(
        "Severity: {} | Rule: {}\n{safe_message}",
        alert.severity.to_ascii_uppercase(),
        alert.rule_id
    );
    if let Some(ref rem) = alert.remediation_summary {
        let safe_rem = scrub_text_for_secrets(rem);
        if !safe_rem.trim().is_empty() {
            let _ = write!(msg, "\n\nRemediation: {safe_rem}");
        }
    }
    if let Some(base) = public_base_url {
        let base = base.trim().trim_end_matches('/');
        if !base.is_empty() {
            let _ = write!(
                msg,
                "\n\nDetails: {base}/?org={org_slug}&project={project_slug}&alert={}",
                alert.id
            );
        }
    }

    CheckRunAnnotation {
        path: alert.file_path.clone(),
        start_line,
        end_line,
        start_column,
        end_column,
        annotation_level,
        message: truncate_chars(&msg, MAX_ANNOTATION_MESSAGE_CHARS),
        title: Some(title),
    }
}

fn build_check_run_title(conclusion: &str, active_count: usize, suppressed_count: usize) -> String {
    let verdict = match conclusion {
        "success" => "Security Gate Passed",
        "failure" => "Security Gate Failed",
        _ => "Partial Scan (Neutral)",
    };
    if suppressed_count > 0 {
        format!("{verdict} — {active_count} active finding(s), {suppressed_count} SuppressedInCode")
    } else {
        format!("{verdict} — {active_count} active finding(s)")
    }
}

fn build_check_run_summary(
    conclusion: &str,
    ctx: &FeedbackContextRow,
    active_alerts: &[&PrAlertRow],
    suppressed_count: usize,
    triaged_count: usize,
    annotations_published: usize,
    ui_pr_url: Option<&str>,
) -> String {
    let pillar_counts = count_by_pillar(active_alerts);
    let sev_counts = count_by_severity(active_alerts);

    let mut md = String::new();
    let _ = writeln!(
        md,
        "### ephor Security — {} (`{}`)\n",
        ctx.project_name,
        short_sha(&ctx.commit_sha)
    );
    let _ = writeln!(
        md,
        "- **Verdict**: `{conclusion}` (Security Gate: `{}`)",
        ctx.quality_gate_status
    );
    let _ = writeln!(
        md,
        "- **Active PR findings**: **{}** (SAST: {}, SCA: {}, Secrets: {})",
        active_alerts.len(),
        pillar_counts.sast,
        pillar_counts.sca,
        pillar_counts.secrets
    );
    let _ = writeln!(
        md,
        "- **Severities**: Critical: {}, High: {}, Medium: {}, Low: {}, Info: {}",
        sev_counts.critical, sev_counts.high, sev_counts.medium, sev_counts.low, sev_counts.info
    );
    let _ = writeln!(
        md,
        "- **SuppressedInCode**: **{suppressed_count}** | **Triaged**: {triaged_count}"
    );

    if active_alerts.len() > annotations_published {
        let _ = writeln!(
            md,
            "\n> Showing top **{annotations_published}** of **{}** active findings as inline annotations.",
            active_alerts.len()
        );
    }

    if let Some(url) = ui_pr_url {
        let _ = writeln!(md, "\n[Open PR findings in ephor Server]({url})");
    }

    truncate_chars(&md, MAX_CHECK_RUN_SUMMARY_CHARS)
}

fn build_pr_comment_markdown(
    conclusion: &str,
    ctx: &FeedbackContextRow,
    active_alerts: &[&PrAlertRow],
    suppressed_count: usize,
    triaged_count: usize,
    ui_pr_url: Option<&str>,
) -> String {
    let pillar_counts = count_by_pillar(active_alerts);
    let sev_counts = count_by_severity(active_alerts);

    let status_label = match conclusion {
        "success" => "PASS",
        "failure" => "FAIL",
        _ => "NEUTRAL",
    };

    let mut md = String::new();
    let _ = writeln!(md, "{PR_COMMENT_MARKER}");
    let _ = writeln!(
        md,
        "## ephor Security Report — **{status_label}** (`{}`)\n",
        short_sha(&ctx.commit_sha)
    );
    let _ = writeln!(md, "| Pillar | Active Findings |");
    let _ = writeln!(md, "| :--- | ---: |");
    let _ = writeln!(md, "| **SAST** | {} |", pillar_counts.sast);
    let _ = writeln!(md, "| **SCA** | {} |", pillar_counts.sca);
    let _ = writeln!(md, "| **Secrets** | {} |", pillar_counts.secrets);
    let _ = writeln!(md, "| **Total Active** | **{}** |\n", active_alerts.len());

    let _ = writeln!(
        md,
        "**Severities**: Critical `{}` · High `{}` · Medium `{}` · Low `{}` · Info `{}` · Triaged `{}`\n",
        sev_counts.critical,
        sev_counts.high,
        sev_counts.medium,
        sev_counts.low,
        sev_counts.info,
        triaged_count
    );

    if suppressed_count > 0 {
        let _ = writeln!(
            md,
            "> **SuppressedInCode**: **{suppressed_count}** new inline/baseline code suppression(s) detected in this PR (`ephor:ignore[...]`). Please review suppression justifications carefully.\n"
        );
    } else {
        let _ = writeln!(md, "**SuppressedInCode**: `0` new code suppressions.\n");
    }

    if !active_alerts.is_empty() {
        let _ = writeln!(md, "### Top Findings\n");
        let _ = writeln!(md, "| Severity | Pillar | Rule | Location | Title |");
        let _ = writeln!(md, "| :--- | :--- | :--- | :--- | :--- |");
        for alert in active_alerts.iter().take(MAX_PR_COMMENT_TOP_FINDINGS) {
            let safe_title = escape_md_cell(&scrub_text_for_secrets(&alert.title));
            let safe_rule = escape_md_cell(&alert.rule_id);
            let safe_loc = escape_md_cell(&format!("{}:{}", alert.file_path, alert.start_line));
            let _ = writeln!(
                md,
                "| `{}` | `{}` | `{safe_rule}` | `{safe_loc}` | {safe_title} |",
                alert.severity.to_ascii_uppercase(),
                alert.pillar.to_ascii_uppercase(),
            );
        }
        if active_alerts.len() > MAX_PR_COMMENT_TOP_FINDINGS {
            let remaining = active_alerts.len() - MAX_PR_COMMENT_TOP_FINDINGS;
            let _ = writeln!(
                md,
                "\n_…and {remaining} additional active finding(s) in ephor Server._"
            );
        }
        md.push('\n');
    }

    if let Some(url) = ui_pr_url {
        let _ = writeln!(
            md,
            "[View full PR report & triage in ephor Server]({url}) · Scan `{}`",
            ctx.scan_run_id
        );
    } else {
        let _ = writeln!(
            md,
            "View full PR report in **ephor Server** (`org: {}`, `project: {}`, `scan: {}`).",
            ctx.organization_slug, ctx.project_slug, ctx.scan_run_id
        );
    }

    md
}

fn build_pr_ui_url(
    public_base_url: Option<&str>,
    org_slug: &str,
    project_slug: &str,
    pr_number: i32,
) -> Option<String> {
    let base = public_base_url?.trim().trim_end_matches('/');
    if base.is_empty() {
        return None;
    }
    Some(format!(
        "{base}/?org={org_slug}&project={project_slug}&pr={pr_number}"
    ))
}

#[derive(Default)]
struct PillarCounts {
    sast: usize,
    sca: usize,
    secrets: usize,
}

fn count_by_pillar(alerts: &[&PrAlertRow]) -> PillarCounts {
    let mut counts = PillarCounts::default();
    for alert in alerts {
        match alert.pillar.as_str() {
            "sast" => counts.sast += 1,
            "sca" => counts.sca += 1,
            "secrets" => counts.secrets += 1,
            _ => {}
        }
    }
    counts
}

#[derive(Default)]
struct SeverityCounts {
    critical: usize,
    high: usize,
    medium: usize,
    low: usize,
    info: usize,
}

fn count_by_severity(alerts: &[&PrAlertRow]) -> SeverityCounts {
    let mut counts = SeverityCounts::default();
    for alert in alerts {
        match alert.severity.as_str() {
            "critical" => counts.critical += 1,
            "high" => counts.high += 1,
            "medium" => counts.medium += 1,
            "low" => counts.low += 1,
            _ => counts.info += 1,
        }
    }
    counts
}

fn compute_suppressed_count(alerts: &[PrAlertRow], summary_json: &Value) -> usize {
    let from_alerts = alerts
        .iter()
        .filter(|a| a.presence == "suppressed_in_code")
        .count();
    let from_summary = summary_json
        .get("pr_new_suppressed")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(0);
    from_alerts.max(from_summary)
}

fn short_sha(sha: &str) -> &str {
    let trimmed = sha.trim();
    if trimmed.len() > 7 {
        &trimmed[..7]
    } else {
        trimmed
    }
}

fn escape_md_cell(s: &str) -> String {
    s.replace('|', "\\|").replace(['\r', '\n'], " ")
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

async fn load_feedback_context(
    pool: &PgPool,
    scan_run_id: Uuid,
) -> Result<Option<FeedbackContextRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT sr.id AS scan_run_id,
                sr.project_id,
                p.organization_id,
                o.slug AS organization_slug,
                p.slug AS project_slug,
                p.name AS project_name,
                sr.commit_sha,
                sr.pr_number,
                sr.quality_gate_status,
                sr.outcomes_json,
                sr.summary_json,
                gpl.installation_id AS installation_uuid,
                gpl.repo_full_name,
                gpl.pr_comment_enabled AS link_pr_comment_enabled
         FROM scan_runs sr
         JOIN projects p ON p.id = sr.project_id
         JOIN organizations o ON o.id = p.organization_id
         JOIN github_project_links gpl ON gpl.project_id = sr.project_id
         WHERE sr.id = $1",
    )
    .bind(scan_run_id)
    .fetch_optional(pool)
    .await
}

async fn load_installation_by_id(
    pool: &PgPool,
    id: Uuid,
) -> Result<Option<GitHubInstallationRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, organization_id, name, app_id, client_id, installation_id, api_base_url,
                private_key_secret_id, webhook_secret_id, custom_ca_pem,
                oidc_issuer_url, oidc_audience, pinned_jwks_json, oidc_allowed_owner_id,
                auto_provision_enabled, pr_comment_enabled_default, server_scan_enabled, created_at, updated_at
         FROM github_installations
         WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
}

async fn load_pr_alerts(
    pool: &PgPool,
    project_id: Uuid,
    pr_number: i32,
) -> Result<Vec<PrAlertRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT a.id,
                a.pillar,
                a.rule_id,
                a.title,
                a.message,
                a.severity,
                a.file_path,
                a.start_line,
                a.end_line,
                a.start_column,
                a.end_column,
                a.presence,
                a.remediation_summary,
                td.decision AS active_triage_decision
         FROM alerts a
         LEFT JOIN triage_decisions td
           ON td.project_id = a.project_id
          AND td.fingerprint = a.fingerprint
          AND td.is_active = TRUE
          AND (td.expires_at IS NULL OR td.expires_at > now())
         WHERE a.project_id = $1
           AND a.tracked_branch_id IS NULL
           AND a.pr_number = $2
           AND a.presence IN ('open', 'suppressed_in_code')
         ORDER BY
           CASE a.severity
             WHEN 'critical' THEN 1
             WHEN 'high' THEN 2
             WHEN 'medium' THEN 3
             WHEN 'low' THEN 4
             ELSE 5
           END ASC,
           a.file_path ASC,
           a.start_line ASC,
           a.id ASC",
    )
    .bind(project_id)
    .bind(pr_number)
    .fetch_all(pool)
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_check_run_conclusion_accurately() {
        use ephor_core::model::Pillar;

        let ok_outcomes = serde_json::to_value(vec![EngineOutcome {
            pillar: Pillar::Sast,
            engine: "opengrep".to_string(),
            status: EngineStatus::Succeeded,
            findings_count: 0,
            duration_ms: 100,
        }])
        .unwrap();
        let partial_outcomes = serde_json::to_value(vec![
            EngineOutcome {
                pillar: Pillar::Sast,
                engine: "opengrep".to_string(),
                status: EngineStatus::Succeeded,
                findings_count: 0,
                duration_ms: 100,
            },
            EngineOutcome {
                pillar: Pillar::Sca,
                engine: "osv".to_string(),
                status: EngineStatus::Failed {
                    reason: "timeout".to_string(),
                },
                findings_count: 0,
                duration_ms: 50,
            },
        ])
        .unwrap();
        let skipped_outcomes = serde_json::to_value(vec![
            EngineOutcome {
                pillar: Pillar::Sast,
                engine: "opengrep".to_string(),
                status: EngineStatus::Succeeded,
                findings_count: 0,
                duration_ms: 100,
            },
            EngineOutcome {
                pillar: Pillar::Sca,
                engine: "osv".to_string(),
                status: EngineStatus::Skipped {
                    reason: "no lockfile".to_string(),
                },
                findings_count: 0,
                duration_ms: 0,
            },
        ])
        .unwrap();

        assert_eq!(map_check_run_conclusion("pass", &ok_outcomes), "success");
        assert_eq!(
            map_check_run_conclusion("pass", &skipped_outcomes),
            "success"
        );
        assert_eq!(
            map_check_run_conclusion("pass", &partial_outcomes),
            "neutral"
        );
        assert_eq!(map_check_run_conclusion("pass", &json!([])), "neutral");
        assert_eq!(map_check_run_conclusion("fail", &ok_outcomes), "failure");
        assert_eq!(map_check_run_conclusion("pending", &ok_outcomes), "neutral");
    }
}
