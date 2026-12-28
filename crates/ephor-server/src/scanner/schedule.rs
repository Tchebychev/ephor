//! 5-field POSIX cron parser, IANA timezone evaluator, >= 1 hour floor enforcement,
//! bounded anti-spike jitter, and HA `pg_advisory_xact_lock` `ScanSchedule` ticker (#71).

use std::str::FromStr;

use chrono::{
    DateTime, Datelike, Duration as ChronoDuration, LocalResult, TimeZone, Timelike, Utc,
};
use chrono_tz::Tz;
use ephor_core::model::Pillar;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult, ServerResult};
use crate::git_refs::{GitRefKind, GitReference};
use crate::scanner::{
    check_project_server_scan_eligibility, create_or_deduplicate_scan_job, ScanJobTrigger,
};

/// Advisory lock key serializing HA `ScanSchedule` tick evaluation across worker pods.
const SCAN_SCHEDULE_ADVISORY_LOCK_KEY: i64 = 0x6570_686F_7253_4348_u64.cast_signed();

/// Minimum permitted interval between two consecutive cron occurrences (1 hour).
pub const MIN_SCHEDULE_INTERVAL_SECS: i64 = 3600;

/// Maximum bounded anti-spike jitter added to `next_run_at` (180 seconds = 3 minutes).
pub const MAX_SCHEDULE_JITTER_SECS: i64 = 180;

/// Parsed 5-field POSIX cron expression (`minute hour dom month dow`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronSchedule {
    minutes: [bool; 60],
    hours: [bool; 24],
    dom: [bool; 32], // 1..=31
    dom_wildcard: bool,
    months: [bool; 13], // 1..=12
    dow: [bool; 7],     // 0=Sun..=6=Sat
    dow_wildcard: bool,
}

impl CronSchedule {
    /// Parses a standard 5-field POSIX cron expression (`min hour dom month dow`).
    pub fn parse(expr: &str) -> Result<Self, String> {
        let fields: Vec<&str> = expr.split_whitespace().collect();
        if fields.len() != 5 {
            return Err(format!(
                "Expression cron invalide : 5 champs POSIX requis (minute heure jour mois jour_semaine), {} reçu(s).",
                fields.len()
            ));
        }

        let mut minutes = [false; 60];
        parse_cron_field(fields[0], 0, 59, &mut minutes, false)?;

        let mut hours = [false; 24];
        parse_cron_field(fields[1], 0, 23, &mut hours, false)?;

        let mut dom = [false; 32];
        let any_day_of_month = fields[2] == "*";
        parse_cron_field(fields[2], 1, 31, &mut dom, false)?;

        let mut months = [false; 13];
        parse_cron_field(fields[3], 1, 12, &mut months, false)?;

        let mut dow_raw = [false; 8];
        let any_weekday = fields[4] == "*";
        parse_cron_field(fields[4], 0, 7, &mut dow_raw, true)?;
        let mut dow = [false; 7];
        for (i, slot) in dow.iter_mut().enumerate() {
            *slot = dow_raw[i];
        }
        if dow_raw[7] {
            dow[0] = true; // POSIX: both 0 and 7 represent Sunday.
        }

        Ok(Self {
            minutes,
            hours,
            dom,
            dom_wildcard: any_day_of_month,
            months,
            dow,
            dow_wildcard: any_weekday,
        })
    }

    /// Computes the next UTC occurrence strictly after `after_utc` in timezone `tz`.
    pub fn next_after(&self, after_utc: DateTime<Utc>, tz: Tz) -> Option<DateTime<Utc>> {
        // Advance to the start of the next whole minute in UTC, then convert to `tz`.
        let next_min_utc = truncate_to_minute(after_utc) + ChronoDuration::minutes(1);
        let start_local = next_min_utc.with_timezone(&tz);

        let mut year = start_local.year();
        let mut month = start_local.month();
        let mut day = start_local.day();
        let mut hour = start_local.hour();
        let mut minute = start_local.minute();

        let max_year = year + 8;

        while year <= max_year {
            if !self.months[month as usize] {
                month += 1;
                if month > 12 {
                    month = 1;
                    year += 1;
                }
                day = 1;
                hour = 0;
                minute = 0;
                continue;
            }

            let dim = days_in_month(year, month);
            if day > dim {
                month += 1;
                if month > 12 {
                    month = 1;
                    year += 1;
                }
                day = 1;
                hour = 0;
                minute = 0;
                continue;
            }

            if !self.day_matches(year, month, day) {
                day += 1;
                hour = 0;
                minute = 0;
                continue;
            }

            if !self.hours[hour as usize] {
                hour += 1;
                if hour >= 24 {
                    hour = 0;
                    day += 1;
                }
                minute = 0;
                continue;
            }

            if !self.minutes[minute as usize] {
                minute += 1;
                if minute >= 60 {
                    minute = 0;
                    hour += 1;
                    if hour >= 24 {
                        hour = 0;
                        day += 1;
                    }
                }
                continue;
            }

            let resolved = match tz.with_ymd_and_hms(year, month, day, hour, minute, 0) {
                LocalResult::Single(dt) => Some(dt.with_timezone(&Utc)),
                LocalResult::Ambiguous(earliest, latest) => {
                    let e = earliest.with_timezone(&Utc);
                    if e > after_utc {
                        Some(e)
                    } else {
                        let l = latest.with_timezone(&Utc);
                        (l > after_utc).then_some(l)
                    }
                }
                LocalResult::None => None, // Non-existent DST spring-forward local time.
            };

            if let Some(utc_dt) = resolved {
                if utc_dt > after_utc {
                    return Some(utc_dt);
                }
            }

            minute += 1;
            if minute >= 60 {
                minute = 0;
                hour += 1;
                if hour >= 24 {
                    hour = 0;
                    day += 1;
                }
            }
        }

        None
    }

    fn day_matches(&self, year: i32, month: u32, day: u32) -> bool {
        let Some(naive) = chrono::NaiveDate::from_ymd_opt(year, month, day) else {
            return false;
        };
        let weekday_idx = naive.weekday().num_days_from_sunday() as usize;
        let month_day_matches = self.dom[day as usize];
        let weekday_matches = self.dow[weekday_idx];
        match (self.dom_wildcard, self.dow_wildcard) {
            (true, true) => true,
            (false, true) => month_day_matches,
            (true, false) => weekday_matches,
            // POSIX cron standard: when both DOM and DOW are restricted, either match fires.
            (false, false) => month_day_matches || weekday_matches,
        }
    }

    /// Computes up to `count` upcoming occurrences strictly after `after_utc`.
    pub fn upcoming(&self, after_utc: DateTime<Utc>, tz: Tz, count: usize) -> Vec<DateTime<Utc>> {
        let mut out = Vec::with_capacity(count);
        let mut cursor = after_utc;
        for _ in 0..count {
            let Some(next) = self.next_after(cursor, tz) else {
                break;
            };
            out.push(next);
            cursor = next;
        }
        out
    }

    /// Validates that no two consecutive occurrences are separated by less than 1 hour.
    pub fn validate_min_interval(
        &self,
        tz: Tz,
        reference_utc: DateTime<Utc>,
    ) -> Result<(), String> {
        let samples = self.upcoming(reference_utc, tz, 48);
        if samples.is_empty() {
            return Err(
                "Expression cron invalide : aucune exécution future atteignable (ex. 31 février)."
                    .to_string(),
            );
        }
        for pair in samples.windows(2) {
            let delta = (pair[1] - pair[0]).num_seconds();
            if delta < MIN_SCHEDULE_INTERVAL_SECS {
                return Err(format!(
                    "Fréquence trop élevée ({delta} s entre deux exécutions) : l’intervalle minimal autorisé est d’1 heure (3600 s)."
                ));
            }
        }
        Ok(())
    }
}

/// Parses and validates an IANA timezone name (defaults to `UTC` when empty).
pub fn parse_iana_timezone(raw: Option<&str>) -> ApiResult<(String, Tz)> {
    let name = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("UTC");
    let tz = Tz::from_str(name).map_err(|_| {
        ApiError::bad_request(format!(
            "Fuseau horaire IANA inconnu : '{name}' (exemples valides : UTC, Europe/Paris, America/New_York)."
        ))
    })?;
    Ok((tz.name().to_string(), tz))
}

/// Validates a 5-field cron expression + IANA timezone + >= 1h floor and returns the parsed schedule.
pub fn validate_cron_and_timezone(
    cron_expr: &str,
    timezone: Option<&str>,
    now_utc: DateTime<Utc>,
) -> ApiResult<(String, String, Tz, CronSchedule)> {
    let normalized_cron = cron_expr.split_whitespace().collect::<Vec<_>>().join(" ");
    let (tz_name, tz) = parse_iana_timezone(timezone)?;
    let parsed = CronSchedule::parse(&normalized_cron).map_err(ApiError::bad_request)?;
    parsed
        .validate_min_interval(tz, now_utc)
        .map_err(ApiError::bad_request)?;
    Ok((normalized_cron, tz_name, tz, parsed))
}

/// Computes bounded deterministic jitter (`0..=MAX_SCHEDULE_JITTER_SECS`) from `(schedule_id, nominal_utc)`.
pub fn compute_schedule_jitter(schedule_id: Uuid, nominal_utc: DateTime<Utc>) -> ChronoDuration {
    let mut hasher = Sha256::new();
    hasher.update(schedule_id.as_bytes());
    hasher.update(nominal_utc.timestamp().to_le_bytes());
    let digest = hasher.finalize();
    let sample = u64::from_le_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]);
    let range = u64::try_from(MAX_SCHEDULE_JITTER_SECS + 1).unwrap_or(1);
    let secs = i64::try_from(sample % range).unwrap_or(0);
    ChronoDuration::seconds(secs)
}

/// Computes the next jittered `next_run_at` strictly after `after_utc`.
pub fn compute_next_run_at(
    schedule: &CronSchedule,
    tz: Tz,
    schedule_id: Uuid,
    after_utc: DateTime<Utc>,
) -> ApiResult<DateTime<Utc>> {
    let nominal = schedule.next_after(after_utc, tz).ok_or_else(|| {
        ApiError::bad_request("no future occurrence reachable for cron expression")
    })?;
    Ok(nominal + compute_schedule_jitter(schedule_id, nominal))
}

fn parse_cron_field(
    token: &str,
    min: usize,
    max: usize,
    slots: &mut [bool],
    allow_dow_seven: bool,
) -> Result<(), String> {
    if token.is_empty() {
        return Err("champ cron vide".to_string());
    }
    for part in token.split(',') {
        let (range_part, step) = match part.split_once('/') {
            Some((lhs, rhs)) => {
                let s = rhs
                    .parse::<usize>()
                    .map_err(|_| format!("pas cron invalide '{rhs}' dans '{token}'"))?;
                if s == 0 {
                    return Err(format!("le pas cron doit être >= 1 dans '{token}'"));
                }
                (lhs, s)
            }
            None => (part, 1),
        };

        let (start, end) = if range_part == "*" {
            (min, if allow_dow_seven { 6 } else { max })
        } else if let Some((a_str, b_str)) = range_part.split_once('-') {
            let a = a_str
                .parse::<usize>()
                .map_err(|_| format!("valeur cron invalide '{a_str}' dans '{token}'"))?;
            let b = b_str
                .parse::<usize>()
                .map_err(|_| format!("valeur cron invalide '{b_str}' dans '{token}'"))?;
            if a < min || b > max || a > b {
                return Err(format!(
                    "plage cron hors bornes '{range_part}' (attendu {min}..={max})"
                ));
            }
            (a, b)
        } else {
            let v = range_part
                .parse::<usize>()
                .map_err(|_| format!("valeur cron invalide '{range_part}' dans '{token}'"))?;
            if v < min || v > max {
                return Err(format!(
                    "valeur cron hors bornes '{v}' (attendu {min}..={max})"
                ));
            }
            if part.contains('/') {
                (v, if allow_dow_seven { 6 } else { max })
            } else {
                (v, v)
            }
        };

        let mut cur = start;
        while cur <= end {
            slots[cur] = true;
            cur = cur.saturating_add(step);
        }
    }
    if !slots.iter().any(|&b| b) {
        return Err(format!("aucune valeur valide dans le champ cron '{token}'"));
    }
    Ok(())
}

fn truncate_to_minute(dt: DateTime<Utc>) -> DateTime<Utc> {
    dt - ChronoDuration::seconds(i64::from(dt.second()))
        - ChronoDuration::nanoseconds(i64::from(dt.nanosecond()))
}

fn days_in_month(year: i32, month: u32) -> u32 {
    let next_month = if month == 12 {
        (year + 1, 1)
    } else {
        (year, month + 1)
    };
    let first_of_this = chrono::NaiveDate::from_ymd_opt(year, month, 1).expect("valid date");
    let first_of_next =
        chrono::NaiveDate::from_ymd_opt(next_month.0, next_month.1, 1).expect("valid date");
    u32::try_from((first_of_next - first_of_this).num_days()).unwrap_or(28)
}

/// Raw PostgreSQL row from `scan_schedules`.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ScanScheduleRow {
    /// Unique `ScanSchedule` UUID.
    pub id: Uuid,
    /// Owning organization UUID.
    pub organization_id: Uuid,
    /// Owning project UUID.
    pub project_id: Uuid,
    /// Target Git reference kind (`branch` or `tag`).
    pub ref_kind: GitRefKind,
    /// Optional explicit short reference name (`None` follows project `default_branch`).
    pub ref_short_name: Option<String>,
    /// 5-field POSIX cron expression.
    pub cron_expr: String,
    /// IANA timezone identifier (e.g. `UTC`, `Europe/Paris`).
    pub timezone: String,
    /// Pillars to analyze (`sast`, `sca`, `secrets`).
    pub pillars: Vec<String>,
    /// Whether this schedule is currently active.
    pub enabled: bool,
    /// Next scheduled trigger time in UTC (includes bounded jitter).
    pub next_run_at: DateTime<Utc>,
    /// Last trigger timestamp (UTC), if any.
    pub last_run_at: Option<DateTime<Utc>>,
    /// Most recent `ScanJob` UUID created by this schedule, if any.
    pub last_job_id: Option<Uuid>,
    /// Optional creator user UUID.
    pub created_by: Option<Uuid>,
    /// Creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
    /// Last update timestamp (UTC).
    pub updated_at: DateTime<Utc>,
}

/// Public API representation of a `ScanSchedule`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ScanScheduleResponse {
    /// Unique `ScanSchedule` UUID.
    pub id: Uuid,
    /// Owning organization UUID.
    pub organization_id: Uuid,
    /// Owning project UUID.
    pub project_id: Uuid,
    /// Target Git reference kind (`branch` or `tag`).
    pub ref_kind: GitRefKind,
    /// Optional explicit short reference name (`null` follows the project's `default_branch`).
    pub ref_short_name: Option<String>,
    /// Effective canonical Git reference label (`refs/heads/...` or `refs/tags/...`, or `null` when following default branch dynamically).
    pub git_ref: Option<String>,
    /// Validated 5-field POSIX cron expression.
    pub cron_expr: String,
    /// Validated IANA timezone name.
    pub timezone: String,
    /// Pillars requested on each scheduled `ScanJob`.
    pub pillars: Vec<String>,
    /// Whether the schedule is active.
    pub enabled: bool,
    /// Next planned execution timestamp (UTC, with bounded jitter).
    pub next_run_at: DateTime<Utc>,
    /// Timestamp of last scheduled dispatch (UTC).
    pub last_run_at: Option<DateTime<Utc>>,
    /// UUID of the last `ScanJob` created by this schedule.
    pub last_job_id: Option<Uuid>,
    /// Creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
    /// Last update timestamp (UTC).
    pub updated_at: DateTime<Utc>,
}

impl From<ScanScheduleRow> for ScanScheduleResponse {
    fn from(row: ScanScheduleRow) -> Self {
        let git_ref = row
            .ref_short_name
            .as_deref()
            .map(|name| row.ref_kind.qualify(name));
        Self {
            id: row.id,
            organization_id: row.organization_id,
            project_id: row.project_id,
            ref_kind: row.ref_kind,
            ref_short_name: row.ref_short_name,
            git_ref,
            cron_expr: row.cron_expr,
            timezone: row.timezone,
            pillars: row.pillars,
            enabled: row.enabled,
            next_run_at: row.next_run_at,
            last_run_at: row.last_run_at,
            last_job_id: row.last_job_id,
            created_at: row.created_at,
            updated_at: row.updated_at,
        }
    }
}

/// Validates an optional target Git reference for a `ScanSchedule`.
pub fn normalize_schedule_ref(
    kind: Option<GitRefKind>,
    raw_name: Option<&str>,
) -> ApiResult<(GitRefKind, Option<String>)> {
    let trimmed = raw_name.map(str::trim).filter(|s| !s.is_empty());
    let resolved_kind = kind.unwrap_or(GitRefKind::Branch);
    if let Some(raw) = trimmed {
        let parsed = GitReference::parse_upload(raw, resolved_kind)?;
        Ok((parsed.kind, Some(parsed.name.to_string())))
    } else {
        if resolved_kind == GitRefKind::Tag {
            return Err(ApiError::bad_request(
                "un nom de tag explicite est requis lorsque ref_kind vaut 'tag'",
            ));
        }
        Ok((resolved_kind, None))
    }
}

#[derive(Debug, sqlx::FromRow)]
struct DueScheduleRow {
    id: Uuid,
    organization_id: Uuid,
    project_id: Uuid,
    ref_kind: GitRefKind,
    ref_short_name: Option<String>,
    project_default_branch: String,
    cron_expr: String,
    timezone: String,
    pillars: Vec<String>,
}

#[derive(Debug, sqlx::FromRow)]
struct MissingOrganizationScheduleProjectRow {
    schedule_id: Uuid,
    organization_id: Uuid,
    project_id: Uuid,
    ref_kind: GitRefKind,
    ref_short_name: Option<String>,
    cron_expr: String,
    timezone: String,
    pillars: Vec<String>,
    enabled: bool,
    created_by: Option<Uuid>,
    existing_next_run_at: Option<DateTime<Utc>>,
}

async fn sync_future_organization_schedule_projects(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    now_utc: DateTime<Utc>,
) -> ServerResult<()> {
    let missing: Vec<MissingOrganizationScheduleProjectRow> = sqlx::query_as(
        "SELECT os.id AS schedule_id, os.organization_id, p.id AS project_id,
                os.ref_kind, os.ref_short_name, os.cron_expr, os.timezone,
                os.pillars, os.enabled, os.created_by, runs.next_run_at AS existing_next_run_at
         FROM organization_scan_schedules os
         JOIN projects p ON p.organization_id = os.organization_id
         LEFT JOIN scan_schedules ss
           ON ss.organization_schedule_id = os.id AND ss.project_id = p.id
         LEFT JOIN LATERAL (
             SELECT MIN(existing.next_run_at) AS next_run_at
             FROM scan_schedules existing
             WHERE existing.organization_schedule_id = os.id
         ) runs ON TRUE
         WHERE os.all_projects = TRUE AND ss.id IS NULL
         ORDER BY os.id, p.id",
    )
    .fetch_all(&mut **tx)
    .await?;

    for row in missing {
        let cron = match CronSchedule::parse(&row.cron_expr) {
            Ok(cron) => cron,
            Err(error) => {
                tracing::error!(
                    organization_schedule_id = %row.schedule_id,
                    project_id = %row.project_id,
                    %error,
                    "cannot add project to organization scan schedule"
                );
                continue;
            }
        };
        let timezone = match Tz::from_str(&row.timezone) {
            Ok(timezone) => timezone,
            Err(error) => {
                tracing::error!(
                    organization_schedule_id = %row.schedule_id,
                    project_id = %row.project_id,
                    timezone = %row.timezone,
                    %error,
                    "cannot add project to organization scan schedule"
                );
                continue;
            }
        };
        let id = Uuid::new_v4();
        // Keep new projects on the same cron occurrence while existing projects are in its jitter window.
        let after_utc = row.existing_next_run_at.map_or(now_utc, |next_run_at| {
            next_run_at - ChronoDuration::seconds(MAX_SCHEDULE_JITTER_SECS + 1)
        });
        let Some(nominal_next_run) = cron.next_after(after_utc, timezone) else {
            tracing::error!(
                organization_schedule_id = %row.schedule_id,
                project_id = %row.project_id,
                "organization scan schedule has no reachable next run"
            );
            continue;
        };
        let next_run_at = nominal_next_run + compute_schedule_jitter(id, nominal_next_run);

        sqlx::query(
            "INSERT INTO scan_schedules (
                id, organization_id, project_id, organization_schedule_id,
                ref_kind, ref_short_name, cron_expr, timezone, pillars,
                enabled, next_run_at, created_by
             )
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
             ON CONFLICT DO NOTHING",
        )
        .bind(id)
        .bind(row.organization_id)
        .bind(row.project_id)
        .bind(row.schedule_id)
        .bind(row.ref_kind)
        .bind(row.ref_short_name)
        .bind(&row.cron_expr)
        .bind(&row.timezone)
        .bind(&row.pillars)
        .bind(row.enabled)
        .bind(next_run_at)
        .bind(row.created_by)
        .execute(&mut **tx)
        .await?;
    }

    Ok(())
}

/// Summary returned by [`tick_due_scan_schedules_at`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ScheduleTickSummary {
    /// Total enabled schedules that were due (`next_run_at <= now_utc`).
    pub schedules_processed: usize,
    /// Number of brand-new `ScanJob`s created (excludes deduplicated or ineligible schedules).
    pub jobs_created: usize,
}

/// Synchronizes all-project organization schedules, then evaluates due `ScanSchedule`s under a
/// PostgreSQL transaction advisory lock so concurrent HA worker pods never double-trigger a schedule.
#[allow(clippy::too_many_lines)]
pub async fn tick_due_scan_schedules_at(
    pool: &PgPool,
    now_utc: DateTime<Utc>,
) -> ServerResult<ScheduleTickSummary> {
    let mut tx = pool.begin().await?;

    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)")
        .bind(SCAN_SCHEDULE_ADVISORY_LOCK_KEY)
        .fetch_one(&mut *tx)
        .await?;
    if !locked {
        tx.rollback().await?;
        return Ok(ScheduleTickSummary::default());
    }

    sync_future_organization_schedule_projects(&mut tx, now_utc).await?;

    let due: Vec<DueScheduleRow> = sqlx::query_as(
        "SELECT s.id, s.organization_id, s.project_id, s.ref_kind, s.ref_short_name,
                p.default_branch AS project_default_branch,
                s.cron_expr, s.timezone, s.pillars
         FROM scan_schedules s
         JOIN projects p ON p.id = s.project_id
         WHERE s.enabled = TRUE
           AND s.next_run_at <= $1
         ORDER BY s.next_run_at ASC
         LIMIT 100",
    )
    .bind(now_utc)
    .fetch_all(&mut *tx)
    .await?;

    if due.is_empty() {
        tx.commit().await?;
        return Ok(ScheduleTickSummary::default());
    }

    // Advance `next_run_at` atomically inside the advisory-locked transaction before releasing lock.
    let mut to_dispatch = Vec::with_capacity(due.len());
    for row in due {
        let next_run = match (
            CronSchedule::parse(&row.cron_expr),
            Tz::from_str(&row.timezone),
        ) {
            (Ok(sched), Ok(tz)) => sched.next_after(now_utc, tz).map_or_else(
                || now_utc + ChronoDuration::hours(24),
                |nom| nom + compute_schedule_jitter(row.id, nom),
            ),
            _ => now_utc + ChronoDuration::hours(24),
        };

        sqlx::query(
            "UPDATE scan_schedules
             SET next_run_at = $2, updated_at = now()
             WHERE id = $1",
        )
        .bind(row.id)
        .bind(next_run)
        .execute(&mut *tx)
        .await?;

        to_dispatch.push(row);
    }

    tx.commit().await?;

    let mut summary = ScheduleTickSummary {
        schedules_processed: to_dispatch.len(),
        jobs_created: 0,
    };

    for row in to_dispatch {
        if check_project_server_scan_eligibility(pool, row.project_id)
            .await
            .is_err()
        {
            continue;
        }
        let pillars: Vec<Pillar> = row
            .pillars
            .iter()
            .filter_map(|p| Pillar::from_str(p).ok())
            .collect();
        let pillars = if pillars.is_empty() {
            Pillar::all().to_vec()
        } else {
            pillars
        };
        let target_ref = row
            .ref_short_name
            .as_deref()
            .unwrap_or(&row.project_default_branch);

        match create_or_deduplicate_scan_job(
            pool,
            row.organization_id,
            row.project_id,
            Some(row.id),
            ScanJobTrigger::Schedule,
            row.ref_kind,
            target_ref,
            &pillars,
            None,
        )
        .await
        {
            Ok(outcome) => {
                if outcome.created {
                    summary.jobs_created += 1;
                }
                let _ = sqlx::query(
                    "UPDATE scan_schedules
                     SET last_run_at = $2, last_job_id = $3, updated_at = now()
                     WHERE id = $1",
                )
                .bind(row.id)
                .bind(now_utc)
                .bind(outcome.job.id)
                .execute(pool)
                .await;
            }
            Err(err) => {
                tracing::warn!(
                    schedule_id = %row.id,
                    project_id = %row.project_id,
                    error = %err.message,
                    "failed dispatching due ScanSchedule"
                );
            }
        }
    }

    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cron_parser_rejects_sub_hour_and_accepts_valid_5_field_expressions() {
        let now = Utc.with_ymd_and_hms(2026, 12, 21, 10, 0, 0).unwrap();
        let tz: Tz = "Europe/Paris".parse().unwrap();

        assert!(CronSchedule::parse("*/5 * * * *")
            .unwrap()
            .validate_min_interval(tz, now)
            .is_err());
        assert!(CronSchedule::parse("0,30 * * * *")
            .unwrap()
            .validate_min_interval(tz, now)
            .is_err());
        assert!(CronSchedule::parse("0 * * * *")
            .unwrap()
            .validate_min_interval(tz, now)
            .is_ok());
        assert!(CronSchedule::parse("0 */6 * * *")
            .unwrap()
            .validate_min_interval(tz, now)
            .is_ok());
        assert!(CronSchedule::parse("0 2 * * 1")
            .unwrap()
            .validate_min_interval(tz, now)
            .is_ok());
        assert!(CronSchedule::parse("0 2 * *").is_err());
    }

    #[test]
    fn cron_handles_iana_dst_spring_forward_cleanly() {
        // Europe/Paris springs forward on 2026-03-29 at 02:00 -> 03:00.
        let before_dst = Utc.with_ymd_and_hms(2026, 3, 29, 0, 30, 0).unwrap();
        let tz: Tz = "Europe/Paris".parse().unwrap();
        let sched = CronSchedule::parse("30 2 * * *").unwrap();
        let next = sched.next_after(before_dst, tz).unwrap();
        // 02:30 on 2026-03-29 doesn't exist in Europe/Paris, so next valid run is 2026-03-30 02:30 CEST (00:30 UTC).
        assert_eq!(next, Utc.with_ymd_and_hms(2026, 3, 30, 0, 30, 0).unwrap());
    }
}
