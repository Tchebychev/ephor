//! Organization-owned Security Gate policy types and validation.

use std::collections::{HashMap, HashSet};
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{types::Json, PgConnection, Postgres, Transaction};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::rbac::QualityGateSeverity;

pub const MAX_SECURITY_GATE_CONDITIONS: usize = 18;
pub const MAX_SECURITY_GATE_EXPRESSION_DEPTH: usize = 8;

/// Operator used to combine condition-violation predicates in a Security Gate expression group.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, sqlx::Type, ToSchema,
)]
#[serde(rename_all = "lowercase")]
#[sqlx(type_name = "text", rename_all = "lowercase")]
pub enum SecurityGateConditionLogic {
    /// The Gate fails when every configured condition is violated.
    And,
    /// The Gate fails when any configured condition is violated (the compatibility default).
    #[default]
    Or,
}

impl SecurityGateConditionLogic {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::And => "and",
            Self::Or => "or",
        }
    }
}

/// Security analysis pillar targeted by a `SecurityGateCondition`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum SecurityGatePillar {
    Sast,
    Sca,
    Secrets,
}

impl SecurityGatePillar {
    pub const ALL: [Self; 3] = [Self::Sast, Self::Sca, Self::Secrets];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sast => "sast",
            Self::Sca => "sca",
            Self::Secrets => "secrets",
        }
    }
}

impl FromStr for SecurityGatePillar {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "sast" => Ok(Self::Sast),
            "sca" => Ok(Self::Sca),
            "secrets" => Ok(Self::Secrets),
            other => Err(format!("invalid Security Gate pillar '{other}'")),
        }
    }
}

/// One condition evaluated against open, untriaged alerts in the current scan scope.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum SecurityGateCondition {
    /// Fails when an alert in `pillar` has at least `minimum_severity`.
    SeverityThreshold {
        pillar: SecurityGatePillar,
        minimum_severity: QualityGateSeverity,
    },
    /// Fails when more than `maximum_count` alerts match this exact pillar and severity.
    MaximumAlerts {
        pillar: SecurityGatePillar,
        severity: QualityGateSeverity,
        maximum_count: u32,
    },
}

/// Boolean expression whose leaves are violated `SecurityGateCondition` predicates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SecurityGateExpression {
    pub operator: SecurityGateConditionLogic,
    pub children: Vec<SecurityGateExpressionNode>,
}

/// Condition or nested operator group within a `SecurityGateExpression`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum SecurityGateExpressionNode {
    Condition {
        condition: SecurityGateCondition,
    },
    Group {
        operator: SecurityGateConditionLogic,
        #[schema(no_recursion)]
        children: Vec<SecurityGateExpressionNode>,
    },
}

impl SecurityGateExpression {
    pub fn from_flat(
        operator: SecurityGateConditionLogic,
        conditions: &[SecurityGateCondition],
    ) -> Self {
        Self {
            operator,
            children: conditions
                .iter()
                .cloned()
                .map(|condition| SecurityGateExpressionNode::Condition { condition })
                .collect(),
        }
    }

    pub fn is_flat(&self) -> bool {
        self.children
            .iter()
            .all(|child| matches!(child, SecurityGateExpressionNode::Condition { .. }))
    }

    /// Projects the tree into legacy flat fields; nested expressions use OR to fail closed.
    pub fn legacy_projection(&self) -> (Vec<SecurityGateCondition>, SecurityGateConditionLogic) {
        fn collect(
            nodes: &[SecurityGateExpressionNode],
            conditions: &mut Vec<SecurityGateCondition>,
        ) {
            for node in nodes {
                match node {
                    SecurityGateExpressionNode::Condition { condition } => {
                        conditions.push(condition.clone());
                    }
                    SecurityGateExpressionNode::Group { children, .. } => {
                        collect(children, conditions);
                    }
                }
            }
        }

        let mut conditions = Vec::new();
        collect(&self.children, &mut conditions);
        let legacy_operator = if self.is_flat() {
            self.operator
        } else {
            SecurityGateConditionLogic::Or
        };
        (conditions, legacy_operator)
    }
}

/// Organization-owned Security Gate returned by the management API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SecurityGateResponse {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub name: String,
    /// Legacy flattened conditions; use `expression` for nested logic.
    pub conditions: Vec<SecurityGateCondition>,
    /// Legacy operator projection; nested expressions report `or` to remain fail-closed.
    pub condition_logic: SecurityGateConditionLogic,
    /// Canonical boolean expression used to evaluate this Gate.
    pub expression: SecurityGateExpression,
    pub is_default: bool,
    pub project_assignments: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityGate {
    pub id: Option<Uuid>,
    pub organization_id: Uuid,
    pub name: String,
    pub conditions: Vec<SecurityGateCondition>,
    pub condition_logic: SecurityGateConditionLogic,
    pub expression: SecurityGateExpression,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecurityGateFindingCount {
    pub pillar: SecurityGatePillar,
    pub severity: QualityGateSeverity,
    pub count: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityGateEvaluation {
    pub passed: bool,
    pub blocking_alerts: i64,
    pub failed_conditions: Vec<SecurityGateCondition>,
}

#[derive(Debug, sqlx::FromRow)]
struct ProjectSecurityGateDbRow {
    project_id: Uuid,
    id: Option<Uuid>,
    organization_id: Uuid,
    name: String,
    conditions: Json<Vec<SecurityGateCondition>>,
    condition_logic: SecurityGateConditionLogic,
    expression: Option<Json<SecurityGateExpression>>,
}

#[derive(Debug, sqlx::FromRow)]
struct AlertCountRow {
    pillar: String,
    severity: String,
    count: i64,
}

pub fn normalize_security_gate_name(name: &str) -> ApiResult<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 64 {
        return Err(ApiError::bad_request(
            "Security Gate name must be 1..=64 characters",
        ));
    }
    Ok(trimmed.to_string())
}

pub fn validate_security_gate_conditions(conditions: &[SecurityGateCondition]) -> ApiResult<()> {
    if conditions.is_empty() || conditions.len() > MAX_SECURITY_GATE_CONDITIONS {
        return Err(ApiError::bad_request(format!(
            "Security Gate must contain 1..={MAX_SECURITY_GATE_CONDITIONS} conditions"
        )));
    }

    let mut threshold_pillars = HashSet::new();
    let mut maximum_alert_groups = HashSet::new();
    for condition in conditions {
        match condition {
            SecurityGateCondition::SeverityThreshold { pillar, .. } => {
                if !threshold_pillars.insert(*pillar) {
                    return Err(ApiError::bad_request(format!(
                        "Security Gate has more than one severity threshold for {}",
                        pillar.as_str()
                    )));
                }
            }
            SecurityGateCondition::MaximumAlerts {
                pillar, severity, ..
            } => {
                if !maximum_alert_groups.insert((*pillar, *severity)) {
                    return Err(ApiError::bad_request(format!(
                        "Security Gate has more than one alert limit for {} {}",
                        pillar.as_str(),
                        severity.as_str()
                    )));
                }
            }
        }
    }

    Ok(())
}

pub fn validate_security_gate_expression(expression: &SecurityGateExpression) -> ApiResult<()> {
    fn collect_conditions(
        children: &[SecurityGateExpressionNode],
        depth: usize,
        conditions: &mut Vec<SecurityGateCondition>,
    ) -> ApiResult<()> {
        if children.is_empty() {
            return Err(ApiError::bad_request(
                "Security Gate expression groups must contain at least one child",
            ));
        }

        for child in children {
            match child {
                SecurityGateExpressionNode::Condition { condition } => {
                    conditions.push(condition.clone());
                    if conditions.len() > MAX_SECURITY_GATE_CONDITIONS {
                        return Err(ApiError::bad_request(format!(
                            "Security Gate expression must contain at most {MAX_SECURITY_GATE_CONDITIONS} conditions"
                        )));
                    }
                }
                SecurityGateExpressionNode::Group { children, .. } => {
                    let nested_depth = depth + 1;
                    if nested_depth > MAX_SECURITY_GATE_EXPRESSION_DEPTH {
                        return Err(ApiError::bad_request(format!(
                            "Security Gate expression nesting must not exceed {MAX_SECURITY_GATE_EXPRESSION_DEPTH} groups"
                        )));
                    }
                    collect_conditions(children, nested_depth, conditions)?;
                }
            }
        }

        Ok(())
    }

    let mut conditions = Vec::new();
    collect_conditions(&expression.children, 1, &mut conditions)?;
    validate_security_gate_conditions(&conditions)
}

pub fn default_security_gate_conditions(
    minimum_severity: QualityGateSeverity,
) -> Vec<SecurityGateCondition> {
    SecurityGatePillar::ALL
        .into_iter()
        .map(|pillar| SecurityGateCondition::SeverityThreshold {
            pillar,
            minimum_severity,
        })
        .collect()
}

fn update_default_gate_expression_thresholds(
    expression: &mut SecurityGateExpression,
    minimum_severity: QualityGateSeverity,
) {
    fn update_nodes(
        nodes: &mut [SecurityGateExpressionNode],
        minimum_severity: QualityGateSeverity,
        existing_pillars: &mut HashSet<SecurityGatePillar>,
    ) {
        for node in nodes {
            match node {
                SecurityGateExpressionNode::Condition {
                    condition:
                        SecurityGateCondition::SeverityThreshold {
                            pillar,
                            minimum_severity: threshold,
                        },
                } => {
                    *threshold = minimum_severity;
                    existing_pillars.insert(*pillar);
                }
                SecurityGateExpressionNode::Condition { .. } => {}
                SecurityGateExpressionNode::Group { children, .. } => {
                    update_nodes(children, minimum_severity, existing_pillars);
                }
            }
        }
    }

    let mut existing_pillars = HashSet::new();
    update_nodes(
        &mut expression.children,
        minimum_severity,
        &mut existing_pillars,
    );
    expression.children.extend(
        SecurityGatePillar::ALL
            .into_iter()
            .filter(|pillar| !existing_pillars.contains(pillar))
            .map(|pillar| SecurityGateExpressionNode::Condition {
                condition: SecurityGateCondition::SeverityThreshold {
                    pillar,
                    minimum_severity,
                },
            }),
    );
}

pub fn evaluate_security_gate_conditions(
    condition_logic: SecurityGateConditionLogic,
    conditions: &[SecurityGateCondition],
    finding_counts: &[SecurityGateFindingCount],
) -> SecurityGateEvaluation {
    let expression = SecurityGateExpression::from_flat(condition_logic, conditions);
    evaluate_security_gate_expression(&expression, finding_counts)
}

type BlockingAlertCounts = HashMap<(SecurityGatePillar, QualityGateSeverity), i64>;

fn merge_blocking_alert_counts(target: &mut BlockingAlertCounts, source: BlockingAlertCounts) {
    for (group, count) in source {
        target
            .entry(group)
            .and_modify(|current| *current = (*current).max(count))
            .or_insert(count);
    }
}

fn evaluate_security_gate_condition(
    condition: &SecurityGateCondition,
    finding_counts: &[SecurityGateFindingCount],
) -> (bool, BlockingAlertCounts) {
    let mut blocking_by_group = BlockingAlertCounts::new();
    let failed = match condition {
        SecurityGateCondition::SeverityThreshold {
            pillar,
            minimum_severity,
        } => {
            let mut failed = false;
            for finding in finding_counts.iter().filter(|finding| {
                finding.pillar == *pillar && finding.severity >= *minimum_severity
            }) {
                failed = true;
                blocking_by_group
                    .entry((finding.pillar, finding.severity))
                    .and_modify(|count| *count = (*count).max(finding.count))
                    .or_insert(finding.count);
            }
            failed
        }
        SecurityGateCondition::MaximumAlerts {
            pillar,
            severity,
            maximum_count,
        } => {
            let finding_count = finding_counts
                .iter()
                .find(|finding| finding.pillar == *pillar && finding.severity == *severity)
                .map_or(0, |finding| finding.count);
            let over_limit = finding_count.saturating_sub(i64::from(*maximum_count));
            if over_limit > 0 {
                blocking_by_group.insert((*pillar, *severity), over_limit);
                true
            } else {
                false
            }
        }
    };

    (failed, blocking_by_group)
}

fn evaluate_expression_children(
    operator: SecurityGateConditionLogic,
    children: &[SecurityGateExpressionNode],
    finding_counts: &[SecurityGateFindingCount],
    failed_conditions: &mut Vec<SecurityGateCondition>,
) -> (bool, BlockingAlertCounts) {
    let evaluations: Vec<_> = children
        .iter()
        .map(|child| {
            evaluate_security_gate_expression_node(child, finding_counts, failed_conditions)
        })
        .collect();

    let gate_fails = match operator {
        SecurityGateConditionLogic::And => {
            !evaluations.is_empty() && evaluations.iter().all(|(failed, _)| *failed)
        }
        SecurityGateConditionLogic::Or => evaluations.iter().any(|(failed, _)| *failed),
    };
    if !gate_fails {
        return (false, BlockingAlertCounts::new());
    }

    let mut blocking_by_group = BlockingAlertCounts::new();
    for (failed, child_counts) in evaluations {
        if failed {
            merge_blocking_alert_counts(&mut blocking_by_group, child_counts);
        }
    }

    (true, blocking_by_group)
}

fn evaluate_security_gate_expression_node(
    node: &SecurityGateExpressionNode,
    finding_counts: &[SecurityGateFindingCount],
    failed_conditions: &mut Vec<SecurityGateCondition>,
) -> (bool, BlockingAlertCounts) {
    match node {
        SecurityGateExpressionNode::Condition { condition } => {
            let (failed, blocking_by_group) =
                evaluate_security_gate_condition(condition, finding_counts);
            if failed {
                failed_conditions.push(condition.clone());
            }
            (failed, blocking_by_group)
        }
        SecurityGateExpressionNode::Group { operator, children } => {
            evaluate_expression_children(*operator, children, finding_counts, failed_conditions)
        }
    }
}

pub(crate) fn evaluate_security_gate_expression(
    expression: &SecurityGateExpression,
    finding_counts: &[SecurityGateFindingCount],
) -> SecurityGateEvaluation {
    let mut failed_conditions = Vec::new();
    let (gate_fails, blocking_by_group) = evaluate_expression_children(
        expression.operator,
        &expression.children,
        finding_counts,
        &mut failed_conditions,
    );
    let blocking_alerts = if gate_fails {
        blocking_by_group
            .values()
            .fold(0_i64, |total, count| total.saturating_add(*count))
    } else {
        0
    };

    SecurityGateEvaluation {
        passed: !gate_fails,
        blocking_alerts,
        failed_conditions,
    }
}

pub(crate) async fn load_effective_security_gate(
    connection: &mut PgConnection,
    project_id: Uuid,
) -> Result<SecurityGate, sqlx::Error> {
    let organization_id: Option<Uuid> =
        sqlx::query_scalar("SELECT organization_id FROM projects WHERE id = $1")
            .bind(project_id)
            .fetch_optional(&mut *connection)
            .await?;
    let organization_id = organization_id.ok_or(sqlx::Error::RowNotFound)?;
    let mut gates =
        load_effective_security_gates_for_projects(connection, organization_id, &[project_id])
            .await?;
    gates.remove(&project_id).ok_or(sqlx::Error::RowNotFound)
}

pub(crate) async fn load_effective_security_gates_for_projects(
    connection: &mut PgConnection,
    organization_id: Uuid,
    project_ids: &[Uuid],
) -> Result<std::collections::HashMap<Uuid, SecurityGate>, sqlx::Error> {
    if project_ids.is_empty() {
        return Ok(std::collections::HashMap::new());
    }

    let rows: Vec<ProjectSecurityGateDbRow> = sqlx::query_as(
        "SELECT p.id AS project_id,
                CASE
                    WHEN p.security_gate_id IS NOT NULL THEN project_gate.id
                    WHEN p.quality_gate_min_severity IS NULL THEN organization_gate.id
                    ELSE NULL::uuid
                END AS id,
                p.organization_id,
                CASE
                    WHEN p.security_gate_id IS NOT NULL THEN project_gate.name
                    WHEN p.quality_gate_min_severity IS NULL THEN organization_gate.name
                    ELSE 'Legacy override (' || upper(p.quality_gate_min_severity) || ')'
                END AS name,
                CASE
                    WHEN p.security_gate_id IS NOT NULL THEN project_gate.conditions
                    WHEN p.quality_gate_min_severity IS NULL THEN organization_gate.conditions
                    ELSE jsonb_build_array(
                        jsonb_build_object(
                            'type', 'severity_threshold',
                            'pillar', 'sast',
                            'minimum_severity', p.quality_gate_min_severity
                        ),
                        jsonb_build_object(
                            'type', 'severity_threshold',
                            'pillar', 'sca',
                            'minimum_severity', p.quality_gate_min_severity
                        ),
                        jsonb_build_object(
                            'type', 'severity_threshold',
                            'pillar', 'secrets',
                            'minimum_severity', p.quality_gate_min_severity
                        )
                    )
                END AS conditions,
                CASE
                    WHEN p.security_gate_id IS NOT NULL THEN project_gate.condition_logic
                    WHEN p.quality_gate_min_severity IS NULL THEN organization_gate.condition_logic
                    ELSE 'or'
                END AS condition_logic,
                CASE
                    WHEN p.security_gate_id IS NOT NULL THEN project_gate.expression
                    WHEN p.quality_gate_min_severity IS NULL THEN organization_gate.expression
                    ELSE NULL::jsonb
                END AS expression
         FROM projects p
         JOIN organizations o ON o.id = p.organization_id
         LEFT JOIN security_gates project_gate
             ON project_gate.organization_id = p.organization_id
            AND project_gate.id = p.security_gate_id
         LEFT JOIN security_gates organization_gate
             ON organization_gate.organization_id = o.id
            AND organization_gate.id = o.default_security_gate_id
         WHERE p.organization_id = $1 AND p.id = ANY($2)",
    )
    .bind(organization_id)
    .bind(project_ids)
    .fetch_all(&mut *connection)
    .await?;

    Ok(rows
        .into_iter()
        .map(|row| {
            let expression = row.expression.map_or_else(
                || SecurityGateExpression::from_flat(row.condition_logic, &row.conditions.0),
                |expression| expression.0,
            );
            let (conditions, condition_logic) = expression.legacy_projection();
            (
                row.project_id,
                SecurityGate {
                    id: row.id,
                    organization_id: row.organization_id,
                    name: row.name,
                    conditions,
                    condition_logic,
                    expression,
                },
            )
        })
        .collect())
}

pub(crate) async fn evaluate_security_gate_in_scope(
    connection: &mut PgConnection,
    project_id: Uuid,
    tracked_branch_id: Option<Uuid>,
    pr_number: Option<i32>,
    gate: &SecurityGate,
) -> Result<SecurityGateEvaluation, sqlx::Error> {
    let rows: Vec<AlertCountRow> = sqlx::query_as(
        "SELECT a.pillar, a.severity, COUNT(*) AS count
         FROM alerts a
         WHERE a.project_id = $1
           AND ($2::uuid IS NULL OR a.tracked_branch_id = $2)
           AND ($3::integer IS NULL OR a.pr_number = $3)
           AND a.presence = 'open'
           AND NOT EXISTS (
               SELECT 1
               FROM triage_decisions td
               WHERE td.project_id = a.project_id
                 AND td.fingerprint = a.fingerprint
                 AND td.is_active = TRUE
                 AND (td.expires_at IS NULL OR td.expires_at > now())
           )
         GROUP BY a.pillar, a.severity",
    )
    .bind(project_id)
    .bind(tracked_branch_id)
    .bind(pr_number)
    .fetch_all(&mut *connection)
    .await?;

    let mut finding_counts = Vec::with_capacity(rows.len());
    for row in rows {
        let pillar = SecurityGatePillar::from_str(&row.pillar).map_err(|error| {
            sqlx::Error::Decode(Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                error,
            )))
        })?;
        let severity = QualityGateSeverity::from_str(&row.severity).map_err(|error| {
            sqlx::Error::Decode(Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                error,
            )))
        })?;
        finding_counts.push(SecurityGateFindingCount {
            pillar,
            severity,
            count: row.count,
        });
    }

    Ok(evaluate_security_gate_expression(
        &gate.expression,
        &finding_counts,
    ))
}

pub(crate) async fn insert_default_security_gate(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: Uuid,
    minimum_severity: QualityGateSeverity,
) -> Result<Uuid, sqlx::Error> {
    let name = format!(
        "Default ({})",
        minimum_severity.as_str().to_ascii_uppercase()
    );
    let conditions = default_security_gate_conditions(minimum_severity);
    let expression = SecurityGateExpression::from_flat(SecurityGateConditionLogic::Or, &conditions);
    sqlx::query_scalar(
        "INSERT INTO security_gates
            (organization_id, name, conditions, condition_logic, expression)
         VALUES ($1, $2, $3, 'or', $4)
         RETURNING id",
    )
    .bind(organization_id)
    .bind(name)
    .bind(Json(conditions))
    .bind(Json(expression))
    .fetch_one(&mut **tx)
    .await
}

pub(crate) async fn update_default_gate_thresholds(
    tx: &mut Transaction<'_, Postgres>,
    gate_id: Uuid,
    minimum_severity: QualityGateSeverity,
) -> Result<(), sqlx::Error> {
    let Json(mut expression): Json<SecurityGateExpression> = sqlx::query_scalar(
        "SELECT expression
         FROM security_gates
         WHERE id = $1
         FOR UPDATE",
    )
    .bind(gate_id)
    .fetch_one(&mut **tx)
    .await?;

    update_default_gate_expression_thresholds(&mut expression, minimum_severity);
    let (conditions, condition_logic) = expression.legacy_projection();
    let default_name = format!(
        "Default ({})",
        minimum_severity.as_str().to_ascii_uppercase()
    );

    sqlx::query(
        "UPDATE security_gates
         SET conditions = $2,
             condition_logic = $3,
             expression = $4,
             name = CASE
                 WHEN name ~ '^Default \\((INFO|LOW|MEDIUM|HIGH|CRITICAL)\\)$' THEN $5
                 ELSE name
             END,
             updated_at = now()
         WHERE id = $1",
    )
    .bind(gate_id)
    .bind(Json(conditions))
    .bind(condition_logic)
    .bind(Json(expression))
    .bind(default_name)
    .execute(&mut **tx)
    .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_gate_preserves_the_existing_threshold_for_every_pillar() {
        let conditions = default_security_gate_conditions(QualityGateSeverity::High);

        assert_eq!(
            conditions,
            vec![
                SecurityGateCondition::SeverityThreshold {
                    pillar: SecurityGatePillar::Sast,
                    minimum_severity: QualityGateSeverity::High,
                },
                SecurityGateCondition::SeverityThreshold {
                    pillar: SecurityGatePillar::Sca,
                    minimum_severity: QualityGateSeverity::High,
                },
                SecurityGateCondition::SeverityThreshold {
                    pillar: SecurityGatePillar::Secrets,
                    minimum_severity: QualityGateSeverity::High,
                },
            ]
        );
    }

    #[test]
    fn conditions_reject_duplicate_thresholds_and_alert_limits() {
        let duplicate_thresholds = [
            SecurityGateCondition::SeverityThreshold {
                pillar: SecurityGatePillar::Sast,
                minimum_severity: QualityGateSeverity::High,
            },
            SecurityGateCondition::SeverityThreshold {
                pillar: SecurityGatePillar::Sast,
                minimum_severity: QualityGateSeverity::Critical,
            },
        ];
        assert!(validate_security_gate_conditions(&duplicate_thresholds).is_err());

        let duplicate_limits = [
            SecurityGateCondition::MaximumAlerts {
                pillar: SecurityGatePillar::Secrets,
                severity: QualityGateSeverity::Critical,
                maximum_count: 0,
            },
            SecurityGateCondition::MaximumAlerts {
                pillar: SecurityGatePillar::Secrets,
                severity: QualityGateSeverity::Critical,
                maximum_count: 2,
            },
        ];
        assert!(validate_security_gate_conditions(&duplicate_limits).is_err());
    }

    #[test]
    fn severity_threshold_is_limited_to_its_pillar() {
        let conditions = [SecurityGateCondition::SeverityThreshold {
            pillar: SecurityGatePillar::Sca,
            minimum_severity: QualityGateSeverity::High,
        }];
        let counts = [
            SecurityGateFindingCount {
                pillar: SecurityGatePillar::Sast,
                severity: QualityGateSeverity::Critical,
                count: 1,
            },
            SecurityGateFindingCount {
                pillar: SecurityGatePillar::Sca,
                severity: QualityGateSeverity::Medium,
                count: 1,
            },
        ];

        assert!(
            evaluate_security_gate_conditions(SecurityGateConditionLogic::Or, &conditions, &counts)
                .passed
        );
    }

    #[test]
    fn maximum_alert_condition_allows_the_limit_and_blocks_only_the_excess() {
        let conditions = [SecurityGateCondition::MaximumAlerts {
            pillar: SecurityGatePillar::Secrets,
            severity: QualityGateSeverity::Medium,
            maximum_count: 1,
        }];
        let at_limit = [SecurityGateFindingCount {
            pillar: SecurityGatePillar::Secrets,
            severity: QualityGateSeverity::Medium,
            count: 1,
        }];
        assert!(
            evaluate_security_gate_conditions(
                SecurityGateConditionLogic::Or,
                &conditions,
                &at_limit
            )
            .passed
        );

        let above_limit = [SecurityGateFindingCount {
            pillar: SecurityGatePillar::Secrets,
            severity: QualityGateSeverity::Medium,
            count: 3,
        }];
        let evaluation = evaluate_security_gate_conditions(
            SecurityGateConditionLogic::Or,
            &conditions,
            &above_limit,
        );
        assert!(!evaluation.passed);
        assert_eq!(evaluation.blocking_alerts, 2);
    }

    #[test]
    fn or_logic_fails_when_any_condition_is_violated() {
        let conditions = [
            SecurityGateCondition::SeverityThreshold {
                pillar: SecurityGatePillar::Sca,
                minimum_severity: QualityGateSeverity::High,
            },
            SecurityGateCondition::MaximumAlerts {
                pillar: SecurityGatePillar::Secrets,
                severity: QualityGateSeverity::Medium,
                maximum_count: 0,
            },
        ];
        let counts = [SecurityGateFindingCount {
            pillar: SecurityGatePillar::Sca,
            severity: QualityGateSeverity::High,
            count: 1,
        }];

        let evaluation =
            evaluate_security_gate_conditions(SecurityGateConditionLogic::Or, &conditions, &counts);

        assert!(!evaluation.passed);
        assert_eq!(evaluation.blocking_alerts, 1);
        assert_eq!(evaluation.failed_conditions.len(), 1);
    }

    #[test]
    fn and_logic_passes_when_only_some_conditions_are_violated() {
        let conditions = [
            SecurityGateCondition::SeverityThreshold {
                pillar: SecurityGatePillar::Sca,
                minimum_severity: QualityGateSeverity::High,
            },
            SecurityGateCondition::MaximumAlerts {
                pillar: SecurityGatePillar::Secrets,
                severity: QualityGateSeverity::Medium,
                maximum_count: 0,
            },
        ];
        let counts = [SecurityGateFindingCount {
            pillar: SecurityGatePillar::Sca,
            severity: QualityGateSeverity::High,
            count: 1,
        }];

        let evaluation = evaluate_security_gate_conditions(
            SecurityGateConditionLogic::And,
            &conditions,
            &counts,
        );

        assert!(evaluation.passed);
        assert_eq!(evaluation.blocking_alerts, 0);
        assert_eq!(evaluation.failed_conditions.len(), 1);
    }

    #[test]
    fn and_logic_fails_when_every_condition_is_violated() {
        let conditions = [
            SecurityGateCondition::SeverityThreshold {
                pillar: SecurityGatePillar::Sca,
                minimum_severity: QualityGateSeverity::High,
            },
            SecurityGateCondition::MaximumAlerts {
                pillar: SecurityGatePillar::Secrets,
                severity: QualityGateSeverity::Medium,
                maximum_count: 0,
            },
        ];
        let counts = [
            SecurityGateFindingCount {
                pillar: SecurityGatePillar::Sca,
                severity: QualityGateSeverity::High,
                count: 1,
            },
            SecurityGateFindingCount {
                pillar: SecurityGatePillar::Secrets,
                severity: QualityGateSeverity::Medium,
                count: 2,
            },
        ];

        let evaluation = evaluate_security_gate_conditions(
            SecurityGateConditionLogic::And,
            &conditions,
            &counts,
        );

        assert!(!evaluation.passed);
        assert_eq!(evaluation.blocking_alerts, 3);
        assert_eq!(evaluation.failed_conditions.len(), 2);
    }

    #[test]
    fn nested_expression_combines_operators_and_counts_only_contributing_alerts() {
        let expression = SecurityGateExpression {
            operator: SecurityGateConditionLogic::Or,
            children: vec![
                SecurityGateExpressionNode::Group {
                    operator: SecurityGateConditionLogic::And,
                    children: vec![
                        SecurityGateExpressionNode::Condition {
                            condition: SecurityGateCondition::SeverityThreshold {
                                pillar: SecurityGatePillar::Sca,
                                minimum_severity: QualityGateSeverity::High,
                            },
                        },
                        SecurityGateExpressionNode::Group {
                            operator: SecurityGateConditionLogic::Or,
                            children: vec![
                                SecurityGateExpressionNode::Condition {
                                    condition: SecurityGateCondition::MaximumAlerts {
                                        pillar: SecurityGatePillar::Secrets,
                                        severity: QualityGateSeverity::Medium,
                                        maximum_count: 0,
                                    },
                                },
                                SecurityGateExpressionNode::Condition {
                                    condition: SecurityGateCondition::SeverityThreshold {
                                        pillar: SecurityGatePillar::Sast,
                                        minimum_severity: QualityGateSeverity::Critical,
                                    },
                                },
                            ],
                        },
                    ],
                },
                SecurityGateExpressionNode::Condition {
                    condition: SecurityGateCondition::MaximumAlerts {
                        pillar: SecurityGatePillar::Secrets,
                        severity: QualityGateSeverity::Critical,
                        maximum_count: 0,
                    },
                },
            ],
        };
        let sca_only = [SecurityGateFindingCount {
            pillar: SecurityGatePillar::Sca,
            severity: QualityGateSeverity::High,
            count: 1,
        }];
        let sca_and_secret = [
            sca_only[0],
            SecurityGateFindingCount {
                pillar: SecurityGatePillar::Secrets,
                severity: QualityGateSeverity::Medium,
                count: 1,
            },
        ];
        let sast_only = [SecurityGateFindingCount {
            pillar: SecurityGatePillar::Sast,
            severity: QualityGateSeverity::Critical,
            count: 1,
        }];
        let critical_secret_only = [SecurityGateFindingCount {
            pillar: SecurityGatePillar::Secrets,
            severity: QualityGateSeverity::Critical,
            count: 1,
        }];

        let partial_and = evaluate_security_gate_expression(&expression, &sca_only);
        assert!(partial_and.passed);
        assert_eq!(partial_and.blocking_alerts, 0);
        assert_eq!(partial_and.failed_conditions.len(), 1);

        let complete_and = evaluate_security_gate_expression(&expression, &sca_and_secret);
        assert!(!complete_and.passed);
        assert_eq!(complete_and.blocking_alerts, 2);

        let nested_or_without_outer_and =
            evaluate_security_gate_expression(&expression, &sast_only);
        assert!(nested_or_without_outer_and.passed);
        assert_eq!(nested_or_without_outer_and.blocking_alerts, 0);

        let root_or = evaluate_security_gate_expression(&expression, &critical_secret_only);
        assert!(!root_or.passed);
        assert_eq!(root_or.blocking_alerts, 1);
    }

    #[test]
    fn expression_validation_rejects_empty_groups_duplicate_leaves_and_excess_depth() {
        let empty = SecurityGateExpression {
            operator: SecurityGateConditionLogic::Or,
            children: Vec::new(),
        };
        assert!(validate_security_gate_expression(&empty).is_err());

        let empty_child_group = SecurityGateExpression {
            operator: SecurityGateConditionLogic::Or,
            children: vec![SecurityGateExpressionNode::Group {
                operator: SecurityGateConditionLogic::And,
                children: Vec::new(),
            }],
        };
        assert!(validate_security_gate_expression(&empty_child_group).is_err());

        let repeated_condition = SecurityGateCondition::SeverityThreshold {
            pillar: SecurityGatePillar::Sast,
            minimum_severity: QualityGateSeverity::High,
        };
        let duplicate_leaves = SecurityGateExpression {
            operator: SecurityGateConditionLogic::Or,
            children: vec![
                SecurityGateExpressionNode::Condition {
                    condition: repeated_condition.clone(),
                },
                SecurityGateExpressionNode::Group {
                    operator: SecurityGateConditionLogic::And,
                    children: vec![SecurityGateExpressionNode::Condition {
                        condition: repeated_condition,
                    }],
                },
            ],
        };
        assert!(validate_security_gate_expression(&duplicate_leaves).is_err());

        let leaf = SecurityGateExpressionNode::Condition {
            condition: SecurityGateCondition::SeverityThreshold {
                pillar: SecurityGatePillar::Sca,
                minimum_severity: QualityGateSeverity::High,
            },
        };
        let maximum_depth_child =
            (0..MAX_SECURITY_GATE_EXPRESSION_DEPTH - 1).fold(leaf.clone(), |child, _| {
                SecurityGateExpressionNode::Group {
                    operator: SecurityGateConditionLogic::And,
                    children: vec![child],
                }
            });
        let maximum_depth = SecurityGateExpression {
            operator: SecurityGateConditionLogic::Or,
            children: vec![maximum_depth_child.clone()],
        };
        assert!(validate_security_gate_expression(&maximum_depth).is_ok());

        let excessive_depth = SecurityGateExpression {
            operator: SecurityGateConditionLogic::Or,
            children: vec![SecurityGateExpressionNode::Group {
                operator: SecurityGateConditionLogic::And,
                children: vec![maximum_depth_child],
            }],
        };
        assert!(validate_security_gate_expression(&excessive_depth).is_err());
    }

    #[test]
    fn nested_expression_legacy_projection_uses_fail_closed_or_logic() {
        let expression = SecurityGateExpression {
            operator: SecurityGateConditionLogic::And,
            children: vec![SecurityGateExpressionNode::Group {
                operator: SecurityGateConditionLogic::Or,
                children: vec![
                    SecurityGateExpressionNode::Condition {
                        condition: SecurityGateCondition::SeverityThreshold {
                            pillar: SecurityGatePillar::Sca,
                            minimum_severity: QualityGateSeverity::High,
                        },
                    },
                    SecurityGateExpressionNode::Condition {
                        condition: SecurityGateCondition::MaximumAlerts {
                            pillar: SecurityGatePillar::Secrets,
                            severity: QualityGateSeverity::Medium,
                            maximum_count: 0,
                        },
                    },
                ],
            }],
        };

        let (conditions, condition_logic) = expression.legacy_projection();

        assert_eq!(condition_logic, SecurityGateConditionLogic::Or);
        assert_eq!(conditions.len(), 2);
    }

    #[test]
    fn default_threshold_update_preserves_nested_group_operators() {
        let mut expression = SecurityGateExpression {
            operator: SecurityGateConditionLogic::Or,
            children: vec![SecurityGateExpressionNode::Group {
                operator: SecurityGateConditionLogic::And,
                children: vec![
                    SecurityGateExpressionNode::Condition {
                        condition: SecurityGateCondition::SeverityThreshold {
                            pillar: SecurityGatePillar::Sca,
                            minimum_severity: QualityGateSeverity::High,
                        },
                    },
                    SecurityGateExpressionNode::Condition {
                        condition: SecurityGateCondition::MaximumAlerts {
                            pillar: SecurityGatePillar::Secrets,
                            severity: QualityGateSeverity::Medium,
                            maximum_count: 0,
                        },
                    },
                ],
            }],
        };

        update_default_gate_expression_thresholds(&mut expression, QualityGateSeverity::Critical);

        assert_eq!(expression.operator, SecurityGateConditionLogic::Or);
        assert!(matches!(
            &expression.children[0],
            SecurityGateExpressionNode::Group {
                operator: SecurityGateConditionLogic::And,
                ..
            }
        ));
        let (conditions, _) = expression.legacy_projection();
        let thresholds: Vec<_> = conditions
            .iter()
            .filter_map(|condition| match condition {
                SecurityGateCondition::SeverityThreshold {
                    pillar,
                    minimum_severity,
                } => Some((*pillar, *minimum_severity)),
                SecurityGateCondition::MaximumAlerts { .. } => None,
            })
            .collect();
        assert_eq!(thresholds.len(), 3);
        assert!(thresholds
            .iter()
            .all(|(_, severity)| *severity == QualityGateSeverity::Critical));
        assert!(conditions.iter().any(|condition| matches!(
            condition,
            SecurityGateCondition::MaximumAlerts {
                pillar: SecurityGatePillar::Secrets,
                severity: QualityGateSeverity::Medium,
                maximum_count: 0
            }
        )));
    }
}
