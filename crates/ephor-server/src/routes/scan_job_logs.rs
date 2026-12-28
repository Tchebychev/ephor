//! Project-scoped Server-Sent Events stream for persisted `ScanJob` execution logs.

use std::convert::Infallible;
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::IntoResponse;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use uuid::Uuid;

use crate::db;
use crate::error::{ApiError, ApiErrorBody, ApiResult};
use crate::middleware::SessionUser;
use crate::rbac::{require_project_role, RbacRole};
use crate::routes::projects::find_project;
use crate::scanner::find_scan_job;
use crate::scanner::logs::{list_scan_job_logs_after, scan_job_status, ScanJobLogResponse};
use crate::state::AppState;

const LOG_BATCH_SIZE: i64 = 100;
const LOG_POLL_INTERVAL: Duration = Duration::from_millis(500);

/// Streams persisted log events for a single `ScanJob` using Server-Sent Events (`Viewer+`).
///
/// The stream replays retained events on connect and honors `Last-Event-ID` when `EventSource`
/// reconnects. A `complete` event is sent after the `ScanJob` is terminal and all retained logs
/// have been delivered. The event names are `log`, `complete`, and `stream_error`.
#[utoipa::path(
    get,
    path = "/api/v1/organizations/{org}/projects/{project}/scan-jobs/{job_id}/logs",
    tag = "scan_jobs",
    params(
        ("org" = String, Path, description = "Organization slug or UUID"),
        ("project" = String, Path, description = "Project slug or UUID"),
        ("job_id" = Uuid, Path, description = "ScanJob UUID"),
        ("Last-Event-ID" = Option<String>, Header, description = "Last received log ID used to resume the stream"),
    ),
    responses(
        (status = 200, description = "Read-only Server-Sent Events log stream", body = String, content_type = "text/event-stream"),
        (status = 400, description = "Invalid Last-Event-ID", body = ApiErrorBody),
        (status = 401, description = "Not authenticated", body = ApiErrorBody),
        (status = 403, description = "Requires Viewer+ role on project", body = ApiErrorBody),
        (status = 404, description = "Organization, project, or ScanJob not found", body = ApiErrorBody),
    )
)]
pub async fn stream_scan_job_logs(
    State(state): State<AppState>,
    SessionUser(session): SessionUser,
    Path((org_ref, project_ref, scan_job_id)): Path<(String, String, Uuid)>,
    headers: HeaderMap,
) -> ApiResult<impl IntoResponse> {
    let org = db::find_organization(&state.pool, &org_ref).await?;
    let project = find_project(&state.pool, org.id, &project_ref).await?;
    require_project_role(
        &state.pool,
        session.user.id,
        org.id,
        project.id,
        RbacRole::Viewer,
    )
    .await?;
    find_scan_job(&state.pool, project.id, scan_job_id).await?;
    let last_event_id = parse_last_event_id(&headers)?;

    let pool = state.pool.clone();
    let project_id = project.id;
    let (sender, receiver) = mpsc::channel::<Result<Event, Infallible>>(32);
    tokio::spawn(async move {
        stream_scan_job_log_events(pool, project_id, scan_job_id, last_event_id, sender).await;
    });

    Ok(Sse::new(ReceiverStream::new(receiver)).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(10))
            .text("keep-alive"),
    ))
}

fn parse_last_event_id(headers: &HeaderMap) -> ApiResult<i64> {
    let Some(value) = headers.get("Last-Event-ID") else {
        return Ok(0);
    };
    let value = value
        .to_str()
        .map_err(|_| ApiError::bad_request("Last-Event-ID must be a non-negative integer"))?;
    let id = value
        .parse::<i64>()
        .map_err(|_| ApiError::bad_request("Last-Event-ID must be a non-negative integer"))?;
    if id < 0 {
        return Err(ApiError::bad_request(
            "Last-Event-ID must be a non-negative integer",
        ));
    }
    Ok(id)
}

async fn stream_scan_job_log_events(
    pool: sqlx::PgPool,
    project_id: Uuid,
    scan_job_id: Uuid,
    mut last_event_id: i64,
    sender: mpsc::Sender<Result<Event, Infallible>>,
) {
    loop {
        if sender.is_closed() {
            return;
        }

        match list_scan_job_logs_after(&pool, scan_job_id, last_event_id, LOG_BATCH_SIZE).await {
            Ok(logs) if !logs.is_empty() => {
                for log in logs {
                    last_event_id = match parse_log_cursor(&log) {
                        Ok(cursor) => cursor,
                        Err(error) => {
                            tracing::error!(%scan_job_id, cursor = %log.id, error = %error, "invalid persisted ScanJob log cursor");
                            send_stream_error(&sender).await;
                            return;
                        }
                    };
                    let event = match log_event(&log) {
                        Ok(event) => event,
                        Err(error) => {
                            tracing::error!(%scan_job_id, error = %error, "failed encoding ScanJob log event");
                            send_stream_error(&sender).await;
                            return;
                        }
                    };
                    if sender.send(Ok(event)).await.is_err() {
                        return;
                    }
                }
                continue;
            }
            Ok(_) => {}
            Err(error) => {
                tracing::error!(%scan_job_id, error = %error, "failed reading ScanJob logs");
                send_stream_error(&sender).await;
                return;
            }
        }

        match scan_job_status(&pool, project_id, scan_job_id).await {
            Ok(Some(status)) if is_terminal(&status) => {
                match list_scan_job_logs_after(&pool, scan_job_id, last_event_id, LOG_BATCH_SIZE)
                    .await
                {
                    Ok(logs) if !logs.is_empty() => {
                        for log in logs {
                            last_event_id = match parse_log_cursor(&log) {
                                Ok(cursor) => cursor,
                                Err(error) => {
                                    tracing::error!(%scan_job_id, cursor = %log.id, error = %error, "invalid persisted final ScanJob log cursor");
                                    send_stream_error(&sender).await;
                                    return;
                                }
                            };
                            let event = match log_event(&log) {
                                Ok(event) => event,
                                Err(error) => {
                                    tracing::error!(%scan_job_id, error = %error, "failed encoding ScanJob log event");
                                    send_stream_error(&sender).await;
                                    return;
                                }
                            };
                            if sender.send(Ok(event)).await.is_err() {
                                return;
                            }
                        }
                        continue;
                    }
                    Ok(_) => {
                        let event = Event::default().event("complete").data(status);
                        let _ = sender.send(Ok(event)).await;
                        return;
                    }
                    Err(error) => {
                        tracing::error!(%scan_job_id, error = %error, "failed reading final ScanJob logs");
                        send_stream_error(&sender).await;
                        return;
                    }
                }
            }
            Ok(Some(_)) => {}
            Ok(None) => {
                tracing::warn!(%scan_job_id, "ScanJob disappeared while streaming logs");
                send_stream_error(&sender).await;
                return;
            }
            Err(error) => {
                tracing::error!(%scan_job_id, error = %error, "failed checking ScanJob status for log stream");
                send_stream_error(&sender).await;
                return;
            }
        }

        tokio::select! {
            () = sender.closed() => return,
            () = tokio::time::sleep(LOG_POLL_INTERVAL) => {}
        }
    }
}

fn log_event(log: &ScanJobLogResponse) -> Result<Event, axum::Error> {
    Event::default()
        .id(log.id.clone())
        .event("log")
        .json_data(log)
}

fn parse_log_cursor(log: &ScanJobLogResponse) -> Result<i64, std::num::ParseIntError> {
    log.id.parse()
}

async fn send_stream_error(sender: &mpsc::Sender<Result<Event, Infallible>>) {
    let event = Event::default()
        .event("stream_error")
        .data("Le flux des logs de cette analyse est indisponible.");
    let _ = sender.send(Ok(event)).await;
}

fn is_terminal(status: &str) -> bool {
    matches!(status, "succeeded" | "failed" | "cancelled")
}
