import { useEffect, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  ExternalLink,
  History,
  Lock,
  MessageSquarePlus,
  ShieldAlert,
  Wrench,
  X,
} from "lucide-react";

import { api, ApiClientError } from "../api/client";
import type {
  AlertDetailResponse,
  AlertEventResponse,
  AuthMeResponse,
  Organization,
  TriageDecisionKind,
} from "../types/domain";
import {
  canTriageAcceptedRisk,
  effectiveProjectRole,
  extractCweOrCve,
  formatShortDate,
  formatTimestamp,
  roleSatisfies,
} from "../types/domain";
import { buildModificationPreview } from "../utils/remediationDiff";
import { AlertStatusBadge, PillarBadge, SeverityBadge, triageLabel } from "./Badges";
import { CodeRemediationDiffCard, ScmFileLink } from "./CodeRemediationDiffCard";
import { InlineDiffSnippet, ModifySnippetBadge } from "./InlineDiffSnippet";

export interface AlertInspectorProps {
  me: AuthMeResponse;
  organization: Organization;
  alertId: string;
  onClose: () => void;
}

function defaultExpirationDate(): string {
  const dt = new Date();
  dt.setDate(dt.getDate() + 90);
  return dt.toISOString().slice(0, 10);
}

function describeEvent(ev: AlertEventResponse): string {
  const details = (ev.details && typeof ev.details === "object"
    ? (ev.details as Record<string, unknown>)
    : {}) as Record<string, unknown>;

  switch (ev.event_type) {
    case "opened":
      return `Alert ouverte${details.commit_sha ? ` (commit ${String(details.commit_sha).slice(0, 8)})` : ""}`;
    case "fixed":
      return "Marquée Fixed lors d'un scan complet réussi";
    case "reopened":
      return details.reason
        ? `Réouverture : ${String(details.reason)}`
        : "Réouverture de l'Alert";
    case "suppressed_in_code":
      return `Supprimée dans le code (${String(details.source ?? "inline")})${
        details.reason ? ` : ${String(details.reason)}` : ""
      }`;
    case "severity_changed":
      return `Sévérité modifiée : ${String(details.from ?? "?")} → ${String(details.to ?? "?")}`;
    case "triaged": {
      const dec = String(details.decision ?? "triaged");
      const reason = details.reason ? ` : ${String(details.reason)}` : "";
      const exp = details.expires_at
        ? ` (expire le ${formatShortDate(String(details.expires_at))})`
        : "";
      return `Triage → ${dec}${exp}${reason}`;
    }
    case "triage_expired":
      return "Décision AcceptedRisk expirée — Alert réouverte automatiquement";
    case "commented":
      return String(details.body ?? "Commentaire ajouté");
  }
}

export function AlertInspector({ onClose, ...detailProps }: AlertInspectorProps) {
  const closeButtonRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    closeButtonRef.current?.focus({ preventScroll: true });
  }, []);

  return (
    <aside
      className="cc-alert-inspector"
      aria-labelledby="alert-inspector-label"
      data-testid="alert-inspector"
      onKeyDown={(event) => {
        if (event.key === "Escape" && !event.defaultPrevented) {
          event.stopPropagation();
          onClose();
        }
      }}
    >
      <header className="cc-alert-inspector-header">
        <span id="alert-inspector-label">Détail de l&apos;alerte</span>
        <button
          ref={closeButtonRef}
          type="button"
          className="cc-btn cc-alert-inspector-close"
          aria-label="Fermer le détail de l'alerte"
          title="Fermer le détail de l'alerte (Échap)"
          onClick={onClose}
        >
          <X size={16} aria-hidden="true" />
        </button>
      </header>
      <div className="cc-alert-inspector-content">
        <AlertInspectorContent {...detailProps} />
      </div>
    </aside>
  );
}

function AlertInspectorContent({
  me,
  organization,
  alertId,
}: Omit<AlertInspectorProps, "onClose">) {
  const queryClient = useQueryClient();
  const activeAlertIdRef = useRef(alertId);
  const [reason, setReason] = useState("");
  const [expiresDate, setExpiresDate] = useState(defaultExpirationDate);
  const [validationError, setValidationError] = useState<string | null>(null);
  const [commentText, setCommentText] = useState("");
  const [commentError, setCommentError] = useState<string | null>(null);

  useEffect(() => {
    activeAlertIdRef.current = alertId;
    setCommentText("");
    setCommentError(null);
  }, [alertId]);

  const detailQuery = useQuery({
    queryKey: ["alert-detail", alertId],
    queryFn: () => api.getAlert(alertId),
  });

  const alert: AlertDetailResponse | undefined = detailQuery.data;

  useEffect(() => {
    setReason(alert?.active_triage?.reason ?? "");
    setExpiresDate(
      alert?.active_triage?.expires_at
        ? alert.active_triage.expires_at.slice(0, 10)
        : defaultExpirationDate(),
    );
    setValidationError(null);
  }, [alert?.id, alert?.active_triage?.id]);

  const triageMutation = useMutation({
    mutationFn: (payload: {
      id: string;
      decision: TriageDecisionKind;
      reason: string;
      expiresAt: string | null;
    }) =>
      api.triageAlert(payload.id, {
        decision: payload.decision,
        reason: payload.reason,
        expires_at: payload.decision === "accepted_risk" ? payload.expiresAt : null,
      }),
    onSuccess: (updated) => {
      queryClient.setQueryData(["alert-detail", updated.id], updated);
      void queryClient.invalidateQueries({ queryKey: ["alerts"] });
      void queryClient.invalidateQueries({ queryKey: ["projects"] });
      if (activeAlertIdRef.current === updated.id) {
        setValidationError(null);
      }
    },
    onError: (err, variables) => {
      if (activeAlertIdRef.current === variables.id) {
        setValidationError(err instanceof ApiClientError ? err.message : "Erreur lors du triage.");
      }
    },
  });

  const reopenMutation = useMutation({
    mutationFn: (payload: { id: string; reason: string }) =>
      api.reopenAlert(payload.id, payload.reason),
    onSuccess: (updated) => {
      queryClient.setQueryData(["alert-detail", updated.id], updated);
      void queryClient.invalidateQueries({ queryKey: ["alerts"] });
      void queryClient.invalidateQueries({ queryKey: ["projects"] });
      if (activeAlertIdRef.current === updated.id) {
        setReason("");
        setValidationError(null);
      }
    },
    onError: (err, variables) => {
      if (activeAlertIdRef.current === variables.id) {
        setValidationError(
          err instanceof ApiClientError ? err.message : "Erreur lors de la réouverture.",
        );
      }
    },
  });

  const commentMutation = useMutation({
    mutationFn: (payload: { id: string; body: string }) =>
      api.createAlertComment(payload.id, payload.body),
    onSuccess: (_data, variables) => {
      if (activeAlertIdRef.current === variables.id) {
        setCommentText("");
        setCommentError(null);
      }
      void queryClient.invalidateQueries({ queryKey: ["alert-detail", variables.id] });
    },
    onError: (err, variables) => {
      if (activeAlertIdRef.current === variables.id) {
        setCommentError(
          err instanceof ApiClientError ? err.message : "Erreur lors de l'ajout du commentaire.",
        );
      }
    },
  });

  if (!alert) {
    return (
      <div
        className="cc-alert-inspector-state"
        role={detailQuery.isError ? "alert" : "status"}
      >
        {detailQuery.isError ? "Impossible de charger le détail de cette alerte." : "Chargement…"}
      </div>
    );
  }

  const projectRole = effectiveProjectRole(me, alert.organization_id, alert.project_id);
  const canTriageBasic = roleSatisfies(projectRole, "developer");
  const canAcceptRisk = canTriageAcceptedRisk(organization, projectRole);
  const cweOrCve = extractCweOrCve(alert.metadata);
  const isBusy = triageMutation.isPending || reopenMutation.isPending;

  function submitTriage(decision: TriageDecisionKind) {
    if (!alert) return;
    const trimmed = reason.trim();
    if (!trimmed) {
      setValidationError("Une justification (reason) est obligatoire pour toute décision de triage.");
      return;
    }
    setValidationError(null);
    const expiresAt =
      decision === "accepted_risk" && expiresDate.trim()
        ? `${expiresDate.trim()}T23:59:59Z`
        : null;
    triageMutation.mutate({ id: alert.id, decision, reason: trimmed, expiresAt });
  }

  function submitReopen() {
    if (!alert) return;
    setValidationError(null);
    reopenMutation.mutate({ id: alert.id, reason: reason.trim() });
  }

  function submitComment(e: React.FormEvent) {
    e.preventDefault();
    if (!alert) return;
    const trimmed = commentText.trim();
    if (!trimmed) {
      setCommentError("Le commentaire ne peut pas être vide.");
      return;
    }
    setCommentError(null);
    commentMutation.mutate({ id: alert.id, body: trimmed });
  }

  const safeRefUrl =
    alert.reference_url &&
    (alert.reference_url.startsWith("https://") || alert.reference_url.startsWith("http://"))
      ? alert.reference_url
      : null;

  const safeScmUrl =
    alert.scm_file_url &&
    (alert.scm_file_url.startsWith("https://") || alert.scm_file_url.startsWith("http://"))
      ? alert.scm_file_url
      : null;

  const secretPreview =
    alert.pillar === "secrets" ? buildModificationPreview(alert.snippet, alert.start_line) : null;

  return (
    <>
      {/* Header metadata */}
      <div>
        <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginBottom: 8 }}>
          <SeverityBadge severity={alert.severity} />
          <PillarBadge pillar={alert.pillar} />
          <AlertStatusBadge
            bucket={alert.bucket}
            pillar={alert.pillar}
            triageDecision={alert.active_triage?.decision}
          />
          {cweOrCve && (
            <span
              className="cc-badge font-mono"
              style={{
                background: "var(--st-suppressed-bg)",
                color: "var(--st-suppressed-fg)",
              }}
            >
              {cweOrCve}
            </span>
          )}
        </div>
        <h2
          data-testid="inspector-title"
          style={{
            margin: "0 0 6px",
            fontSize: 15,
            fontWeight: 700,
            color: "var(--text-strong)",
            lineHeight: 1.35,
          }}
        >
          {alert.title}
        </h2>
        <div className="font-mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
          {alert.project_slug} · {alert.file_path}
          {alert.start_line > 0 ? `:${alert.start_line}` : ""} · fp:{alert.fingerprint.slice(0, 12)}
        </div>
        <div style={{ fontSize: 11, color: "var(--text-dim)", marginTop: 3 }}>
          Règle <span className="font-mono">{alert.rule_id}</span> · Première vue{" "}
          {formatTimestamp(alert.first_seen_at)} ({alert.first_seen_commit.slice(0, 8)})
        </div>
      </div>

      {/* SCA & SAST: unified inline git-diff combining Snippet + Remediation in one view */}
      {alert.pillar === "sca" || alert.pillar === "sast" ? (
        <CodeRemediationDiffCard
          alert={alert}
          safeRefUrl={safeRefUrl}
          safeScmUrl={safeScmUrl}
        />
      ) : (
        <>
          {/* Redacted Secrets Snippet */}
          <section className="cc-card" data-testid="inspector-snippet-card">
            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                marginBottom: 8,
                gap: 8,
                flexWrap: "wrap",
              }}
            >
              <CardHeading>Extrait ({alert.engine})</CardHeading>
              <div style={{ display: "inline-flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                {alert.pillar === "secrets" && (
                  <span
                    data-testid="secrets-redaction-notice"
                    className="cc-badge"
                    style={{
                      background: "var(--pil-secrets-bg)",
                      color: "var(--pil-secrets-fg)",
                      borderColor: "var(--pil-secrets-bd)",
                    }}
                  >
                    <Lock size={11} />
                    Secret masqué
                  </span>
                )}
                {secretPreview && <ModifySnippetBadge />}
                <ScmFileLink provider={alert.scm_provider} url={safeScmUrl} />
              </div>
            </div>
            {alert.pillar === "secrets" && (
              <div
                style={{
                  fontSize: 11.5,
                  color: "var(--text-muted)",
                  marginBottom: 8,
                  lineHeight: 1.4,
                }}
              >
                Les valeurs de secrets en clair sont systématiquement masquées côté serveur avant
                stockage et affichage.
              </div>
            )}
            {secretPreview ? (
              <div className="cc-diff">
                <InlineDiffSnippet diff={secretPreview} pillar={alert.pillar} />
              </div>
            ) : (
              <div style={{ fontSize: 12, color: "var(--text-muted)" }}>
                Aucun extrait de code disponible pour cette détection.
              </div>
            )}
          </section>

          {/* Remediation */}
          <section className="cc-card" data-testid="inspector-remediation-card">
            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                marginBottom: 8,
                gap: 8,
                flexWrap: "wrap",
              }}
            >
              <CardHeading>
                <Wrench size={11} style={{ display: "inline", marginRight: 5 }} />
                Remédiation
              </CardHeading>
              {alert.fixed_version && (
                <span
                  data-testid="inspector-fixed-version"
                  className="cc-badge font-mono"
                  style={{
                    background: "var(--st-fixed-bg)",
                    color: "var(--st-fixed-fg)",
                  }}
                >
                  Fix : {alert.fixed_version}
                </span>
              )}
            </div>
            <div style={{ fontSize: 12.5, lineHeight: 1.5, color: "var(--text-secondary)" }}>
              {alert.remediation_summary || alert.message}
            </div>
            {safeRefUrl && (
              <a
                href={safeRefUrl}
                target="_blank"
                rel="noopener noreferrer"
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: 4,
                  marginTop: 8,
                  fontSize: 11.5,
                  color: "var(--accent-border)",
                  textDecoration: "none",
                }}
              >
                Documentation / Advisory <ExternalLink size={11} />
              </a>
            )}
          </section>
        </>
      )}

      {/* Git SuppressedInCode notice */}
      {alert.suppression && (
        <section className="cc-card" data-testid="inspector-suppression-card">
          <CardHeading>Suppression Git ({alert.suppression.source})</CardHeading>
          <div style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 6 }}>
            {alert.suppression.reason || "Aucune justification inline renseignée dans Git."}
          </div>
        </section>
      )}

      {/* Inline Collaborative Triage Form */}
      <section className="cc-card" data-testid="inspector-triage-card">
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            marginBottom: 8,
          }}
        >
          <CardHeading>
            <ShieldAlert size={11} style={{ display: "inline", marginRight: 5 }} />
            Décision de triage (Projet + Fingerprint)
          </CardHeading>
        </div>

        {alert.active_triage && (
          <div
            data-testid="active-triage-summary"
            style={{
              fontSize: 12,
              color: "var(--text-secondary)",
              background: "var(--bg-input)",
              border: "1px solid var(--border-subtle)",
              borderRadius: 6,
              padding: "7px 9px",
              marginBottom: 8,
            }}
          >
            Actuel :{" "}
            <strong>{triageLabel(alert.active_triage.decision, alert.pillar)}</strong> par{" "}
            <span>{alert.active_triage.actor_label}</span> — « {alert.active_triage.reason} »
            {alert.active_triage.expires_at && (
              <>
                {" "}
                · Expire le <strong>{formatShortDate(alert.active_triage.expires_at)}</strong>
              </>
            )}
          </div>
        )}

        {!canTriageBasic && (
          <div
            style={{
              fontSize: 11.5,
              color: "var(--text-muted)",
              marginBottom: 8,
              display: "flex",
              alignItems: "center",
              gap: 6,
            }}
          >
            <AlertTriangle size={13} />
            Lecture seule : le rôle Developer minimum est requis pour trier une Alert.
          </div>
        )}

        <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          <input
            type="text"
            className="cc-input"
            data-testid="triage-reason-input"
            disabled={!canTriageBasic || isBusy}
            placeholder="Justification obligatoire (ex. Clé révoquée, faux positif confirmé…)"
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            style={{ width: "100%" }}
          />

          <div
            style={{
              display: "flex",
              alignItems: "center",
              gap: 8,
              fontSize: 11.5,
              color: "var(--text-muted)",
            }}
          >
            <label htmlFor="triage-expires-input">Expiration (AcceptedRisk) :</label>
            <input
              id="triage-expires-input"
              data-testid="triage-expires-input"
              type="date"
              className="cc-input"
              disabled={!canAcceptRisk || isBusy}
              value={expiresDate}
              onChange={(e) => setExpiresDate(e.target.value)}
              style={{ padding: "4px 7px", fontSize: 12 }}
            />
          </div>

          {validationError && (
            <div
              role="alert"
              data-testid="triage-error"
              style={{ fontSize: 11.5, color: "#f87171", fontWeight: 500 }}
            >
              {validationError}
            </div>
          )}

          <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
            <button
              type="button"
              className="cc-btn"
              data-testid="triage-btn-false_positive"
              disabled={!canTriageBasic || isBusy}
              onClick={() => submitTriage("false_positive")}
            >
              FalsePositive
            </button>
            <button
              type="button"
              className="cc-btn"
              data-testid="triage-btn-accepted_risk"
              disabled={!canAcceptRisk || isBusy}
              title={
                canAcceptRisk
                  ? "Accepter temporairement le risque"
                  : "Réservé au rôle SecurityLead / Admin"
              }
              onClick={() => submitTriage("accepted_risk")}
            >
              AcceptedRisk
            </button>
            <button
              type="button"
              className="cc-btn cc-btn-primary"
              data-testid="triage-btn-mitigated"
              disabled={!canTriageBasic || isBusy}
              onClick={() => submitTriage("mitigated")}
            >
              {alert.pillar === "secrets" ? "Mitigated (Revoked)" : "Mitigated"}
            </button>
            {alert.active_triage && (
              <button
                type="button"
                className="cc-btn cc-btn-danger"
                data-testid="triage-btn-reopen"
                disabled={!canTriageBasic || isBusy}
                onClick={submitReopen}
              >
                Reopen
              </button>
            )}
          </div>
        </div>
      </section>

      {/* Comments & Immutable AlertEvent Timeline */}
      <section className="cc-card" data-testid="inspector-timeline-card">
        <CardHeading>
          <History size={11} style={{ display: "inline", marginRight: 5 }} />
          Historique immuable (AlertEvent)
        </CardHeading>

        {canTriageBasic && (
          <form
            onSubmit={submitComment}
            style={{ display: "flex", gap: 6, marginTop: 8, marginBottom: 10 }}
          >
            <input
              type="text"
              className="cc-input"
              data-testid="comment-input"
              placeholder="Ajouter un commentaire…"
              value={commentText}
              onChange={(e) => setCommentText(e.target.value)}
              disabled={commentMutation.isPending}
              style={{ flex: 1 }}
            />
            <button
              type="submit"
              className="cc-btn"
              data-testid="comment-submit"
              disabled={commentMutation.isPending}
            >
              <MessageSquarePlus size={13} />
            </button>
          </form>
        )}
        {commentError && (
          <div style={{ fontSize: 11.5, color: "#f87171", marginBottom: 8 }}>{commentError}</div>
        )}

        <div
          data-testid="alert-event-timeline"
          style={{ display: "flex", flexDirection: "column", gap: 8, marginTop: 8 }}
        >
          {[...alert.events].reverse().map((ev) => (
            <div
              key={ev.id}
              data-testid={`alert-event-${ev.event_type}`}
              style={{
                paddingLeft: 10,
                borderLeft: "2px solid var(--border-input)",
                fontSize: 12,
              }}
            >
              <div>
                <strong style={{ color: "var(--text-strong)" }}>
                  {formatTimestamp(ev.created_at)}
                </strong>{" "}
                · <span style={{ color: "var(--text-muted)" }}>{ev.actor_label}</span>
              </div>
              <div style={{ color: "var(--text-secondary)", marginTop: 2 }}>
                {describeEvent(ev)}
              </div>
            </div>
          ))}
        </div>
      </section>
    </>
  );
}

function CardHeading({ children }: { children: React.ReactNode }) {
  return (
    <h4
      style={{
        margin: 0,
        fontSize: 11,
        textTransform: "uppercase",
        letterSpacing: "0.06em",
        color: "var(--text-muted)",
        fontWeight: 700,
      }}
    >
      {children}
    </h4>
  );
}
