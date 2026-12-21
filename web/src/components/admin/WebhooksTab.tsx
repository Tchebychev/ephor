import { useEffect, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Check,
  Code2,
  Copy,
  KeyRound,
  PauseCircle,
  PlayCircle,
  RefreshCw,
  RotateCcw,
  Send,
  Trash2,
  X,
} from "lucide-react";

import { api, ApiClientError } from "../../api/client";
import type { AdminTabProps } from "../../extensions/registry";
import type {
  OutboundWebhookResponse,
  QualityGateSeverity,
  WebhookDeliveryResponse,
  WebhookDeliveryStatus,
  WebhookEventType,
} from "../../types/domain";
import { formatTimestamp } from "../../types/domain";
import { AdminWizardModal } from "./AdminWizardModal";
import { IntegrationHealthBadge } from "./IntegrationHealthBadge";
import { useIntegrationHealth } from "./useIntegrationHealth";

const ALL_WEBHOOK_EVENTS: { id: WebhookEventType; label: string }[] = [
  { id: "scan.completed", label: "scan.completed" },
  { id: "quality_gate.failed", label: "quality_gate.failed" },
  { id: "alert.opened", label: "alert.opened" },
  { id: "alert.triaged", label: "alert.triaged" },
  { id: "suppression.added", label: "suppression.added" },
];

const SEVERITY_OPTIONS: { value: "" | QualityGateSeverity; label: string }[] = [
  { value: "", label: "Toutes sévérités" },
  { value: "info", label: "Info+" },
  { value: "low", label: "Low+" },
  { value: "medium", label: "Medium+" },
  { value: "high", label: "High+" },
  { value: "critical", label: "Critical uniquement" },
];

export function WebhooksTab({ organization }: AdminTabProps) {
  const queryClient = useQueryClient();

  const [createWizardOpen, setCreateWizardOpen] = useState(false);
  const [name, setName] = useState("");
  const [formVersion, setFormVersion] = useState(0);
  const [targetUrl, setTargetUrl] = useState("");
  const [projectSlug, setProjectSlug] = useState("");
  const [selectedEvents, setSelectedEvents] = useState<WebhookEventType[]>([
    "scan.completed",
    "quality_gate.failed",
    "alert.opened",
  ]);
  const [minSeverity, setMinSeverity] = useState<"" | QualityGateSeverity>("high");
  const [formError, setFormError] = useState<string | null>(null);

  const [secretBanner, setSecretBanner] = useState<{
    webhookName: string;
    signingSecret: string;
    rotated: boolean;
  } | null>(null);
  const [copiedSecret, setCopiedSecret] = useState(false);
  const secretHeadingRef = useRef<HTMLHeadingElement>(null);
  const firstEventRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (secretBanner) secretHeadingRef.current?.focus();
  }, [secretBanner]);

  const [selectedWebhookId, setSelectedWebhookId] = useState<string | null>(null);
  const [statusFilter, setStatusFilter] = useState<WebhookDeliveryStatus | "all">("all");
  const [expandedDeliveryId, setExpandedDeliveryId] = useState<string | null>(null);
  const [actionMessage, setActionMessage] = useState<{ kind: "ok" | "err"; text: string } | null>(
    null,
  );

  const webhooksQuery = useQuery({
    queryKey: ["webhooks", organization.slug],
    queryFn: () => api.listWebhooks(organization.slug),
  });
  const integrationHealth = useIntegrationHealth(organization.slug);

  const projectsQuery = useQuery({
    queryKey: ["projects", organization.slug],
    queryFn: () => api.listProjects(organization.slug),
  });

  const webhooks = webhooksQuery.data ?? [];
  const projects = projectsQuery.data ?? [];
  const activeWebhook: OutboundWebhookResponse | null =
    webhooks.find((w) => w.id === selectedWebhookId) ?? webhooks[0] ?? null;

  const deliveriesQuery = useQuery({
    queryKey: ["webhook-deliveries", organization.slug, activeWebhook?.id ?? null, statusFilter],
    enabled: Boolean(activeWebhook),
    queryFn: () =>
      api.listWebhookDeliveries(organization.slug, activeWebhook!.id, {
        status: statusFilter === "all" ? null : statusFilter,
        limit: 50,
      }),
  });

  const createMutation = useMutation({
    mutationFn: () =>
      api.createWebhook(organization.slug, {
        name: name.trim(),
        target_url: targetUrl.trim(),
        project_slug: projectSlug || null,
        subscribed_events: selectedEvents,
        min_severity: minSeverity || null,
        enabled: true,
      }),
    onSuccess: (created) => {
      setSecretBanner({
        webhookName: created.webhook.name,
        signingSecret: created.signing_secret,
        rotated: false,
      });
      setCopiedSecret(false);
      setSelectedWebhookId(created.webhook.id);
      setFormVersion((version) => version + 1);
      setCreateWizardOpen(false);
      setName("");
      setTargetUrl("");
      setFormError(null);
      setActionMessage(null);
      void queryClient.invalidateQueries({ queryKey: ["webhooks", organization.slug] });
      void queryClient.invalidateQueries({ queryKey: ["integration-health", organization.slug] });
    },
    onError: (err) => {
      setFormError(
        err instanceof ApiClientError
          ? err.message
          : "Impossible de créer le webhook (vérifie l'URL et la politique SSRF).",
      );
    },
  });

  const toggleMutation = useMutation({
    mutationFn: (webhook: OutboundWebhookResponse) =>
      api.updateWebhook(organization.slug, webhook.id, {
        name: webhook.name,
        target_url: webhook.target_url,
        project_slug: webhook.project_slug ?? null,
        subscribed_events: webhook.subscribed_events,
        min_severity: webhook.min_severity ?? null,
        enabled: !webhook.enabled,
      }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["webhooks", organization.slug] });
      void queryClient.invalidateQueries({ queryKey: ["integration-health", organization.slug] });
    },
    onError: (err) => {
      setActionMessage({
        kind: "err",
        text: err instanceof ApiClientError ? err.message : "Échec de la mise à jour du webhook.",
      });
    },
  });

  const rotateSecretMutation = useMutation({
    mutationFn: (webhook: OutboundWebhookResponse) =>
      api.updateWebhook(organization.slug, webhook.id, {
        name: webhook.name,
        target_url: webhook.target_url,
        project_slug: webhook.project_slug ?? null,
        subscribed_events: webhook.subscribed_events,
        min_severity: webhook.min_severity ?? null,
        enabled: webhook.enabled,
        rotate_secret: true,
      }),
    onSuccess: (updated) => {
      if (updated.signing_secret) {
        setSecretBanner({
          webhookName: updated.webhook.name,
          signingSecret: updated.signing_secret,
          rotated: true,
        });
        setCopiedSecret(false);
      }
      void queryClient.invalidateQueries({ queryKey: ["webhooks", organization.slug] });
      void queryClient.invalidateQueries({ queryKey: ["integration-health", organization.slug] });
    },
    onError: (err) => {
      setActionMessage({
        kind: "err",
        text: err instanceof ApiClientError ? err.message : "Échec de rotation du secret.",
      });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (webhookId: string) => api.deleteWebhook(organization.slug, webhookId),
    onSuccess: (_data, webhookId) => {
      if (selectedWebhookId === webhookId) {
        setSelectedWebhookId(null);
      }
      setActionMessage({ kind: "ok", text: "Webhook supprimé." });
      void queryClient.invalidateQueries({ queryKey: ["webhooks", organization.slug] });
      void queryClient.invalidateQueries({ queryKey: ["integration-health", organization.slug] });
    },
    onError: (err) => {
      setActionMessage({
        kind: "err",
        text: err instanceof ApiClientError ? err.message : "Échec de suppression du webhook.",
      });
    },
  });

  const testMutation = useMutation({
    mutationFn: (webhookId: string) => api.testWebhook(organization.slug, webhookId),
    onSuccess: (delivery) => {
      setSelectedWebhookId(delivery.webhook_id);
      if (delivery.status === "delivered") {
        setActionMessage({
          kind: "ok",
          text: `Test livré (${delivery.id}) — HTTP ${delivery.last_http_status ?? 200}.`,
        });
      } else {
        setActionMessage({
          kind: "err",
          text: `Test échoué (${delivery.id}) : ${delivery.last_error ?? "échec de livraison"}`,
        });
      }
      void queryClient.invalidateQueries({ queryKey: ["webhooks", organization.slug] });
      void queryClient.invalidateQueries({ queryKey: ["integration-health", organization.slug] });
      void queryClient.invalidateQueries({
        queryKey: ["webhook-deliveries", organization.slug, delivery.webhook_id],
      });
    },
    onError: (err) => {
      setActionMessage({
        kind: "err",
        text: err instanceof ApiClientError ? err.message : "Échec de l'envoi du test.",
      });
    },
  });

  const replayMutation = useMutation({
    mutationFn: ({ webhookId, deliveryId }: { webhookId: string; deliveryId: string }) =>
      api.replayWebhookDelivery(organization.slug, webhookId, deliveryId),
    onSuccess: (delivery) => {
      setActionMessage({
        kind: "ok",
        text: `Livraison ${delivery.id} remise en file pour rejeu par le worker PostgreSQL.`,
      });
      void queryClient.invalidateQueries({ queryKey: ["webhooks", organization.slug] });
      void queryClient.invalidateQueries({ queryKey: ["integration-health", organization.slug] });
      void queryClient.invalidateQueries({
        queryKey: ["webhook-deliveries", organization.slug, delivery.webhook_id],
      });
    },
    onError: (err) => {
      setActionMessage({
        kind: "err",
        text: err instanceof ApiClientError ? err.message : "Échec du rejeu de la livraison.",
      });
    },
  });

  function toggleEvent(ev: WebhookEventType) {
    setSelectedEvents((prev) =>
      prev.includes(ev) ? prev.filter((item) => item !== ev) : [...prev, ev],
    );
  }

  async function copySigningSecret() {
    if (!secretBanner) return;
    try {
      await navigator.clipboard.writeText(secretBanner.signingSecret);
      setCopiedSecret(true);
    } catch {
      setCopiedSecret(false);
    }
  }

  const deliveries = deliveriesQuery.data;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }} data-testid="webhooks-tab">
      {/* One-time Standard Webhooks signing secret reveal banner */}
      {secretBanner && (
        <section
          data-testid="one-time-webhook-secret-banner"
          aria-labelledby="webhook-secret-heading"
          style={{
            background: "rgba(37, 99, 235, 0.14)",
            border: "1px solid var(--accent-border)",
            borderRadius: 8,
            padding: 14,
            display: "flex",
            flexDirection: "column",
            gap: 8,
          }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
            <h2
              id="webhook-secret-heading"
              ref={secretHeadingRef}
              tabIndex={-1}
              style={{ fontWeight: 600, fontSize: 13.5, color: "var(--text-strong)" }}
            >
              {secretBanner.rotated ? "Secret renouvelé" : "Secret Standard Webhooks v1.0.0 généré"}{" "}
              : {secretBanner.webhookName} — affiché 1 seule fois
            </h2>
            <button
              type="button"
              className="cc-btn"
              data-testid="dismiss-webhook-secret-banner"
              onClick={() => setSecretBanner(null)}
              style={{ padding: "3px 6px" }}
            >
              <X size={13} /> Fermer
            </button>
          </div>
          <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
            Stocké chiffré en AEAD (`AES-256-GCM`). Vérifie les requêtes entrantes via{" "}
            <code className="font-mono">webhook-id</code>,{" "}
            <code className="font-mono">webhook-timestamp</code> et{" "}
            <code className="font-mono">webhook-signature: v1,&lt;HMAC-SHA256&gt;</code>.
          </div>
          <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
            <code
              data-testid="one-time-webhook-secret"
              className="font-mono"
              style={{
                flex: 1,
                background: "var(--bg-code)",
                color: "#93c5fd",
                padding: "8px 10px",
                borderRadius: 6,
                fontSize: 12,
                wordBreak: "break-all",
              }}
            >
              {secretBanner.signingSecret}
            </code>
            <button
              type="button"
              className="cc-btn cc-btn-primary"
              data-testid="copy-webhook-secret-btn"
              onClick={() => void copySigningSecret()}
            >
              {copiedSecret ? <Check size={13} /> : <Copy size={13} />}
              {copiedSecret ? "Copié" : "Copier"}
            </button>
          </div>
        </section>
      )}

      {actionMessage && (
        <div
          data-testid="webhook-action-feedback"
          style={{
            padding: "9px 12px",
            borderRadius: 6,
            fontSize: 12.5,
            background:
              actionMessage.kind === "ok"
                ? "var(--st-mitigated-bg)"
                : "rgba(239, 68, 68, 0.14)",
            color: actionMessage.kind === "ok" ? "var(--st-mitigated-fg)" : "#fca5a5",
            border: "1px solid var(--border-subtle)",
          }}
        >
          {actionMessage.text}
        </div>
      )}

      <div style={{ display: "flex", justifyContent: "flex-end" }}>
        <button
          type="button"
          className="cc-btn cc-btn-primary"
          data-testid="open-webhook-editor"
          onClick={() => {
            setFormError(null);
            setCreateWizardOpen(true);
          }}
        >
          Nouveau webhook
        </button>
      </div>

      <AdminWizardModal
        key={formVersion}
        open={createWizardOpen}
        onClose={() => setCreateWizardOpen(false)}
        modalTestId="webhook-editor-modal"
        submitTestId="create-webhook-btn"
        title="Nouveau webhook sortant"
        saveLabel="Créer le webhook"
        saving={createMutation.isPending}
        onCancel={() => setCreateWizardOpen(false)}
        onSave={() => {
          if (selectedEvents.length === 0) {
            setFormError("Sélectionnez au moins un événement.");
            firstEventRef.current?.focus();
            return;
          }
          setFormError(null);
          createMutation.mutate();
        }}
        feedback={formError ? { kind: "err", text: formError } : null}
        steps={[
          {
            label: "Destination",
            heading: "Définir la destination",
            help: "Indiquez l’URL du service qui recevra les notifications. Les messages de synthèse ne contiennent ni extraits de code bruts ni secrets.",
            fields: (
              <>
                <label className="cc-wizard-field">
                  <span>Nom du webhook</span>
                  <input
                    className="cc-input"
                    data-testid="webhook-name-input"
                    placeholder="SIEM Production"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    required
                  />
                </label>
                <label className="cc-wizard-field">
                  <span>URL de destination</span>
                  <input
                    type="url"
                    className="cc-input font-mono"
                    data-testid="webhook-url-input"
                    placeholder="https://hooks.example.com/ephor"
                    value={targetUrl}
                    onChange={(e) => setTargetUrl(e.target.value)}
                    required
                  />
                </label>
                <label className="cc-wizard-field">
                  <span>Périmètre</span>
                  <select
                    className="cc-input"
                    data-testid="webhook-project-select"
                    value={projectSlug}
                    onChange={(e) => setProjectSlug(e.target.value)}
                  >
                    <option value="">Toute l’organisation</option>
                    {projects.map((project) => (
                      <option key={project.id} value={project.slug}>Projet : {project.slug}</option>
                    ))}
                  </select>
                </label>
              </>
            ),
          },
          {
            label: "Événements",
            heading: "Choisir les événements",
            help: "Après la création, le secret de signature Standard Webhooks s’affiche une seule fois. Conservez-le pour vérifier les notifications.",
            fields: (
              <>
                <fieldset className="cc-wizard-events" aria-describedby="webhook-events-hint">
                  <legend>Événements à recevoir</legend>
                  <p id="webhook-events-hint" className="cc-wizard-hint">Sélectionnez au moins un événement.</p>
                  {ALL_WEBHOOK_EVENTS.map((event, index) => (
                    <label
                      key={event.id}
                      data-testid={`webhook-event-${event.id}`}
                      className="cc-wizard-check"
                    >
                      <input
                        ref={index === 0 ? firstEventRef : undefined}
                        type="checkbox"
                        checked={selectedEvents.includes(event.id)}
                        onChange={() => toggleEvent(event.id)}
                      />
                      <span className="font-mono">{event.label}</span>
                    </label>
                  ))}
                </fieldset>
                <label className="cc-wizard-field">
                  <span>Sévérité minimale pour alert.opened</span>
                  <select
                    className="cc-input"
                    data-testid="webhook-min-severity-select"
                    value={minSeverity}
                    onChange={(e) => setMinSeverity(e.target.value as "" | QualityGateSeverity)}
                  >
                    {SEVERITY_OPTIONS.map((option) => (
                      <option key={option.value || "all"} value={option.value}>{option.label}</option>
                    ))}
                  </select>
                </label>
              </>
            ),
          },
        ]}
      />

      {/* Configured Webhooks Table */}
      <section className="cc-card" data-testid="webhooks-table-card">
        <h3 style={{ margin: "0 0 12px", fontSize: 14, color: "var(--text-strong)" }}>
          Webhooks configurés ({webhooks.length})
        </h3>

        {webhooks.length === 0 ? (
          <div style={{ fontSize: 12.5, color: "var(--text-muted)" }}>
            Aucun webhook sortant configuré pour cette Organization.
          </div>
        ) : (
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12.5 }}>
            <thead>
              <tr style={{ borderBottom: "1px solid var(--border-subtle)", textAlign: "left" }}>
                <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Endpoint</th>
                <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Scope</th>
                <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Événements</th>
                <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Statut / DLQ</th>
                <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {webhooks.map((wh) => {
                const isSelected = activeWebhook?.id === wh.id;
                return (
                  <tr
                    key={wh.id}
                    data-testid={`webhook-row-${wh.id}`}
                    style={{
                      borderBottom: "1px solid var(--border-row)",
                      background: isSelected ? "rgba(37, 99, 235, 0.08)" : undefined,
                    }}
                  >
                    <td style={{ padding: "8px" }}>
                      <button
                        type="button"
                        onClick={() => setSelectedWebhookId(wh.id)}
                        style={{
                          background: "none",
                          border: "none",
                          padding: 0,
                          textAlign: "left",
                          cursor: "pointer",
                          color: "var(--text-strong)",
                          fontWeight: 600,
                        }}
                      >
                        {wh.name}
                      </button>
                      <div
                        className="font-mono"
                        style={{ fontSize: 11, color: "var(--text-muted)", wordBreak: "break-all" }}
                      >
                        {wh.target_url}
                      </div>
                    </td>
                    <td style={{ padding: "8px" }}>
                      <span
                        className="cc-badge"
                        style={{
                          background: wh.project_slug
                            ? "var(--pil-sca-bg)"
                            : "var(--pil-sast-bg)",
                          color: wh.project_slug ? "var(--pil-sca-fg)" : "var(--pil-sast-fg)",
                        }}
                      >
                        {wh.project_slug ?? "Organization"}
                      </span>
                      {wh.min_severity && (
                        <div style={{ fontSize: 11, color: "var(--text-muted)", marginTop: 3 }}>
                          alert.opened &ge; {wh.min_severity}
                        </div>
                      )}
                    </td>
                    <td style={{ padding: "8px" }}>
                      <div style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
                        {wh.subscribed_events.map((ev) => (
                          <span
                            key={ev}
                            className="cc-badge font-mono"
                            style={{
                              background: "var(--bg-elevated)",
                              color: "var(--text-secondary)",
                              fontSize: 10.5,
                            }}
                          >
                            {ev}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td style={{ padding: "8px" }}>
                      <div style={{ display: "flex", gap: 5, flexWrap: "wrap" }}>
                        <span
                          className="cc-badge"
                          style={
                            wh.enabled
                              ? {
                                  background: "var(--st-mitigated-bg)",
                                  color: "var(--st-mitigated-fg)",
                                }
                              : { background: "var(--bg-elevated)", color: "var(--text-muted)" }
                          }
                        >
                          {wh.enabled ? "Actif" : "Désactivé"}
                        </span>
                        {wh.enabled && (
                          <IntegrationHealthBadge
                            health={integrationHealth.healthById.get(wh.id)}
                            loading={integrationHealth.isLoading}
                            unavailable={integrationHealth.unavailable}
                            testId={`webhook-health-${wh.id}`}
                          />
                        )}
                        {wh.pending_deliveries > 0 && (
                          <span
                            className="cc-badge"
                            style={{
                              background: "var(--sev-med-bg)",
                              color: "var(--sev-med-fg)",
                            }}
                          >
                            {wh.pending_deliveries} pending
                          </span>
                        )}
                        {wh.dead_letter_deliveries > 0 && (
                          <span
                            className="cc-badge"
                            style={{ background: "var(--st-open-bg)", color: "var(--st-open-fg)" }}
                          >
                            {wh.dead_letter_deliveries} DLQ
                          </span>
                        )}
                      </div>
                    </td>
                    <td style={{ padding: "8px" }}>
                      <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                        <button
                          type="button"
                          className="cc-btn"
                          data-testid={`test-webhook-${wh.id}`}
                          disabled={testMutation.isPending}
                          onClick={() => testMutation.mutate(wh.id)}
                          style={{ padding: "4px 8px", fontSize: 11.5 }}
                        >
                          <Send size={12} /> Tester
                        </button>
                        <button
                          type="button"
                          className="cc-btn"
                          data-testid={`toggle-webhook-${wh.id}`}
                          disabled={toggleMutation.isPending}
                          onClick={() => toggleMutation.mutate(wh)}
                          style={{ padding: "4px 8px", fontSize: 11.5 }}
                        >
                          {wh.enabled ? <PauseCircle size={12} /> : <PlayCircle size={12} />}
                          {wh.enabled ? "Pause" : "Activer"}
                        </button>
                        <button
                          type="button"
                          className="cc-btn"
                          data-testid={`rotate-webhook-${wh.id}`}
                          disabled={rotateSecretMutation.isPending}
                          onClick={() => rotateSecretMutation.mutate(wh)}
                          style={{ padding: "4px 8px", fontSize: 11.5 }}
                          title="Rotation du secret whsec_"
                        >
                          <KeyRound size={12} /> Secret
                        </button>
                        <button
                          type="button"
                          className="cc-btn cc-btn-danger"
                          data-testid={`delete-webhook-${wh.id}`}
                          disabled={deleteMutation.isPending}
                          onClick={() => deleteMutation.mutate(wh.id)}
                          style={{ padding: "4px 8px", fontSize: 11.5 }}
                        >
                          <Trash2 size={12} />
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </section>

      {/* Deliveries & Dead-Letter Queue Viewer */}
      {activeWebhook && (
        <section className="cc-card" data-testid="webhook-deliveries-card">
          <div
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              flexWrap: "wrap",
              gap: 10,
              marginBottom: 12,
            }}
          >
            <div>
              <h3 style={{ margin: 0, fontSize: 14, color: "var(--text-strong)" }}>
                Livraisons &amp; Dead-Letter Queue — {activeWebhook.name}
              </h3>
              <div style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                Identifiants Standard Webhooks (<code className="font-mono">msg_…</code>), tentatives
                et rejeu manuel sécurisé.
              </div>
            </div>

            <div style={{ display: "flex", gap: 6, alignItems: "center", flexWrap: "wrap" }}>
              <button
                type="button"
                className={`cc-chip ${statusFilter === "all" ? "cc-chip-active" : ""}`}
                onClick={() => setStatusFilter("all")}
              >
                Toutes ({(deliveries?.pending_count ?? 0) + (deliveries?.delivered_count ?? 0) + (deliveries?.dead_letter_count ?? 0)})
              </button>
              <button
                type="button"
                className={`cc-chip ${statusFilter === "dead_letter" ? "cc-chip-active" : ""}`}
                data-testid="filter-dlq-btn"
                onClick={() => setStatusFilter("dead_letter")}
              >
                Dead-Letter ({deliveries?.dead_letter_count ?? 0})
              </button>
              <button
                type="button"
                className={`cc-chip ${statusFilter === "pending" ? "cc-chip-active" : ""}`}
                onClick={() => setStatusFilter("pending")}
              >
                Pending ({deliveries?.pending_count ?? 0})
              </button>
              <button
                type="button"
                className={`cc-chip ${statusFilter === "delivered" ? "cc-chip-active" : ""}`}
                onClick={() => setStatusFilter("delivered")}
              >
                Livrées ({deliveries?.delivered_count ?? 0})
              </button>
              <button
                type="button"
                className="cc-btn"
                onClick={() => void deliveriesQuery.refetch()}
                style={{ padding: "4px 8px", fontSize: 11.5 }}
              >
                <RefreshCw size={12} /> Actualiser
              </button>
            </div>
          </div>

          {!deliveries || deliveries.items.length === 0 ? (
            <div style={{ fontSize: 12.5, color: "var(--text-muted)" }}>
              Aucune livraison enregistrée pour ce filtre.
            </div>
          ) : (
            <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
              <thead>
                <tr style={{ borderBottom: "1px solid var(--border-subtle)", textAlign: "left" }}>
                  <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Message ID</th>
                  <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Événement</th>
                  <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Statut</th>
                  <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Tentatives</th>
                  <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>HTTP / Erreur</th>
                  <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Date</th>
                  <th style={{ padding: "7px 8px", color: "var(--text-dim)" }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {deliveries.items.map((d: WebhookDeliveryResponse) => {
                  const isExpanded = expandedDeliveryId === d.id;
                  return (
                    <DeliveryRow
                      key={d.id}
                      delivery={d}
                      webhookEnabled={activeWebhook.enabled}
                      isExpanded={isExpanded}
                      replaying={replayMutation.isPending}
                      onToggleExpand={() =>
                        setExpandedDeliveryId(isExpanded ? null : d.id)
                      }
                      onReplay={() =>
                        replayMutation.mutate({
                          webhookId: activeWebhook.id,
                          deliveryId: d.id,
                        })
                      }
                    />
                  );
                })}
              </tbody>
            </table>
          )}
        </section>
      )}
    </div>
  );
}

interface DeliveryRowProps {
  delivery: WebhookDeliveryResponse;
  webhookEnabled: boolean;
  isExpanded: boolean;
  replaying: boolean;
  onToggleExpand: () => void;
  onReplay: () => void;
}

function DeliveryRow({
  delivery,
  webhookEnabled,
  isExpanded,
  replaying,
  onToggleExpand,
  onReplay,
}: DeliveryRowProps) {
  const statusStyle =
    delivery.status === "delivered"
      ? { background: "var(--st-mitigated-bg)", color: "var(--st-mitigated-fg)" }
      : delivery.status === "dead_letter"
        ? { background: "var(--st-open-bg)", color: "var(--st-open-fg)" }
        : { background: "var(--sev-med-bg)", color: "var(--sev-med-fg)" };

  return (
    <>
      <tr
        data-testid={`delivery-row-${delivery.id}`}
        style={{ borderBottom: "1px solid var(--border-row)" }}
      >
        <td className="font-mono" style={{ padding: "7px 8px", fontSize: 11.5 }}>
          {delivery.id}
        </td>
        <td className="font-mono" style={{ padding: "7px 8px", fontSize: 11.5 }}>
          {delivery.event_type}
        </td>
        <td style={{ padding: "7px 8px" }}>
          <span className="cc-badge" style={statusStyle}>
            {delivery.status}
          </span>
        </td>
        <td className="font-mono" style={{ padding: "7px 8px" }}>
          {delivery.attempt_count}/{delivery.max_attempts}
        </td>
        <td style={{ padding: "7px 8px", maxWidth: 320 }}>
          {delivery.last_http_status !== null && delivery.last_http_status !== undefined && (
            <span className="font-mono" style={{ fontWeight: 600, marginRight: 6 }}>
              HTTP {delivery.last_http_status}
            </span>
          )}
          {delivery.last_error && (
            <span
              title={delivery.last_error}
              style={{
                color: "#fca5a5",
                fontSize: 11.5,
                display: "inline-block",
                maxWidth: 260,
                overflow: "hidden",
                textOverflow: "ellipsis",
                whiteSpace: "nowrap",
                verticalAlign: "bottom",
              }}
            >
              {delivery.last_error}
            </span>
          )}
          {!delivery.last_error && delivery.last_http_status == null && (
            <span style={{ color: "var(--text-muted)" }}>—</span>
          )}
        </td>
        <td style={{ padding: "7px 8px", color: "var(--text-muted)" }}>
          {formatTimestamp(delivery.delivered_at ?? delivery.created_at)}
        </td>
        <td style={{ padding: "7px 8px" }}>
          <div style={{ display: "flex", gap: 6 }}>
            <button
              type="button"
              className="cc-btn"
              onClick={onToggleExpand}
              style={{ padding: "3px 7px", fontSize: 11 }}
            >
              <Code2 size={12} /> JSON
            </button>
            {delivery.status !== "pending" && (
              <button
                type="button"
                className="cc-btn cc-btn-primary"
                data-testid={`replay-delivery-${delivery.id}`}
                disabled={replaying || !webhookEnabled}
                title={
                  webhookEnabled
                    ? "Rejouer cette livraison via le worker PostgreSQL"
                    : "Réactive le webhook avant de rejouer"
                }
                onClick={onReplay}
                style={{ padding: "3px 7px", fontSize: 11 }}
              >
                <RotateCcw size={12} /> Rejouer
              </button>
            )}
          </div>
        </td>
      </tr>
      {isExpanded && (
        <tr style={{ borderBottom: "1px solid var(--border-row)" }}>
          <td colSpan={7} style={{ padding: "8px 10px", background: "var(--bg-code)" }}>
            <pre
              className="font-mono"
              style={{
                margin: 0,
                fontSize: 11,
                color: "var(--text-secondary)",
                overflowX: "auto",
                maxHeight: 260,
              }}
            >
              {JSON.stringify(delivery.payload_json, null, 2)}
            </pre>
          </td>
        </tr>
      )}
    </>
  );
}
