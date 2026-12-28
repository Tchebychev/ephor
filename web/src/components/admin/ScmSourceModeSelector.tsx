import { Globe2, KeyRound } from "lucide-react";

import type { PublicScmProvider } from "../../types/domain";

export type ScmIntegrationMode = "public" | "private";

export function ScmSourceModeSelector({
  provider,
  mode,
  onModeChange,
}: {
  provider: PublicScmProvider;
  mode: ScmIntegrationMode;
  onModeChange: (mode: ScmIntegrationMode) => void;
}) {
  const providerName = provider === "github" ? "GitHub" : "GitLab";
  const publicHost = provider === "github" ? "GitHub.com" : "GitLab.com";
  const privateSource = provider === "github" ? "GitHub App / GHES" : "GitLab / Self-Managed";

  return (
    <section className="cc-card" data-testid={`scm-source-mode-selector-${provider}`}>
      <div
        style={{
          display: "flex",
          alignItems: "flex-start",
          justifyContent: "space-between",
          flexWrap: "wrap",
          gap: 12,
        }}
      >
        <div>
          <h2 style={{ margin: 0, fontSize: 14, color: "var(--text-strong)" }}>
            Choisir une source {providerName}
          </h2>
          <p style={{ margin: "5px 0 0", color: "var(--text-muted)", fontSize: 12 }}>
            Dépôt public ou intégration privée : choisissez le parcours adapté.
          </p>
        </div>
        <div
          role="group"
          aria-label={`Mode d’accès ${providerName}`}
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 210px), 1fr))",
            gap: 8,
            width: "min(100%, 480px)",
          }}
        >
          <button
            type="button"
            className={`cc-btn ${mode === "public" ? "cc-btn-primary" : ""}`}
            data-testid={`scm-source-mode-public-${provider}`}
            aria-pressed={mode === "public"}
            onClick={() => onModeChange("public")}
            style={{
              minHeight: 58,
              justifyContent: "flex-start",
              textAlign: "left",
            }}
          >
            <Globe2 size={15} aria-hidden="true" />
            <span style={{ display: "flex", flexDirection: "column", gap: 2 }}>
              <strong>Dépôt public</strong>
              <span style={{ fontSize: 10.5, fontWeight: 400 }}>{publicHost} · accès anonyme</span>
            </span>
          </button>
          <button
            type="button"
            className={`cc-btn ${mode === "private" ? "cc-btn-primary" : ""}`}
            data-testid={`scm-source-mode-private-${provider}`}
            aria-pressed={mode === "private"}
            onClick={() => onModeChange("private")}
            style={{
              minHeight: 58,
              justifyContent: "flex-start",
              textAlign: "left",
            }}
          >
            <KeyRound size={15} aria-hidden="true" />
            <span style={{ display: "flex", flexDirection: "column", gap: 2 }}>
              <strong>Intégration privée</strong>
              <span style={{ fontSize: 10.5, fontWeight: 400 }}>{privateSource}</span>
            </span>
          </button>
        </div>
      </div>
    </section>
  );
}
