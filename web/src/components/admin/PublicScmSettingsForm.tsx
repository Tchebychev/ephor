import type { FormEvent } from "react";
import { Save } from "lucide-react";

import type { PublicScmProvider, PublicScmSettingsResponse } from "../../types/domain";
import { PublicScmTokenFields } from "./PublicScmTokenFields";

type SettingsFeedback = { kind: "ok" | "error"; message: string } | null;

export function PublicScmSettingsForm({
  settings,
  provider,
  enabled,
  cacheTtl,
  maxActiveJobs,
  githubToken,
  gitlabToken,
  clearGithubToken,
  clearGitlabToken,
  feedback,
  pending,
  onEnabledChange,
  onCacheTtlChange,
  onMaxActiveJobsChange,
  onGithubTokenChange,
  onGitlabTokenChange,
  onClearGithubTokenChange,
  onClearGitlabTokenChange,
  onSubmit,
}: {
  settings: PublicScmSettingsResponse;
  provider: PublicScmProvider;
  enabled: boolean;
  cacheTtl: string;
  maxActiveJobs: string;
  githubToken: string;
  gitlabToken: string;
  clearGithubToken: boolean;
  clearGitlabToken: boolean;
  feedback: SettingsFeedback;
  pending: boolean;
  onEnabledChange: (enabled: boolean) => void;
  onCacheTtlChange: (value: string) => void;
  onMaxActiveJobsChange: (value: string) => void;
  onGithubTokenChange: (value: string) => void;
  onGitlabTokenChange: (value: string) => void;
  onClearGithubTokenChange: (clear: boolean) => void;
  onClearGitlabTokenChange: (clear: boolean) => void;
  onSubmit: (event: FormEvent<HTMLFormElement>) => void;
}) {
  const cacheTtlValue = Number(cacheTtl);
  const maxActiveJobsValue = Number(maxActiveJobs);
  const validLimits =
    Number.isInteger(cacheTtlValue) &&
    cacheTtlValue >= 60 &&
    cacheTtlValue <= 86_400 &&
    Number.isInteger(maxActiveJobsValue) &&
    maxActiveJobsValue >= 1 &&
    maxActiveJobsValue <= 4;

  return (
    <form
      onSubmit={onSubmit}
      style={{ display: "flex", flexDirection: "column", gap: 12, marginTop: 14 }}
    >
      <label style={{ display: "flex", alignItems: "flex-start", gap: 8, fontSize: 12.5 }}>
        <input
          type="checkbox"
          data-testid="public-scm-enabled"
          checked={enabled}
          onChange={(event) => onEnabledChange(event.currentTarget.checked)}
        />
        <span>
          <strong>Activer l’import et les analyses de dépôts publics</strong>
          <span style={{ display: "block", color: "var(--text-muted)", marginTop: 2 }}>
            Désactivé par défaut pour chaque organisation.
          </span>
        </span>
      </label>

      <div
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 220px), 1fr))",
          gap: 12,
        }}
      >
        <label style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 12 }}>
          Cache de références (secondes)
          <input
            type="number"
            className="cc-input"
            data-testid="public-scm-cache-ttl"
            min={60}
            max={86_400}
            step={1}
            value={cacheTtl}
            onChange={(event) => onCacheTtlChange(event.currentTarget.value)}
          />
        </label>
        <label style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 12 }}>
          Analyses publiques simultanées par organisation
          <input
            type="number"
            className="cc-input"
            data-testid="public-scm-max-active-jobs"
            min={1}
            max={4}
            step={1}
            value={maxActiveJobs}
            onChange={(event) => onMaxActiveJobsChange(event.currentTarget.value)}
          />
        </label>
      </div>

      <PublicScmTokenFields
        settings={settings}
        provider={provider}
        githubToken={githubToken}
        gitlabToken={gitlabToken}
        clearGithubToken={clearGithubToken}
        clearGitlabToken={clearGitlabToken}
        onGithubTokenChange={onGithubTokenChange}
        onGitlabTokenChange={onGitlabTokenChange}
        onClearGithubTokenChange={onClearGithubTokenChange}
        onClearGitlabTokenChange={onClearGitlabTokenChange}
      />

      {feedback && (
        <p
          role={feedback.kind === "error" ? "alert" : "status"}
          style={{
            margin: 0,
            color: feedback.kind === "error" ? "var(--st-open-fg)" : "var(--st-mitigated-fg)",
            fontSize: 12,
          }}
        >
          {feedback.message}
        </p>
      )}

      <div>
        <button
          type="submit"
          className="cc-btn cc-btn-primary"
          data-testid="save-public-scm-settings"
          disabled={!validLimits || pending}
        >
          <Save size={13} />
          {pending ? "Enregistrement…" : "Enregistrer les paramètres"}
        </button>
      </div>
    </form>
  );
}
