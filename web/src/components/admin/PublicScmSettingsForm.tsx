import type { FormEvent } from "react";
import { Save } from "lucide-react";

import type { PublicScmProvider, PublicScmSettingsResponse } from "../../types/domain";
import { PublicScmTokenFields } from "./PublicScmTokenFields";

type SettingsFeedback = { kind: "ok" | "error"; message: string } | null;

export function PublicScmSettingsForm({
  settings,
  provider,
  cacheTtl,
  maxActiveJobs,
  githubToken,
  gitlabToken,
  clearGithubToken,
  clearGitlabToken,
  feedback,
  pending,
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
  cacheTtl: string;
  maxActiveJobs: string;
  githubToken: string;
  gitlabToken: string;
  clearGithubToken: boolean;
  clearGitlabToken: boolean;
  feedback: SettingsFeedback;
  pending: boolean;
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
    maxActiveJobs.trim() !== "" &&
    maxActiveJobsValue >= 0 &&
    maxActiveJobsValue <= 4;

  return (
    <form
      onSubmit={onSubmit}
      style={{ display: "flex", flexDirection: "column", gap: 12, marginTop: 14 }}
    >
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
          Limite d’analyses publiques en attente ou en cours par organisation
          <input
            type="number"
            className="cc-input"
            data-testid="public-scm-max-active-jobs"
            min={0}
            max={4}
            step={1}
            value={maxActiveJobs}
            onChange={(event) => onMaxActiveJobsChange(event.currentTarget.value)}
          />
          <span style={{ color: "var(--text-muted)", fontSize: 11 }}>
            0 = illimitée; les workers limitent le nombre de scans exécutés en parallèle.
          </span>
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
