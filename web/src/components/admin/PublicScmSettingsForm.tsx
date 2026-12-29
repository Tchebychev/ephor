import type { FormEvent } from "react";
import { Save } from "lucide-react";

import type { PublicScmProvider, PublicScmSettingsResponse } from "../../types/domain";
import { PublicScmTokenFields } from "./PublicScmTokenFields";

type SettingsFeedback = { kind: "ok" | "error"; message: string } | null;

export function PublicScmSettingsForm({
  settings,
  provider,
  githubToken,
  gitlabToken,
  clearGithubToken,
  clearGitlabToken,
  feedback,
  pending,
  onGithubTokenChange,
  onGitlabTokenChange,
  onClearGithubTokenChange,
  onClearGitlabTokenChange,
  onSubmit,
}: {
  settings: PublicScmSettingsResponse;
  provider: PublicScmProvider;
  githubToken: string;
  gitlabToken: string;
  clearGithubToken: boolean;
  clearGitlabToken: boolean;
  feedback: SettingsFeedback;
  pending: boolean;
  onGithubTokenChange: (value: string) => void;
  onGitlabTokenChange: (value: string) => void;
  onClearGithubTokenChange: (clear: boolean) => void;
  onClearGitlabTokenChange: (clear: boolean) => void;
  onSubmit: (event: FormEvent<HTMLFormElement>) => void;
}) {
  const hasChanges = Boolean(
    githubToken.trim() || gitlabToken.trim() || clearGithubToken || clearGitlabToken,
  );

  return (
    <form
      onSubmit={onSubmit}
      style={{ display: "flex", flexDirection: "column", gap: 12 }}
    >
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
          disabled={!hasChanges || pending}
        >
          <Save size={13} />
          {pending ? "Enregistrement…" : "Enregistrer le token"}
        </button>
      </div>
    </form>
  );
}
