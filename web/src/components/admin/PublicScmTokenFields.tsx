import type { PublicScmSettingsResponse } from "../../types/domain";

export function PublicScmTokenFields({
  settings,
  githubToken,
  gitlabToken,
  clearGithubToken,
  clearGitlabToken,
  onGithubTokenChange,
  onGitlabTokenChange,
  onClearGithubTokenChange,
  onClearGitlabTokenChange,
}: {
  settings: PublicScmSettingsResponse;
  githubToken: string;
  gitlabToken: string;
  clearGithubToken: boolean;
  clearGitlabToken: boolean;
  onGithubTokenChange: (value: string) => void;
  onGitlabTokenChange: (value: string) => void;
  onClearGithubTokenChange: (clear: boolean) => void;
  onClearGitlabTokenChange: (clear: boolean) => void;
}) {
  return (
    <div
      style={{
        display: "grid",
        gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 260px), 1fr))",
        gap: 12,
      }}
    >
      <div style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 12 }}>
        <label htmlFor="public-scm-github-token">Token GitHub facultatif</label>
        <input
          type="password"
          className="cc-input font-mono"
          id="public-scm-github-token"
          data-testid="public-scm-github-token"
          autoComplete="new-password"
          value={githubToken}
          disabled={clearGithubToken}
          placeholder={
            settings.has_github_token ? "Token configuré — vide pour conserver" : "Token de lecture API"
          }
          onChange={(event) => onGithubTokenChange(event.currentTarget.value)}
        />
        {settings.has_github_token && (
          <span style={{ color: "var(--text-muted)" }}>Un token GitHub est configuré.</span>
        )}
        <label style={{ display: "flex", alignItems: "center", gap: 6 }}>
          <input
            type="checkbox"
            data-testid="public-scm-clear-github-token"
            checked={clearGithubToken}
            onChange={(event) => onClearGithubTokenChange(event.currentTarget.checked)}
            disabled={!settings.has_github_token}
          />
          Supprimer le token GitHub
        </label>
      </div>

      <div style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 12 }}>
        <label htmlFor="public-scm-gitlab-token">Token GitLab facultatif</label>
        <input
          type="password"
          className="cc-input font-mono"
          id="public-scm-gitlab-token"
          data-testid="public-scm-gitlab-token"
          autoComplete="new-password"
          value={gitlabToken}
          disabled={clearGitlabToken}
          placeholder={
            settings.has_gitlab_token ? "Token configuré — vide pour conserver" : "Token de lecture API"
          }
          onChange={(event) => onGitlabTokenChange(event.currentTarget.value)}
        />
        {settings.has_gitlab_token && (
          <span style={{ color: "var(--text-muted)" }}>Un token GitLab est configuré.</span>
        )}
        <label style={{ display: "flex", alignItems: "center", gap: 6 }}>
          <input
            type="checkbox"
            data-testid="public-scm-clear-gitlab-token"
            checked={clearGitlabToken}
            onChange={(event) => onClearGitlabTokenChange(event.currentTarget.checked)}
            disabled={!settings.has_gitlab_token}
          />
          Supprimer le token GitLab
        </label>
      </div>
    </div>
  );
}
