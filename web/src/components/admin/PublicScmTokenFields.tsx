import type { PublicScmProvider, PublicScmSettingsResponse } from "../../types/domain";

export function PublicScmTokenFields({
  settings,
  provider,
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
  provider: PublicScmProvider;
  githubToken: string;
  gitlabToken: string;
  clearGithubToken: boolean;
  clearGitlabToken: boolean;
  onGithubTokenChange: (value: string) => void;
  onGitlabTokenChange: (value: string) => void;
  onClearGithubTokenChange: (clear: boolean) => void;
  onClearGitlabTokenChange: (clear: boolean) => void;
}) {
  const isGithub = provider === "github";
  const providerName = isGithub ? "GitHub" : "GitLab";
  const token = isGithub ? githubToken : gitlabToken;
  const hasToken = isGithub ? settings.has_github_token : settings.has_gitlab_token;
  const clearToken = isGithub ? clearGithubToken : clearGitlabToken;
  const onTokenChange = isGithub ? onGithubTokenChange : onGitlabTokenChange;
  const onClearTokenChange = isGithub ? onClearGithubTokenChange : onClearGitlabTokenChange;

  return (
    <div
      style={{
        display: "grid",
        gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 260px), 1fr))",
        gap: 12,
      }}
    >
      <div style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 12 }}>
        <label htmlFor={`public-scm-${provider}-token`}>Token {providerName} facultatif</label>
        <input
          type="password"
          className="cc-input font-mono"
          id={`public-scm-${provider}-token`}
          data-testid={`public-scm-${provider}-token`}
          autoComplete="new-password"
          value={token}
          disabled={clearToken}
          placeholder={
            hasToken ? "Token configuré — vide pour conserver" : "Token de lecture API"
          }
          onChange={(event) => onTokenChange(event.currentTarget.value)}
        />
        {hasToken && (
          <span style={{ color: "var(--text-muted)" }}>Un token {providerName} est configuré.</span>
        )}
        <label style={{ display: "flex", alignItems: "center", gap: 6 }}>
          <input
            type="checkbox"
            data-testid={`public-scm-clear-${provider}-token`}
            checked={clearToken}
            onChange={(event) => onClearTokenChange(event.currentTarget.checked)}
            disabled={!hasToken}
          />
          Supprimer le token {providerName}
        </label>
      </div>
    </div>
  );
}
