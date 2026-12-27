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
  const tokenGuidanceId = `public-scm-${provider}-token-guidance`;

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
          aria-describedby={tokenGuidanceId}
          value={token}
          disabled={clearToken}
          placeholder={
            hasToken ? "Token configuré — vide pour conserver" : "Token de lecture API"
          }
          onChange={(event) => onTokenChange(event.currentTarget.value)}
        />
        <p
          id={tokenGuidanceId}
          data-testid={tokenGuidanceId}
          style={{ margin: 0, color: "var(--text-muted)", fontSize: 11 }}
        >
          {isGithub ? (
            <>
              Aucun scope requis pour les dépôts publics. Pour un PAT classique, laissez les scopes
              décochés; un PAT à granularité fine inclut l’accès public en lecture seule. Évitez{" "}
              <code>repo</code> et <code>public_repo</code>.
            </>
          ) : (
            <>
              Pour un PAT personnel, le scope <code>read_user</code> sert à vérifier l’identité du
              token. Les métadonnées des projets publics sont accessibles sans <code>read_api</code>;
              les clones Git restent anonymes, sans <code>read_repository</code>.
            </>
          )}
        </p>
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
