import type { RefObject } from "react";
import { GitBranch, RefreshCw, Search } from "lucide-react";

import type { PublicScmProbeResponse, PublicScmProvider } from "../../types/domain";

export function publicRepositoryName(fullName: string): string {
  return fullName.slice(fullName.lastIndexOf("/") + 1);
}

export function PublicRepositoryProbePanel({
  enabled,
  provider,
  url,
  pending,
  probing,
  probe,
  projectName,
  projectSlug,
  subpath,
  urlInputRef,
  onUrlChange,
  onProbe,
  onProjectNameChange,
  onProjectSlugChange,
  onSubpathChange,
}: {
  enabled: boolean;
  provider: PublicScmProvider;
  url: string;
  pending: boolean;
  probing: boolean;
  probe: PublicScmProbeResponse | undefined;
  projectName: string;
  projectSlug: string;
  subpath: string;
  urlInputRef: RefObject<HTMLInputElement | null>;
  onUrlChange: (value: string) => void;
  onProbe: (forceRefresh: boolean) => void;
  onProjectNameChange: (value: string) => void;
  onProjectSlugChange: (value: string) => void;
  onSubpathChange: (value: string) => void;
}) {
  const providerName = provider === "github" ? "GitHub.com" : "GitLab.com";

  return (
    <>
      {!enabled && (
        <p role="status" className="cc-wizard-feedback">
          L’import de dépôts publics est désactivé pour cette organisation. Un Admin peut
          l’activer dans les paramètres de l’intégration SCM.
        </p>
      )}

      <form
        onSubmit={(event) => {
          event.preventDefault();
          onProbe(Boolean(probe));
        }}
        style={{ display: "flex", flexDirection: "column", gap: 10 }}
      >
        <label htmlFor="public-repository-url" style={{ fontSize: 12 }}>
          URL {providerName}
        </label>
        <input
          ref={urlInputRef}
          id="public-repository-url"
          type="url"
          className="cc-input font-mono"
          data-testid="public-repository-url"
          placeholder={
            provider === "github"
              ? "https://github.com/owner/repository"
              : "https://gitlab.com/group/project"
          }
          value={url}
          onChange={(event) => onUrlChange(event.currentTarget.value)}
          disabled={pending}
          required
        />
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <button
            type="submit"
            className="cc-btn"
            data-testid="public-repository-probe"
            disabled={!enabled || !url.trim() || pending}
          >
            {probe?.is_stale ? <RefreshCw size={12} /> : <Search size={12} />}
            {probing
              ? "Vérification…"
              : probe?.is_stale
                ? "Réessayer sans cache"
                : "Vérifier le dépôt"}
          </button>
        </div>
      </form>

      {probe && (
        <section
          className="cc-card"
          data-testid="public-repository-probe-result"
          aria-label="Résultat de la vérification du dépôt"
          style={{ display: "flex", flexDirection: "column", gap: 10 }}
        >
          <div style={{ display: "flex", alignItems: "flex-start", gap: 8 }}>
            <GitBranch size={14} aria-hidden="true" />
            <div>
              <strong style={{ color: "var(--text-strong)" }}>{probe.repo_full_name}</strong>
              <div className="font-mono" style={{ color: "var(--text-muted)", fontSize: 11 }}>
                ID immuable : {probe.external_repo_id}
              </div>
            </div>
          </div>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
            <span className="cc-chip">
              {probe.provider === "github" ? "GitHub.com" : "GitLab.com"}
            </span>
            {probe.default_branch && (
              <span className="cc-chip">Branche par défaut : {probe.default_branch}</span>
            )}
            <span className="cc-chip">
              {probe.references.filter((reference) => reference.kind === "branch").length} branche(s)
              {" · "}
              {probe.references.filter((reference) => reference.kind === "tag").length} tag(s)
            </span>
            <span className="cc-chip">Source : {probe.source_mode}</span>
            <span className="cc-chip">
              {probe.is_stale
                ? "Inventaire obsolète"
                : probe.is_cached
                  ? "Inventaire en cache"
                  : "Identité vérifiée"}
            </span>
          </div>
          {probe.is_stale && (
            <p role="alert" style={{ margin: 0, color: "var(--st-open-fg)", fontSize: 12 }}>
              Le fournisseur ne répond pas. Les données en cache sont visibles, mais un import
              exige une vérification fraîche.
            </p>
          )}
          <label style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 12 }}>
            Nom du projet
            <input
              type="text"
              className="cc-input"
              data-testid="public-repository-project-name"
              maxLength={128}
              value={projectName}
              onChange={(event) => onProjectNameChange(event.currentTarget.value)}
              disabled={pending}
              placeholder={publicRepositoryName(probe.repo_full_name)}
            />
          </label>
          <label style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 12 }}>
            Slug du projet
            <input
              type="text"
              className="cc-input font-mono"
              data-testid="public-repository-project-slug"
              maxLength={64}
              value={projectSlug}
              onChange={(event) => onProjectSlugChange(event.currentTarget.value)}
              disabled={pending}
              placeholder="Généré automatiquement"
            />
          </label>
          <label style={{ display: "flex", flexDirection: "column", gap: 5, fontSize: 12 }}>
            Sous-répertoire (facultatif)
            <input
              type="text"
              className="cc-input font-mono"
              data-testid="public-repository-subpath"
              value={subpath}
              onChange={(event) => onSubpathChange(event.currentTarget.value)}
              disabled={pending}
              placeholder="services/api"
            />
          </label>
        </section>
      )}
    </>
  );
}
