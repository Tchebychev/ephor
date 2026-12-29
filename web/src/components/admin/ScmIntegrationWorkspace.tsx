import type { ReactNode } from "react";
import {
  ArrowUpRight,
  Copy,
  FolderSearch,
  Globe2,
  KeyRound,
  Pencil,
  Plus,
  Settings,
  ShieldCheck,
  Trash2,
} from "lucide-react";

import type { PublicScmProvider } from "../../types/domain";
import { ephorProjectHref } from "./scmRepositoryLinks";
import "./ScmIntegrationWorkspace.css";

export type ScmWorkspaceStatusTone = "good" | "warning" | "error" | "muted" | "unknown";

export interface ScmWorkspaceConnection {
  id: string;
  name: string;
  kind: string;
  hostUrl: string;
  linkedProjectsCount: number;
  statusLabel: string;
  statusTone: ScmWorkspaceStatusTone;
  statusContent?: ReactNode;
  serverScanEnabled: boolean;
  hasWebhookSecret: boolean;
  hasCustomCa: boolean;
  hasPinnedJwks: boolean;
  autoProvisionEnabled: boolean;
  webhookCopied?: boolean;
  details: Array<{ label: string; value: string }>;
  onBrowseProjects: () => void;
  onCopyWebhook?: () => void;
  onEdit?: () => void;
  onDelete?: () => void;
}

export interface ScmWorkspaceProject {
  projectId: string;
  projectName: string;
  projectSlug: string;
  defaultBranch: string;
  repositoryFullName: string;
  repositoryUrl: string | null;
  openAlertsCount: number | null;
  mrNoteEnabled?: boolean | null;
  effectiveMrNoteEnabled?: boolean;
  mrNoteDefault?: boolean;
  onChangeMrNote?: (value: boolean | null) => void;
}

export function ScmIntegrationWorkspace({
  provider,
  providerName,
  publicHost,
  privateSubtitle,
  organizationSlug,
  isAdmin,
  canViewPublicScm,
  activePane,
  onChangePane,
  integrations,
  integrationsLoading,
  integrationsError,
  selectedIntegrationId,
  onSelectIntegration,
  onCreateIntegration,
  onImportPublicRepository,
  onOpenTokenSettings,
  linkedProjects,
  linkedProjectsLoading,
  linkedProjectsError,
  publicContent,
  publicProjects,
  publicProjectsLoading,
  publicProjectsError,
}: {
  provider: PublicScmProvider;
  providerName: string;
  publicHost: string;
  privateSubtitle: string;
  organizationSlug: string;
  isAdmin: boolean;
  canViewPublicScm: boolean;
  activePane: "private" | "public";
  onChangePane: (pane: "private" | "public") => void;
  integrations: ScmWorkspaceConnection[];
  integrationsLoading: boolean;
  integrationsError: boolean;
  selectedIntegrationId: string | null;
  onSelectIntegration: (id: string) => void;
  onCreateIntegration?: () => void;
  onImportPublicRepository?: () => void;
  onOpenTokenSettings: () => void;
  linkedProjects: ScmWorkspaceProject[];
  linkedProjectsLoading: boolean;
  linkedProjectsError: boolean;
  publicContent: ReactNode;
  publicProjects: ScmWorkspaceProject[];
  publicProjectsLoading: boolean;
  publicProjectsError: boolean;
}) {
  const selectedConnection =
    integrations.find((integration) => integration.id === selectedIntegrationId) ??
    integrations[0] ??
    null;

  return (
    <div
      className="scm-workspace"
      data-testid={`scm-integration-workspace-${provider}`}
    >
      <aside className="scm-workspace__rail" aria-label={`${providerName} sources`}>
        <section
          className="scm-workspace__rail-group"
          data-testid={provider === "github" ? "gh-installations-list" : "gitlab-connections-list"}
          aria-labelledby={`scm-workspace-private-${provider}`}
        >
          <div
            className="scm-workspace__rail-heading"
            data-testid={provider === "github" ? "github-section-header" : "gitlab-section-header"}
          >
            <h2 id={`scm-workspace-private-${provider}`}>
              Intégrations privées ({integrations.length})
            </h2>
            {isAdmin && onCreateIntegration && (
              <button
                type="button"
                className="scm-workspace__add"
                data-testid={`open-${provider}-editor`}
                onClick={onCreateIntegration}
                aria-label={`Ajouter une intégration ${providerName}`}
                title={`Ajouter une intégration ${providerName}`}
              >
                <Plus size={13} aria-hidden="true" />
              </button>
            )}
          </div>

          {integrationsLoading && (
            <p className="scm-workspace__rail-message" role="status">
              Chargement des intégrations…
            </p>
          )}
          {integrationsError && (
            <p className="scm-workspace__rail-message scm-workspace__rail-message--error" role="alert">
              Impossible de charger les intégrations {providerName}.
            </p>
          )}
          {!integrationsLoading && !integrationsError && integrations.length === 0 && (
            <div className="scm-workspace__rail-empty">
              <KeyRound size={14} aria-hidden="true" />
              <span>Aucune intégration configurée</span>
            </div>
          )}
          {integrations.map((integration) => {
            const selected =
              activePane === "private" && integration.id === selectedConnection?.id;
            return (
              <button
                key={integration.id}
                type="button"
                className={`scm-workspace__rail-item${selected ? " is-active" : ""}`}
                data-testid={
                  provider === "github"
                    ? `gh-inst-select-${integration.id}`
                    : `gitlab-conn-select-${integration.id}`
                }
                aria-current={selected ? "true" : undefined}
                onClick={() => {
                  onSelectIntegration(integration.id);
                  onChangePane("private");
                }}
              >
                <span className={`scm-workspace__status-dot scm-workspace__status-dot--${integration.statusTone}`} />
                <span className="scm-workspace__rail-item-copy">
                  <strong>{integration.name}</strong>
                  <small>
                    {integration.linkedProjectsCount} projet(s) · {integration.statusLabel}
                  </small>
                </span>
              </button>
            );
          })}
        </section>

        {canViewPublicScm && (
          <section
            className="scm-workspace__rail-group scm-workspace__rail-group--public"
            aria-labelledby={`scm-workspace-public-${provider}`}
          >
            <div className="scm-workspace__rail-heading">
              <h2 id={`scm-workspace-public-${provider}`}>Accès public</h2>
              {isAdmin && (
                <button
                  type="button"
                  className="scm-workspace__add"
                  data-testid={`scm-token-settings-${provider}`}
                  onClick={onOpenTokenSettings}
                  aria-label={`Paramètres du token de lecture ${providerName}`}
                  title={`Paramètres du token de lecture ${providerName}`}
                >
                  <Settings size={13} aria-hidden="true" />
                </button>
              )}
            </div>
            <button
              type="button"
              className={`scm-workspace__rail-item${activePane === "public" ? " is-active" : ""}`}
              data-testid={`scm-workspace-public-${provider}`}
              aria-current={activePane === "public" ? "true" : undefined}
              onClick={() => onChangePane("public")}
            >
              <Globe2 size={14} aria-hidden="true" />
              <span className="scm-workspace__rail-item-copy">
                <strong>Dépôt public · {publicHost}</strong>
                <small>Clone Git anonyme</small>
              </span>
            </button>
          </section>
        )}
      </aside>

      <div className="scm-workspace__content">
        {activePane === "public" && canViewPublicScm ? (
          <div className="scm-workspace__public-content">
            {publicContent}
            <section
              className="scm-workspace__projects-section"
              aria-labelledby={`scm-public-projects-heading-${provider}`}
            >
              <div className="scm-workspace__section-heading">
                <h2 id={`scm-public-projects-heading-${provider}`}>
                  Dépôts publics importés
                </h2>
                <span>{publicProjects.length}</span>
                {onImportPublicRepository && (
                  <button
                    type="button"
                    className="cc-btn cc-btn-primary scm-workspace__public-import"
                    data-testid={`open-public-repository-import-${provider}`}
                    aria-label={`Importer un dépôt public ${providerName}`}
                    title={`Importer un dépôt public ${providerName}`}
                    onClick={onImportPublicRepository}
                  >
                    <Plus size={14} aria-hidden="true" />
                  </button>
                )}
              </div>
              {publicProjectsLoading ? (
                <p role="status" className="scm-workspace__message">
                  Chargement des projets…
                </p>
              ) : publicProjectsError ? (
                <p role="alert" className="scm-workspace__message scm-workspace__message--error">
                  Impossible de charger les projets publics.
                </p>
              ) : publicProjects.length === 0 ? (
                <p className="scm-workspace__message">
                  Aucun dépôt public {providerName} importé dans cette organisation.
                </p>
              ) : (
                <ProjectLinksTable organizationSlug={organizationSlug} projects={publicProjects} />
              )}
            </section>
          </div>
        ) : selectedConnection ? (
          <IntegrationDetail
            provider={provider}
            organizationSlug={organizationSlug}
            integration={selectedConnection}
            linkedProjects={linkedProjects}
            linkedProjectsLoading={linkedProjectsLoading}
            linkedProjectsError={linkedProjectsError}
          />
        ) : (
          <div className="scm-workspace__empty">
            <KeyRound size={22} aria-hidden="true" />
            <h2>Configurer une intégration privée</h2>
            <p>
              Connectez {privateSubtitle} pour parcourir les dépôts privés, publier les statuts CI
              et gérer les projets liés.
            </p>
            {isAdmin && onCreateIntegration && (
              <button type="button" className="cc-btn cc-btn-primary" onClick={onCreateIntegration}>
                <Plus size={13} aria-hidden="true" /> Configurer {providerName}
              </button>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

function IntegrationDetail({
  provider,
  organizationSlug,
  integration,
  linkedProjects,
  linkedProjectsLoading,
  linkedProjectsError,
}: {
  provider: PublicScmProvider;
  organizationSlug: string;
  integration: ScmWorkspaceConnection;
  linkedProjects: ScmWorkspaceProject[];
  linkedProjectsLoading: boolean;
  linkedProjectsError: boolean;
}) {
  return (
    <article
      className="scm-workspace__detail"
      data-testid={provider === "github" ? `gh-inst-${integration.id}` : `gitlab-conn-${integration.id}`}
    >
      <header className="scm-workspace__detail-header">
        <div className="scm-workspace__detail-title">
          <span className="scm-workspace__eyebrow">{integration.kind}</span>
          <div className="scm-workspace__title-line">
            <h2>{integration.name}</h2>
            {integration.statusContent ?? (
              <span
                className={`scm-workspace__status scm-workspace__status--${integration.statusTone}`}
                data-testid={provider === "gitlab" ? `gitlab-health-${integration.id}` : undefined}
              >
              <span className={`scm-workspace__status-dot scm-workspace__status-dot--${integration.statusTone}`} />
              {integration.statusLabel}
              </span>
            )}
          </div>
          <span className="scm-workspace__host font-mono">{integration.hostUrl}</span>
        </div>

        <div className="scm-workspace__actions">
          <button
            type="button"
            className="cc-btn cc-btn-primary"
            data-testid={
              provider === "github"
                ? `open-github-projects-${integration.id}`
                : `open-connection-projects-${integration.id}`
            }
            onClick={integration.onBrowseProjects}
          >
            <FolderSearch size={13} aria-hidden="true" /> Parcourir les projets
          </button>
          {integration.onCopyWebhook && (
            <button type="button" className="cc-btn" onClick={integration.onCopyWebhook}>
              <Copy size={12} aria-hidden="true" />
              {integration.webhookCopied ? "Copié !" : "Webhook"}
            </button>
          )}
          {integration.onEdit && (
            <button type="button" className="cc-btn" onClick={integration.onEdit}>
              <Pencil size={12} aria-hidden="true" /> Modifier
            </button>
          )}
          {integration.onDelete && (
            <button
              type="button"
              className="cc-btn cc-btn-danger"
              onClick={integration.onDelete}
              aria-label={`Supprimer ${integration.name}`}
              title={`Supprimer ${integration.name}`}
            >
              <Trash2 size={12} aria-hidden="true" />
            </button>
          )}
        </div>
      </header>

      <div className="scm-workspace__stats">
        <div className="scm-workspace__stat">
          <span>Projets liés</span>
          <strong>{integration.linkedProjectsCount}</strong>
        </div>
        <div className="scm-workspace__stat">
          <span>Analyse serveur</span>
          <strong
            data-testid={
              integration.serverScanEnabled
                ? `${provider === "github" ? "gh" : "gitlab"}-server-scan-badge-${integration.id}`
                : undefined
            }
          >
            {integration.serverScanEnabled ? "Analyse serveur active" : "Push CI uniquement"}
          </strong>
        </div>
        <div className="scm-workspace__stat">
          <span>Webhook</span>
          <strong>{integration.hasWebhookSecret ? "HMAC actif" : "Non configuré"}</strong>
        </div>
      </div>

      <div className="scm-workspace__capabilities">
        {integration.hasWebhookSecret && (
          <span className="scm-workspace__tag">
            <ShieldCheck size={11} aria-hidden="true" /> Webhook sécurisé
          </span>
        )}
        {integration.autoProvisionEnabled && <span className="scm-workspace__tag">Auto-provision OIDC</span>}
        {integration.hasCustomCa && <span className="scm-workspace__tag">CA privée</span>}
        {integration.hasPinnedJwks && <span className="scm-workspace__tag">JWKS hors-ligne</span>}
      </div>

      <dl className="scm-workspace__technical-details">
        {integration.details.map((detail) => (
          <div key={detail.label}>
            <dt>{detail.label}</dt>
            <dd className="font-mono">{detail.value}</dd>
          </div>
        ))}
      </dl>

      <section
        className="scm-workspace__projects-section"
        aria-labelledby={`scm-linked-projects-${integration.id}`}
      >
        <div className="scm-workspace__section-heading">
          <h2 id={`scm-linked-projects-${integration.id}`}>Projets liés</h2>
          <span>{linkedProjects.length}</span>
        </div>
        {linkedProjectsLoading ? (
          <p role="status" className="scm-workspace__message">Chargement des projets liés…</p>
        ) : linkedProjectsError ? (
          <p role="alert" className="scm-workspace__message scm-workspace__message--error">
            Impossible de charger les projets liés à cette intégration.
          </p>
        ) : linkedProjects.length === 0 ? (
          <p className="scm-workspace__message">Aucun projet n’est encore lié à cette intégration.</p>
        ) : (
          <ProjectLinksTable organizationSlug={organizationSlug} projects={linkedProjects} />
        )}
      </section>
    </article>
  );
}

function ProjectLinksTable({
  organizationSlug,
  projects,
}: {
  organizationSlug: string;
  projects: ScmWorkspaceProject[];
}) {
  return (
    <div className="scm-workspace__table-wrap">
      <table className="scm-workspace__table">
        <thead>
          <tr>
            <th scope="col">Projet Ephor</th>
            <th scope="col">Dépôt distant</th>
            <th scope="col">Branche</th>
            <th scope="col">Alertes ouvertes</th>
            <th scope="col">Commentaires PR / notes MR</th>
          </tr>
        </thead>
        <tbody>
          {projects.map((project) => (
            <tr key={project.projectId}>
              <td>
                <a
                  className="scm-workspace__project-link"
                  data-testid={`scm-project-internal-${project.projectSlug}`}
                  href={ephorProjectHref(organizationSlug, project.projectSlug)}
                >
                  <strong>{project.projectName}</strong>
                  <small className="font-mono">{project.projectSlug}</small>
                </a>
              </td>
              <td>
                {project.repositoryUrl ? (
                  <a
                    className="scm-workspace__remote-link font-mono"
                    data-testid={`scm-project-remote-${project.projectSlug}`}
                    href={project.repositoryUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                  >
                    {project.repositoryFullName}
                    <ArrowUpRight size={12} aria-hidden="true" />
                  </a>
                ) : (
                  <span className="scm-workspace__remote-unavailable">
                    {project.repositoryFullName}
                  </span>
                )}
              </td>
              <td className="font-mono">{project.defaultBranch}</td>
              <td>{project.openAlertsCount ?? "—"}</td>
              <td>
                {project.onChangeMrNote ? (
                  <select
                    className="cc-input scm-workspace__note-select"
                    aria-label={`Commentaire PR ou note MR pour ${project.projectSlug}`}
                    value={
                      project.mrNoteEnabled == null
                        ? "inherit"
                        : project.mrNoteEnabled
                          ? "enabled"
                          : "disabled"
                    }
                    onChange={(event) =>
                      project.onChangeMrNote?.(
                        event.currentTarget.value === "inherit"
                          ? null
                          : event.currentTarget.value === "enabled",
                      )
                    }
                  >
                    <option value="inherit">
                      Hérité ({project.mrNoteDefault ? "Activé" : "Désactivé"})
                    </option>
                    <option value="enabled">Activé</option>
                    <option value="disabled">Désactivé</option>
                  </select>
                ) : project.effectiveMrNoteEnabled === undefined ? (
                  <span className="scm-workspace__not-applicable">—</span>
                ) : (
                  <span>{project.effectiveMrNoteEnabled ? "Activée" : "Désactivée"}</span>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
