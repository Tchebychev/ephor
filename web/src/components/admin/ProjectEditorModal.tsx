import { useEffect, useState, type FormEvent } from "react";
import { useMutation } from "@tanstack/react-query";

import { api, ApiClientError } from "../../api/client";
import type {
  Organization,
  ProjectResponse,
  QualityGateSeverity,
  SecurityGateResponse,
} from "../../types/domain";
import { AdminModal } from "./AdminModal";
import { ProjectTagEditor } from "./ProjectTagEditor";

const SEVERITIES: QualityGateSeverity[] = ["info", "low", "medium", "high", "critical"];
const LEGACY_GATE_OPTION = "__legacy_threshold__";

interface ProjectDraft {
  slug: string;
  name: string;
  defaultBranch: string;
  subpath: string;
  securityGateId: string;
  tags: Record<string, string>;
}

function draftFromProject(project: ProjectResponse | null): ProjectDraft {
  return {
    slug: project?.slug ?? "",
    name: project?.name ?? "",
    defaultBranch: project?.default_branch ?? "main",
    subpath: project?.subpath ?? "",
    securityGateId:
      project?.security_gate_id ??
      (project?.quality_gate_min_severity ? LEGACY_GATE_OPTION : ""),
    tags: project?.tags ?? {},
  };
}

function isQualityGateSeverity(value: string): value is QualityGateSeverity {
  return SEVERITIES.some((severity) => severity === value);
}

export function ProjectEditorModal({
  open,
  organization,
  project,
  securityGates,
  canManageSecurityGates,
  availableTagKeys,
  onClose,
  onSaved,
}: {
  open: boolean;
  organization: Organization;
  project: ProjectResponse | null;
  securityGates: SecurityGateResponse[];
  canManageSecurityGates: boolean;
  availableTagKeys: string[];
  onClose: () => void;
  onSaved: () => void;
}) {
  const [draft, setDraft] = useState<ProjectDraft>(() => draftFromProject(project));
  const [formError, setFormError] = useState<string | null>(null);

  const defaultSecurityGate = securityGates.find(
    (gate) => gate.id === organization.default_security_gate_id,
  );
  const defaultSecurityGateName =
    defaultSecurityGate?.name ?? `Default (${organization.quality_gate_min_severity.toUpperCase()})`;
  const defaultSecurityGateLabel = defaultSecurityGateName.startsWith("Default (")
    ? defaultSecurityGateName
    : `Default (${defaultSecurityGateName})`;
  const effectiveSecurityGateLabel =
    project?.effective_security_gate_name ||
    (project?.quality_gate_min_severity
      ? `Legacy override (${project.quality_gate_min_severity.toUpperCase()})`
      : defaultSecurityGateLabel);

  useEffect(() => {
    if (!open) return;
    setDraft(draftFromProject(project));
    setFormError(null);
  }, [open, project]);

  const saveMutation = useMutation({
    mutationFn: () => {
      if (project) {
        const legacySeverity = project.quality_gate_min_severity;
        const securityGateFields = canManageSecurityGates
          ? draft.securityGateId === LEGACY_GATE_OPTION &&
            legacySeverity &&
            isQualityGateSeverity(legacySeverity)
            ? { quality_gate_min_severity: legacySeverity }
            : { security_gate_id: draft.securityGateId || null }
          : {};
        return api.updateProject(organization.slug, project.slug, {
          name: draft.name.trim(),
          default_branch: draft.defaultBranch.trim() || "main",
          subpath: draft.subpath.trim() || null,
          ...securityGateFields,
          tags: draft.tags,
        });
      }

      return api.createProject(organization.slug, {
        slug: draft.slug.trim(),
        name: draft.name.trim(),
        default_branch: draft.defaultBranch.trim() || "main",
        subpath: draft.subpath.trim() || null,
        ...(canManageSecurityGates
          ? {
              security_gate_id:
                draft.securityGateId === LEGACY_GATE_OPTION ? null : draft.securityGateId || null,
            }
          : {}),
        tags: draft.tags,
      });
    },
    onSuccess: () => {
      onSaved();
      onClose();
    },
    onError: (error) => {
      setFormError(
        error instanceof ApiClientError || error instanceof Error
          ? error.message
          : "Impossible d’enregistrer le projet.",
      );
    },
  });

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setFormError(null);
    saveMutation.mutate();
  }

  return (
    <AdminModal
      open={open}
      title={project ? `Modifier le projet ${project.name}` : "Créer un projet"}
      description="Configurer les métadonnées, la Security Gate et les tags du projet."
      onClose={onClose}
      busy={saveMutation.isPending}
      testId="project-editor-modal"
    >
      <form className="cc-project-editor-form" onSubmit={submit}>
        <div className="cc-project-editor-fields">
          <label className="cc-wizard-field">
            <span>Slug du projet</span>
            <input
              className="cc-input font-mono"
              data-testid="project-slug-input"
              value={draft.slug}
              onChange={(event) => setDraft({ ...draft, slug: event.target.value })}
              disabled={Boolean(project)}
              required={!project}
            />
          </label>
          <label className="cc-wizard-field">
            <span>Nom du projet</span>
            <input
              className="cc-input"
              data-testid="project-name-input"
              value={draft.name}
              onChange={(event) => setDraft({ ...draft, name: event.target.value })}
              required
            />
          </label>
          <label className="cc-wizard-field">
            <span>Branche par défaut</span>
            <input
              className="cc-input font-mono"
              data-testid="project-default-branch-input"
              value={draft.defaultBranch}
              onChange={(event) => setDraft({ ...draft, defaultBranch: event.target.value })}
              required
            />
          </label>
          <label className="cc-wizard-field">
            <span>Subpath (facultatif)</span>
            <input
              className="cc-input font-mono"
              data-testid="project-subpath-input"
              value={draft.subpath}
              onChange={(event) => setDraft({ ...draft, subpath: event.target.value })}
            />
          </label>
          <label className="cc-wizard-field">
            <span>Security Gate</span>
            {canManageSecurityGates ? (
              <select
                className="cc-input"
                data-testid="project-security-gate-select"
                value={draft.securityGateId}
                onChange={(event) => setDraft({ ...draft, securityGateId: event.target.value })}
              >
                <option value="">{defaultSecurityGateLabel}</option>
                {project?.quality_gate_min_severity &&
                  draft.securityGateId === LEGACY_GATE_OPTION && (
                    <option value={LEGACY_GATE_OPTION}>
                      Legacy override ({project.quality_gate_min_severity.toUpperCase()})
                    </option>
                  )}
                {securityGates.map((gate) => (
                  <option key={gate.id} value={gate.id}>
                    {gate.name}
                  </option>
                ))}
              </select>
            ) : (
              <input
                className="cc-input"
                value={effectiveSecurityGateLabel}
                disabled
              />
            )}
          </label>
          {!canManageSecurityGates && (
            <p style={{ margin: "-4px 0 0", fontSize: 11, color: "var(--text-muted)" }}>
              Seul un Admin de l’organisation peut changer la Security Gate.
            </p>
          )}
        </div>

        <ProjectTagEditor
          tags={draft.tags}
          availableKeys={availableTagKeys}
          onChange={(tags) => setDraft({ ...draft, tags })}
        />

        {formError && (
          <p className="cc-wizard-feedback" role="alert" data-testid="project-editor-error">
            {formError}
          </p>
        )}
        <div className="cc-dialog-actions">
          <button type="button" className="cc-btn" onClick={onClose} disabled={saveMutation.isPending}>
            Annuler
          </button>
          <button
            type="submit"
            className="cc-btn cc-btn-primary"
            data-testid={project ? "save-project-btn" : "create-project-btn"}
            disabled={saveMutation.isPending}
          >
            {saveMutation.isPending ? "Enregistrement…" : project ? "Enregistrer" : "Créer le projet"}
          </button>
        </div>
      </form>
    </AdminModal>
  );
}
