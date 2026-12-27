import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Plus } from "lucide-react";

import { api } from "../../api/client";
import type { AdminTabProps } from "../../extensions/registry";
import type { PublicScmProvider } from "../../types/domain";
import { effectiveOrgRole, roleSatisfies } from "../../types/domain";
import { PublicRepositoryImportModal } from "./PublicRepositoryImportModal";
import { PublicScmQuotaCard } from "./PublicScmQuotaCard";
import { PublicScmSettingsPanel } from "./PublicScmSettingsPanel";

const PROVIDER_LABELS: Record<PublicScmProvider, string> = {
  github: "GitHub",
  gitlab: "GitLab",
};

export function PublicScmProviderPanel({
  me,
  organization,
  provider,
}: Pick<AdminTabProps, "me" | "organization"> & { provider: PublicScmProvider }) {
  const orgRole = effectiveOrgRole(me, organization.id);
  const canImport = roleSatisfies(orgRole, "security_lead");
  const isAdmin = roleSatisfies(orgRole, "admin");
  const [importOpen, setImportOpen] = useState(false);
  const [importNotice, setImportNotice] = useState<string | null>(null);

  const settingsQuery = useQuery({
    queryKey: ["public-scm-settings", organization.slug],
    queryFn: () => api.getPublicScmSettings(organization.slug),
    enabled: canImport,
    retry: false,
    refetchInterval: 30_000,
  });
  const projectsQuery = useQuery({
    queryKey: ["projects", organization.slug],
    queryFn: () => api.listProjects(organization.slug),
    enabled: canImport,
  });

  if (!canImport) return null;

  const providerName = PROVIDER_LABELS[provider];

  return (
    <div
      style={{ display: "flex", flexDirection: "column", gap: 18 }}
      data-testid={`public-scm-provider-${provider}`}
    >
      <PublicScmQuotaCard
        provider={provider}
        settings={settingsQuery.data}
        isLoading={settingsQuery.isPending}
        isError={settingsQuery.isError}
      />
      {isAdmin && (
        <PublicScmSettingsPanel
          organization={organization}
          provider={provider}
          settings={settingsQuery.data}
          isLoading={settingsQuery.isPending}
          isError={settingsQuery.isError}
        />
      )}
      <section className="cc-card" data-testid={`public-scm-import-section-${provider}`}>
        <div
          style={{
            display: "flex",
            alignItems: "flex-start",
            justifyContent: "space-between",
            gap: 12,
            flexWrap: "wrap",
          }}
        >
          <div>
            <h2 style={{ margin: 0, fontSize: 14, color: "var(--text-strong)" }}>
              Ajouter un dépôt public {providerName}
            </h2>
            <p style={{ margin: "5px 0 0", color: "var(--text-muted)", fontSize: 12 }}>
              Vérifiez un dépôt public sur {providerName}.com, puis créez son projet Ephor.
            </p>
          </div>
          <button
            type="button"
            className="cc-btn cc-btn-primary"
            data-testid={`open-public-repository-import-${provider}`}
            onClick={() => {
              setImportNotice(null);
              setImportOpen(true);
            }}
          >
            <Plus size={13} /> Importer un dépôt public
          </button>
        </div>
        {importNotice && (
          <p role="status" style={{ margin: "10px 0 0", color: "var(--st-mitigated-fg)", fontSize: 12 }}>
            {importNotice}
          </p>
        )}
      </section>
      {importOpen && (
        <PublicRepositoryImportModal
          organization={organization}
          provider={provider}
          existingProjectSlugs={projectsQuery.data?.map((project) => project.slug) ?? null}
          projectsLoading={projectsQuery.isPending}
          projectsError={projectsQuery.isError}
          onClose={() => setImportOpen(false)}
          onImported={(message) => {
            setImportNotice(message);
            setImportOpen(false);
          }}
        />
      )}
    </div>
  );
}
