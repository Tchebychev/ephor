import { useEffect, useState } from "react";

import type { AdminTabProps } from "../../extensions/registry";
import type { PublicScmProvider } from "../../types/domain";
import { effectiveOrgRole, roleSatisfies } from "../../types/domain";
import { PublicRepositoryImportModal } from "./PublicRepositoryImportModal";
import { PublicScmQuotaCard } from "./PublicScmQuotaCard";
import { usePublicScmSettings } from "./usePublicScmSettings";

export function PublicScmProviderPanel({
  me,
  organization,
  provider,
  importOpen,
  onCloseImport,
}: Pick<AdminTabProps, "me" | "organization"> & {
  provider: PublicScmProvider;
  importOpen: boolean;
  onCloseImport: () => void;
}) {
  const orgRole = effectiveOrgRole(me, organization.id);
  const canImport = roleSatisfies(orgRole, "security_lead");
  const [importNotice, setImportNotice] = useState<string | null>(null);

  const settingsQuery = usePublicScmSettings(organization.slug, canImport);
  useEffect(() => {
    if (importOpen) setImportNotice(null);
  }, [importOpen]);

  if (!canImport) return null;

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
      {importNotice && (
        <p role="status" style={{ margin: 0, color: "var(--st-mitigated-fg)", fontSize: 12 }}>
          {importNotice}
        </p>
      )}
      {importOpen && (
        <PublicRepositoryImportModal
          organization={organization}
          provider={provider}
          onClose={onCloseImport}
          onImported={(message) => {
            setImportNotice(message);
            onCloseImport();
          }}
        />
      )}
    </div>
  );
}
