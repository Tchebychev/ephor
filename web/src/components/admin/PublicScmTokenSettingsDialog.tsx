import type { Organization, PublicScmProvider } from "../../types/domain";
import { AdminModal } from "./AdminModal";
import { PublicScmSettingsPanel } from "./PublicScmSettingsPanel";
import { usePublicScmSettings } from "./usePublicScmSettings";

const PROVIDER_LABELS: Record<PublicScmProvider, string> = {
  github: "GitHub",
  gitlab: "GitLab",
};

export function PublicScmTokenSettingsDialog({
  organization,
  provider,
  open,
  onClose,
}: {
  organization: Organization;
  provider: PublicScmProvider;
  open: boolean;
  onClose: () => void;
}) {
  const settingsQuery = usePublicScmSettings(organization.slug, open);
  const providerName = PROVIDER_LABELS[provider];

  return (
    <AdminModal
      open={open}
      title={`Token de lecture ${providerName}`}
      description="Facultatif. Utilisé uniquement pour lire les métadonnées de l’API ; les clones Git restent anonymes."
      onClose={onClose}
      testId={`public-scm-token-settings-dialog-${provider}`}
    >
      <PublicScmSettingsPanel
        organization={organization}
        provider={provider}
        settings={settingsQuery.data}
        isLoading={settingsQuery.isPending}
        isError={settingsQuery.isError}
      />
    </AdminModal>
  );
}
