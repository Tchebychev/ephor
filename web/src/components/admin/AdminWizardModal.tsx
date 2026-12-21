import { AdminModal } from "./AdminModal";
import { AdminWizard, type AdminWizardProps } from "./AdminWizard";

export interface AdminWizardModalProps extends AdminWizardProps {
  open: boolean;
  onClose: () => void;
  modalTestId?: string;
}

export function AdminWizardModal({
  open,
  onClose,
  modalTestId,
  ...wizardProps
}: AdminWizardModalProps) {
  return (
    <AdminModal
      open={open}
      title={wizardProps.title}
      onClose={onClose}
      busy={wizardProps.saving}
      showHeader={false}
      testId={modalTestId}
    >
      <AdminWizard {...wizardProps} onCancel={wizardProps.onCancel ?? onClose} />
    </AdminModal>
  );
}
