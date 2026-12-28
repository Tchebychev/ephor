export function PublicRepositoryImportActions({
  pending,
  importing,
  canImport,
  retryBlocked,
  onCancel,
  onImport,
}: {
  pending: boolean;
  importing: boolean;
  canImport: boolean;
  retryBlocked: boolean;
  onCancel: () => void;
  onImport: () => void;
}) {
  return (
    <div className="cc-dialog-actions" style={{ marginTop: 8 }}>
      <button type="button" className="cc-btn" onClick={onCancel} disabled={pending}>
        Annuler
      </button>
      <button
        type="button"
        className="cc-btn cc-btn-primary"
        data-testid="public-repository-import"
        disabled={!canImport || retryBlocked}
        onClick={onImport}
      >
        {importing ? "Import en cours…" : "Importer comme projet"}
      </button>
    </div>
  );
}
