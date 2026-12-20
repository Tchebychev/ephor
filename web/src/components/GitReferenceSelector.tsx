import { gitReferenceLabel, type ScannedGitReference } from "../types/domain";

export const ALL_GIT_REFERENCES = "all";

export function GitReferenceSelector({
  references,
  value,
  onChange,
  hasMore,
  isLoadingMore,
  onLoadMore,
}: {
  references: ScannedGitReference[];
  value: string;
  onChange: (value: string) => void;
  hasMore: boolean;
  isLoadingMore: boolean;
  onLoadMore: () => void;
}) {
  const groups = [
    { kind: "branch", label: "Branches" },
    { kind: "tag", label: "Tags" },
  ];

  return (
    <div className="cc-ref-selector">
      <label htmlFor="project-git-ref">Référence Git</label>
      <select
        id="project-git-ref"
        className="cc-input"
        value={value}
        onChange={(event) => onChange(event.target.value)}
        title={value !== ALL_GIT_REFERENCES ? gitReferenceLabel(value) : undefined}
      >
        <option value={ALL_GIT_REFERENCES}>Toutes les références</option>
        {value !== ALL_GIT_REFERENCES && !references.some((ref) => ref.git_ref === value) && (
          <option value={value}>{gitReferenceLabel(value)}</option>
        )}
        {groups.map(({ kind, label }) => {
          const items = references.filter((ref) => ref.kind === kind);
          return items.length > 0 ? (
            <optgroup key={kind} label={label}>
              {items.map((ref) => (
                <option key={ref.git_ref} value={ref.git_ref}>
                  {gitReferenceLabel(ref.git_ref)}
                </option>
              ))}
            </optgroup>
          ) : null;
        })}
      </select>
      {hasMore && (
        <button type="button" className="cc-btn" onClick={onLoadMore} disabled={isLoadingMore}>
          {isLoadingMore ? "Chargement…" : "Charger plus de références"}
        </button>
      )}
    </div>
  );
}
