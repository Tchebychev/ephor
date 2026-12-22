import { gitReferenceLabel, type ScannedGitReference } from "../types/domain";

export const ALL_GIT_REFERENCES = "all";

export function GitReferenceSelector({
  references,
  value,
  onChange,
  hasMore,
  isLoadingMore,
  onLoadMore,
  availableBranches = [],
  defaultBranch,
}: {
  references: ScannedGitReference[];
  value: string;
  onChange: (value: string) => void;
  hasMore: boolean;
  isLoadingMore: boolean;
  onLoadMore: () => void;
  availableBranches?: string[];
  defaultBranch?: string | null;
}) {
  const branchNames = [
    ...new Set([
      ...(defaultBranch ? [defaultBranch] : []),
      ...availableBranches,
      ...references.filter((ref) => ref.kind === "branch").map((ref) => ref.name),
    ]),
  ].sort((a, b) => {
    if (a === defaultBranch) return -1;
    if (b === defaultBranch) return 1;
    return a.localeCompare(b);
  });
  const availableRefs = new Set([
    ...branchNames.map((name) => `refs/heads/${name}`),
    ...references.map((ref) => ref.git_ref),
  ]);
  const groups = [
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
        {value !== ALL_GIT_REFERENCES && !availableRefs.has(value) && (
          <option value={value}>{gitReferenceLabel(value)}</option>
        )}
        {branchNames.length > 0 && (
          <optgroup label="Branches">
            {branchNames.map((name) => (
              <option key={name} value={`refs/heads/${name}`}>
                {gitReferenceLabel(`refs/heads/${name}`)}
              </option>
            ))}
          </optgroup>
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
