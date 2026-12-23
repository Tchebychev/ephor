import { useMemo, useRef, useState } from "react";
import { ChevronDown, Search } from "lucide-react";

import { gitReferenceLabel, type ScannedGitReference } from "../types/domain";

export const ALL_GIT_REFERENCES = "all";

type ReferenceKind = "branch" | "tag";

interface ReferenceChoice {
  gitRef: string;
  name: string;
  kind: ReferenceKind;
  isDefault: boolean;
}

function referenceChoices(
  references: ScannedGitReference[],
  availableBranches: string[],
  defaultBranch?: string | null,
  selectedRef?: string,
): { branches: ReferenceChoice[]; tags: ReferenceChoice[] } {
  const branches = new Map<string, ReferenceChoice>();
  const tags = new Map<string, ReferenceChoice>();

  for (const name of availableBranches) {
    const gitRef = `refs/heads/${name}`;
    branches.set(gitRef, {
      gitRef,
      name,
      kind: "branch",
      isDefault: name === defaultBranch,
    });
  }

  for (const ref of references) {
    const group = ref.kind === "tag" ? tags : branches;
    group.set(ref.git_ref, {
      gitRef: ref.git_ref,
      name: ref.name,
      kind: ref.kind,
      isDefault: ref.kind === "branch" && ref.name === defaultBranch,
    });
  }

  if (selectedRef && selectedRef !== ALL_GIT_REFERENCES) {
    const known = branches.has(selectedRef) || tags.has(selectedRef);
    if (!known) {
      const kind: ReferenceKind = selectedRef.startsWith("refs/tags/") ? "tag" : "branch";
      const prefix = kind === "tag" ? "refs/tags/" : "refs/heads/";
      const choice = {
        gitRef: selectedRef,
        name: selectedRef.startsWith(prefix) ? selectedRef.slice(prefix.length) : selectedRef,
        kind,
        isDefault: false,
      };
      (kind === "tag" ? tags : branches).set(selectedRef, choice);
    }
  }

  return {
    branches: [...branches.values()].sort((a, b) => {
      if (a.isDefault) return -1;
      if (b.isDefault) return 1;
      return a.name.localeCompare(b.name);
    }),
    tags: [...tags.values()].sort((a, b) => a.name.localeCompare(b.name)),
  };
}

function selectedReferenceLabel(value: string): string {
  return value === ALL_GIT_REFERENCES
    ? "Choisir une branche ou un tag"
    : gitReferenceLabel(value);
}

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
  const detailsRef = useRef<HTMLDetailsElement>(null);
  const summaryRef = useRef<HTMLElement>(null);
  const [search, setSearch] = useState("");
  const choices = useMemo(
    () => referenceChoices(references, availableBranches, defaultBranch, value),
    [availableBranches, defaultBranch, references, value],
  );
  const query = search.trim().toLocaleLowerCase();
  const referenceLabel = selectedReferenceLabel(value);
  const matches = (choice: ReferenceChoice) =>
    !query ||
    choice.name.toLocaleLowerCase().includes(query) ||
    gitReferenceLabel(choice.gitRef).toLocaleLowerCase().includes(query);

  function select(gitRef: string) {
    onChange(gitRef);
    setSearch("");
    if (detailsRef.current) detailsRef.current.open = false;
    summaryRef.current?.focus();
  }

  return (
    <div className="cc-git-ref-in-nav" role="group" aria-label="Référence Git">
      <details
        ref={detailsRef}
        className="cc-git-ref-search-menu"
        onKeyDown={(event) => {
          if (event.key === "Escape" && detailsRef.current?.open) {
            detailsRef.current.open = false;
            setSearch("");
            summaryRef.current?.focus();
          }
        }}
      >
        <summary ref={summaryRef} className="cc-git-ref-summary">
          <span className="cc-git-ref-summary-copy">
            <span className="cc-git-ref-label">Référence Git active</span>
            <strong title={referenceLabel}>{referenceLabel}</strong>
          </span>
          <ChevronDown size={14} aria-hidden="true" />
        </summary>
        <div className="cc-git-ref-menu">
          <label className="cc-git-ref-search-input">
            <Search size={14} aria-hidden="true" />
            <input
              type="search"
              aria-label="Rechercher une branche ou un tag"
              placeholder="Rechercher une branche ou un tag…"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
            />
          </label>
          <ReferenceGroup
            title="Branches"
            choices={choices.branches.filter(matches)}
            selected={value}
            emptyText={query ? "Aucune branche correspondante." : "Aucune branche disponible."}
            onSelect={select}
          />
          <ReferenceGroup
            title="Tags"
            choices={choices.tags.filter(matches)}
            selected={value}
            emptyText={query ? "Aucun tag correspondant." : "Aucun tag disponible."}
            onSelect={select}
          />
          {hasMore && (
            <button
              type="button"
              className="cc-btn cc-git-ref-load-more"
              onClick={onLoadMore}
              disabled={isLoadingMore}
            >
              {isLoadingMore ? "Chargement…" : "Charger plus de références"}
            </button>
          )}
        </div>
      </details>
    </div>
  );
}

function ReferenceGroup({
  title,
  choices,
  selected,
  emptyText,
  onSelect,
}: {
  title: string;
  choices: ReferenceChoice[];
  selected: string;
  emptyText: string;
  onSelect: (gitRef: string) => void;
}) {
  return (
    <div className="cc-git-ref-group" role="group" aria-label={title}>
      <h3>{title}</h3>
      {choices.length > 0 ? (
        <div className="cc-git-ref-options">
          {choices.map((choice) => (
            <button
              key={choice.gitRef}
              type="button"
              className={`cc-git-ref-option ${
                selected === choice.gitRef ? "cc-git-ref-option-active" : ""
              }`}
              aria-label={`${choice.kind === "tag" ? "Tag" : "Branche"} : ${choice.name}${
                choice.isDefault ? ", branche par défaut" : ""
              }`}
              aria-pressed={selected === choice.gitRef}
              onClick={() => onSelect(choice.gitRef)}
            >
              <span>{choice.name}</span>
              {choice.isDefault && <span className="cc-git-ref-default">Défaut</span>}
            </button>
          ))}
        </div>
      ) : (
        <p className="cc-git-ref-empty" role="status">{emptyText}</p>
      )}
    </div>
  );
}
