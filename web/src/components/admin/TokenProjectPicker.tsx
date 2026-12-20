import { useId, useMemo, useRef, useState, type KeyboardEvent, type RefObject } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { Check, Search, X } from "lucide-react";

import type { ProjectResponse } from "../../types/domain";

export interface TokenProjectPickerProps {
  projects: ProjectResponse[];
  selectedSlug: string;
  onSelect: (slug: string) => void;
  disabled?: boolean;
  loading?: boolean;
  searchInputRef?: RefObject<HTMLInputElement | null>;
}

const numberFormat = new Intl.NumberFormat("fr-FR");

export function TokenProjectPicker({
  projects,
  selectedSlug,
  onSelect,
  disabled = false,
  loading = false,
  searchInputRef,
}: TokenProjectPickerProps) {
  const [query, setQuery] = useState("");
  const searchId = useId();
  const countId = useId();
  const listRef = useRef<HTMLDivElement | null>(null);

  const selectedProject = useMemo(
    () => projects.find((project) => project.slug === selectedSlug) ?? null,
    [projects, selectedSlug],
  );

  const filtered = useMemo(() => {
    const trimmed = query.trim().toLowerCase();
    if (!trimmed) return projects;
    return projects.filter((project) => {
      const hay = `${project.name} ${project.slug} ${project.subpath ?? ""}`.toLowerCase();
      return hay.includes(trimmed);
    });
  }, [projects, query]);

  const virtualizer = useVirtualizer({
    count: filtered.length,
    getScrollElement: () => listRef.current,
    estimateSize: () => 46,
    overscan: 8,
  });

  const virtualItems = virtualizer.getVirtualItems();

  const countLabel = loading
    ? "Chargement des projets…"
    : query.trim()
      ? `${numberFormat.format(filtered.length)} sur ${numberFormat.format(projects.length)} projet${projects.length > 1 ? "s" : ""}`
      : `${numberFormat.format(projects.length)} projet${projects.length > 1 ? "s" : ""}`;

  function focusRenderedOption(delta: number, current: HTMLButtonElement | null) {
    const container = listRef.current;
    if (!container) return;
    const buttons = Array.from(
      container.querySelectorAll<HTMLButtonElement>('button[role="option"]:not(:disabled)'),
    );
    if (buttons.length === 0) return;
    if (!current) {
      buttons[0]?.focus();
      return;
    }
    const idx = buttons.indexOf(current);
    const next = Math.max(0, Math.min(buttons.length - 1, idx + delta));
    buttons[next]?.focus();
  }

  function handleSearchKeyDown(event: KeyboardEvent<HTMLInputElement>) {
    if (event.key === "ArrowDown") {
      event.preventDefault();
      focusRenderedOption(1, null);
    } else if (event.key === "Escape" && query) {
      event.preventDefault();
      setQuery("");
    }
  }

  function handleOptionKeyDown(event: KeyboardEvent<HTMLButtonElement>) {
    if (event.key === "ArrowDown") {
      event.preventDefault();
      focusRenderedOption(1, event.currentTarget);
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      focusRenderedOption(-1, event.currentTarget);
    } else if (event.key === "Escape") {
      event.preventDefault();
      searchInputRef?.current?.focus();
    }
  }

  return (
    <div className="cc-project-picker" data-testid="token-project-picker">
      <div className="cc-project-picker-header">
        <label htmlFor={searchId}>Projet cible *</label>
        <span
          id={countId}
          className="cc-wizard-hint"
          aria-live="polite"
          data-testid="token-project-count"
        >
          {countLabel}
        </span>
      </div>

      {selectedProject && (
        <div className="cc-project-picker-selected" data-testid="token-selected-project">
          <span>
            Sélectionné : <strong>{selectedProject.name}</strong>{" "}
            <code className="font-mono">({selectedProject.slug})</code>
          </span>
          <button
            type="button"
            className="cc-btn"
            disabled={disabled}
            onClick={() => onSelect("")}
            aria-label="Effacer le projet sélectionné"
          >
            <X size={12} aria-hidden="true" /> Effacer
          </button>
        </div>
      )}

      <div className="cc-project-picker-search">
        <Search size={14} className="cc-project-picker-search-icon" aria-hidden="true" />
        <input
          id={searchId}
          ref={searchInputRef}
          type="search"
          className="cc-input"
          data-testid="token-project-search-input"
          aria-describedby={countId}
          placeholder="Filtrer par nom, slug ou sous-dossier…"
          value={query}
          disabled={disabled}
          onChange={(event) => {
            setQuery(event.target.value);
            if (listRef.current) listRef.current.scrollTop = 0;
          }}
          onKeyDown={handleSearchKeyDown}
        />
        {query && (
          <button
            type="button"
            className="cc-project-picker-clear"
            disabled={disabled}
            aria-label="Effacer le filtre des projets"
            onClick={() => {
              setQuery("");
              searchInputRef?.current?.focus();
            }}
          >
            <X size={13} aria-hidden="true" />
          </button>
        )}
      </div>

      <div
        ref={listRef}
        className="cc-project-picker-list"
        role="listbox"
        aria-label="Projets disponibles"
        data-testid="token-project-listbox"
      >
        {loading ? (
          <p className="cc-project-picker-empty">Chargement de la liste des projets…</p>
        ) : projects.length === 0 ? (
          <p className="cc-project-picker-empty">
            Aucun projet éligible dans cette organisation. Créez d’abord un projet ou choisissez un
            autre périmètre.
          </p>
        ) : filtered.length === 0 ? (
          <p className="cc-project-picker-empty">
            Aucun projet ne correspond à « {query.trim()} ».
          </p>
        ) : (
          <div style={{ height: virtualizer.getTotalSize(), position: "relative" }}>
            {virtualItems.map((virtualRow) => {
              const project = filtered[virtualRow.index];
              const isSelected = project.slug === selectedSlug;
              return (
                <button
                  key={project.id}
                  type="button"
                  role="option"
                  aria-selected={isSelected}
                  data-testid={`token-project-option-${project.slug}`}
                  className={`cc-project-picker-option${isSelected ? " is-selected" : ""}`}
                  style={{
                    position: "absolute",
                    top: 0,
                    left: 0,
                    width: "100%",
                    height: `${virtualRow.size}px`,
                    transform: `translateY(${virtualRow.start}px)`,
                  }}
                  disabled={disabled}
                  onClick={() => onSelect(project.slug)}
                  onKeyDown={handleOptionKeyDown}
                >
                  <span className="cc-project-picker-option-main">
                    <strong>{project.name}</strong>
                    <span className="font-mono">
                      {project.slug}
                      {project.subpath ? ` · ${project.subpath}` : ""}
                    </span>
                  </span>
                  {isSelected && <Check size={14} aria-hidden="true" />}
                </button>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
