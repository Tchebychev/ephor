import { useEffect, useMemo, useRef, useState } from "react";
import { ArrowRight, FolderKanban, Search, X } from "lucide-react";

import type { ProjectResponse } from "../types/domain";
import type { ProjectRiskSummary } from "./LeftRail";

export interface HeaderSearchProps {
  value: string;
  onChange: (value: string) => void;
  projects: ProjectResponse[];
  projectRisks: Record<string, ProjectRiskSummary>;
  onJumpToProject: (slug: string) => void;
  onOpenProjectsDirectory: () => void;
  placeholder?: string;
  testId?: string;
  showProjectDropdown?: boolean;
}

export function HeaderSearch({
  value,
  onChange,
  projects,
  projectRisks,
  onJumpToProject,
  onOpenProjectsDirectory,
  placeholder = "Rechercher un projet, une règle, un fichier, une CVE…",
  testId = "workbench-search-input",
  showProjectDropdown = true,
}: HeaderSearchProps) {
  const [focused, setFocused] = useState(false);
  const containerRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    function handleOutsideClick(event: MouseEvent) {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setFocused(false);
      }
    }
    document.addEventListener("mousedown", handleOutsideClick);
    return () => document.removeEventListener("mousedown", handleOutsideClick);
  }, []);

  const matchingProjects = useMemo(() => {
    const q = value.trim().toLowerCase();
    if (!q || !showProjectDropdown) return [];
    return projects
      .filter(
        (p) =>
          p.name.toLowerCase().includes(q) ||
          p.slug.toLowerCase().includes(q) ||
          (p.subpath ?? "").toLowerCase().includes(q),
      )
      .sort((a, b) => {
        const ra = projectRisks[a.slug] ?? { openCount: 0, hasCritical: false };
        const rb = projectRisks[b.slug] ?? { openCount: 0, hasCritical: false };
        if (ra.hasCritical !== rb.hasCritical) return ra.hasCritical ? -1 : 1;
        if (ra.openCount !== rb.openCount) return rb.openCount - ra.openCount;
        return a.name.localeCompare(b.name);
      });
  }, [value, projects, projectRisks, showProjectDropdown]);

  const showDropdown = focused && showProjectDropdown && matchingProjects.length > 0;

  return (
    <div
      ref={containerRef}
      style={{
        position: "relative",
        flex: "1 1 280px",
        maxWidth: 440,
        minWidth: 220,
      }}
    >
      <Search
        size={14}
        style={{
          position: "absolute",
          left: 10,
          top: "50%",
          transform: "translateY(-50%)",
          color: "var(--text-dim)",
          pointerEvents: "none",
        }}
      />
      <input
        type="text"
        className="cc-input"
        data-testid={testId}
        placeholder={placeholder}
        value={value}
        onFocus={() => setFocused(true)}
        onChange={(e) => onChange(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === "Escape") {
            setFocused(false);
          }
        }}
        style={{
          width: "100%",
          padding: "6px 28px 6px 32px",
          fontSize: 12.5,
        }}
      />
      {value && (
        <button
          type="button"
          aria-label="Effacer la recherche"
          onClick={() => onChange("")}
          style={{
            position: "absolute",
            right: 8,
            top: "50%",
            transform: "translateY(-50%)",
            background: "transparent",
            border: "none",
            color: "var(--text-dim)",
            padding: 2,
            display: "inline-flex",
          }}
        >
          <X size={13} />
        </button>
      )}

      {showDropdown && (
        <div
          data-testid="header-project-suggestions"
          style={{
            position: "absolute",
            top: "calc(100% + 6px)",
            left: 0,
            right: 0,
            zIndex: 40,
            background: "var(--bg-surface)",
            border: "1px solid var(--border-strong)",
            borderRadius: 8,
            boxShadow: "0 12px 28px rgba(0, 0, 0, 0.35)",
            overflow: "hidden",
          }}
        >
          <div
            style={{
              padding: "6px 10px",
              fontSize: 10,
              fontWeight: 700,
              textTransform: "uppercase",
              letterSpacing: "0.06em",
              color: "var(--text-dim)",
              borderBottom: "1px solid var(--border-subtle)",
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
            }}
          >
            <span style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
              <FolderKanban size={11} />
              Accès rapide projets ({matchingProjects.length})
            </span>
          </div>

          <div style={{ maxHeight: 260, overflowY: "auto", padding: 4 }}>
            {matchingProjects.slice(0, 8).map((proj) => {
              const risk = projectRisks[proj.slug] ?? { openCount: 0, hasCritical: false };
              const dotColor = risk.hasCritical
                ? "#ef4444"
                : risk.openCount > 0
                  ? "#f59e0b"
                  : "#22c55e";
              return (
                <button
                  key={proj.id}
                  type="button"
                  data-testid={`header-jump-project-${proj.slug}`}
                  className="cc-nav-btn"
                  onClick={() => {
                    onJumpToProject(proj.slug);
                    onChange("");
                    setFocused(false);
                  }}
                >
                  <span style={{ display: "inline-flex", alignItems: "center", gap: 8, minWidth: 0 }}>
                    <span
                      style={{
                        width: 8,
                        height: 8,
                        borderRadius: "50%",
                        background: dotColor,
                        flexShrink: 0,
                      }}
                    />
                    <span
                      style={{
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                      }}
                    >
                      {proj.name}
                    </span>
                    {proj.subpath && (
                      <span className="font-mono" style={{ fontSize: 10.5, color: "var(--text-dim)" }}>
                        {proj.subpath}
                      </span>
                    )}
                  </span>
                  <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                    <span
                      style={{
                        fontSize: 11,
                        color: "var(--text-muted)",
                        background: "var(--bg-count)",
                        padding: "1px 6px",
                        borderRadius: 999,
                      }}
                    >
                      {risk.openCount}
                    </span>
                    <ArrowRight size={12} style={{ color: "var(--text-dim)" }} />
                  </span>
                </button>
              );
            })}
          </div>

          {matchingProjects.length > 8 && (
            <button
              type="button"
              onClick={() => {
                onOpenProjectsDirectory();
                setFocused(false);
              }}
              style={{
                width: "100%",
                padding: "7px 10px",
                background: "var(--bg-topbar)",
                border: "none",
                borderTop: "1px solid var(--border-subtle)",
                color: "var(--accent-border)",
                fontSize: 11.5,
                fontWeight: 600,
                textAlign: "center",
              }}
            >
              Voir tous les {matchingProjects.length} projets dans l&apos;annuaire →
            </button>
          )}
        </div>
      )}
    </div>
  );
}
