import type { ReactNode } from "react";
import { Activity, GitBranch, ListTree, ShieldAlert } from "lucide-react";

type ProjectView = "alerts" | "dependencies" | "server-scans" | "git-references";

const VIEWS: {
  id: ProjectView;
  label: string;
  description: string;
}[] = [
  {
    id: "alerts",
    label: "Alertes",
    description: "SAST, SCA et secrets",
  },
  {
    id: "dependencies",
    label: "Dépendances",
    description: "Arbre direct et transitif",
  },
  {
    id: "server-scans",
    label: "Analyses serveur",
    description: "Lancer et planifier des scans",
  },
  {
    id: "git-references",
    label: "Références Git",
    description: "Branches, tags et activité",
  },
];

export function ProjectViewNavigation({
  current,
  openAlerts,
  onChange,
  referenceControl,
}: {
  current: ProjectView;
  openAlerts: number;
  onChange: (view: ProjectView) => void;
  referenceControl?: ReactNode;
}) {
  return (
    <nav className="cc-project-view-nav" aria-label="Sections du projet">
      <h2 className="cc-project-view-nav-title">Sections du projet</h2>
      {VIEWS.map((view) => {
        const selected = current === view.id;
        const Icon =
          view.id === "alerts"
            ? ShieldAlert
            : view.id === "dependencies"
              ? ListTree
              : view.id === "server-scans"
                ? Activity
                : GitBranch;

        return (
          <button
            key={view.id}
            type="button"
            className={`cc-project-view-option ${selected ? "cc-project-view-option-active" : ""}`}
            data-testid={`project-view-${view.id}`}
            aria-pressed={selected}
            onClick={() => onChange(view.id)}
          >
            <Icon size={17} aria-hidden="true" />
            <span className="cc-project-view-option-copy">
              <span className="cc-project-view-option-title">{view.label}</span>
              <span className="cc-project-view-option-description">{view.description}</span>
            </span>
            {view.id === "alerts" && (
              <span className="cc-project-view-count">{openAlerts}</span>
            )}
          </button>
        );
      })}
      {referenceControl && (
        <div className="cc-project-view-reference-control">{referenceControl}</div>
      )}
    </nav>
  );
}
