import type { ProjectResponse } from "../../types/domain";

export interface OrganizationScanScheduleProjectPickerProps {
  projects: ProjectResponse[];
  loading: boolean;
  error: boolean;
  search: string;
  selectedProjectIds: string[];
  onSearchChange: (value: string) => void;
  onToggleProject: (projectId: string) => void;
}

export function OrganizationScanScheduleProjectPicker({
  projects,
  loading,
  error,
  search,
  selectedProjectIds,
  onSearchChange,
  onToggleProject,
}: OrganizationScanScheduleProjectPickerProps) {
  const visibleProjects = projects.filter((project) =>
    `${project.name} ${project.slug}`.toLowerCase().includes(search.trim().toLowerCase()),
  );

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 7 }}>
      <label htmlFor="organization-schedule-project-search" style={{ fontSize: 12 }}>
        Projets SecurityLead accessibles ({selectedProjectIds.length} sélectionné(s))
      </label>
      <input
        id="organization-schedule-project-search"
        className="cc-input"
        data-testid="organization-scan-schedule-project-search"
        placeholder="Filtrer les projets…"
        value={search}
        onChange={(event) => onSearchChange(event.currentTarget.value)}
        disabled={loading || error}
      />
      {loading ? (
        <p role="status">Chargement des projets…</p>
      ) : error ? (
        <p role="alert">Impossible de charger les projets.</p>
      ) : visibleProjects.length === 0 ? (
        <p role="status">Aucun projet SecurityLead correspondant.</p>
      ) : (
        <div
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))",
            gap: 6,
            maxHeight: 220,
            overflow: "auto",
          }}
        >
          {visibleProjects.map((project) => (
            <label
              key={project.id}
              style={{ display: "inline-flex", alignItems: "center", gap: 6, minWidth: 0 }}
            >
              <input
                type="checkbox"
                data-testid={`organization-scan-schedule-project-${project.slug}`}
                checked={selectedProjectIds.includes(project.id)}
                onChange={() => onToggleProject(project.id)}
              />
              <span style={{ overflow: "hidden", textOverflow: "ellipsis" }}>
                {project.name} <span className="font-mono">({project.slug})</span>
              </span>
            </label>
          ))}
        </div>
      )}
    </div>
  );
}
