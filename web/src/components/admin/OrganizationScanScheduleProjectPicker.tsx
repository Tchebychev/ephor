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
    <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
      <div
        style={{
          display: "flex",
          flexWrap: "wrap",
          alignItems: "end",
          justifyContent: "space-between",
          gap: 8,
        }}
      >
        <div>
          <strong>Projets SecurityLead accessibles</strong>
          <div style={{ color: "var(--text-muted)", fontSize: 11 }}>
            {selectedProjectIds.length} sélectionné(s) sur {projects.length}
          </div>
        </div>
        <label
          htmlFor="organization-schedule-project-search"
          style={{ display: "grid", flex: "1 1 200px", maxWidth: 320, gap: 4 }}
        >
          <span style={{ color: "var(--text-muted)", fontSize: 11 }}>Filtrer les projets</span>
          <input
            id="organization-schedule-project-search"
            className="cc-input"
            data-testid="organization-scan-schedule-project-search"
            placeholder="Nom ou slug…"
            value={search}
            onChange={(event) => onSearchChange(event.currentTarget.value)}
            disabled={loading || error}
            style={{ fontSize: 12 }}
          />
        </label>
      </div>
      {loading ? (
        <p role="status">Chargement des projets…</p>
      ) : error ? (
        <p role="alert">Impossible de charger les projets.</p>
      ) : visibleProjects.length === 0 ? (
        <p role="status">Aucun projet SecurityLead correspondant.</p>
      ) : (
        <div
          style={{
            maxHeight: 230,
            overflow: "auto",
            border: "1px solid var(--border-subtle)",
            borderRadius: 6,
          }}
        >
          <table
            aria-label="Projets accessibles"
            data-testid="organization-scan-schedule-project-table"
            style={{ width: "100%", tableLayout: "fixed", borderCollapse: "collapse", fontSize: 12 }}
          >
            <colgroup>
              <col style={{ width: "48%" }} />
              <col style={{ width: "32%" }} />
              <col style={{ width: "20%" }} />
            </colgroup>
            <thead style={{ position: "sticky", top: 0, zIndex: 1, background: "var(--bg-canvas)" }}>
              <tr style={{ color: "var(--text-muted)", textAlign: "left" }}>
                <th scope="col" style={{ padding: "7px 9px" }}>Projet</th>
                <th scope="col" style={{ padding: "7px 9px" }}>Slug</th>
                <th scope="col" style={{ padding: "7px 9px" }}>État</th>
              </tr>
            </thead>
            <tbody>
              {visibleProjects.map((project) => {
                const selected = selectedProjectIds.includes(project.id);
                return (
                  <tr
                    key={project.id}
                    style={{
                      background: selected ? "var(--bg-row-selected)" : "transparent",
                      borderTop: "1px solid var(--border-subtle)",
                    }}
                  >
                    <td style={{ padding: "7px 9px" }}>
                      <label style={{ display: "flex", alignItems: "center", gap: 7, minWidth: 0 }}>
                        <input
                          type="checkbox"
                          aria-label={`Sélectionner ${project.name} (${project.slug})`}
                          data-testid={`organization-scan-schedule-project-${project.slug}`}
                          checked={selected}
                          onChange={() => onToggleProject(project.id)}
                        />
                        <strong style={{ overflow: "hidden", textOverflow: "ellipsis" }}>
                          {project.name}
                        </strong>
                      </label>
                    </td>
                    <td
                      className="font-mono"
                      style={{
                        overflowWrap: "anywhere",
                        padding: "7px 9px",
                        color: "var(--text-muted)",
                      }}
                    >
                      {project.slug}
                    </td>
                    <td style={{ padding: "7px 9px" }}>
                      <span className="cc-chip">{selected ? "Choisi" : "Disponible"}</span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
