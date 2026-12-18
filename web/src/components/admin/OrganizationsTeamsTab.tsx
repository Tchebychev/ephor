import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, Trash2, UserPlus, Users } from "lucide-react";

import { api, ApiClientError } from "../../api/client";
import type { AdminTabProps } from "../../extensions/registry";
import type { QualityGateSeverity, RbacRole } from "../../types/domain";
import { roleLabel } from "../../types/domain";

const SEVERITIES: QualityGateSeverity[] = ["info", "low", "medium", "high", "critical"];
const ROLES: RbacRole[] = ["viewer", "developer", "security_lead", "admin"];

export function OrganizationsTeamsTab({ organization, onSelectOrganization }: AdminTabProps) {
  const queryClient = useQueryClient();

  // Org settings state
  const [orgName, setOrgName] = useState(organization.name);
  const [orgQg, setOrgQg] = useState<QualityGateSeverity>(
    (organization.quality_gate_min_severity as QualityGateSeverity) || "high",
  );
  const [allowDevAr, setAllowDevAr] = useState(organization.allow_developer_accepted_risk);
  const [orgFeedback, setOrgFeedback] = useState<string | null>(null);

  // Create new org state
  const [newOrgSlug, setNewOrgSlug] = useState("");
  const [newOrgName, setNewOrgName] = useState("");
  const [createOrgErr, setCreateOrgErr] = useState<string | null>(null);

  // Teams state
  const [teamSlug, setTeamSlug] = useState("");
  const [teamName, setTeamName] = useState("");
  const [teamErr, setTeamErr] = useState<string | null>(null);
  const [selectedTeamSlug, setSelectedTeamSlug] = useState<string | null>(null);

  // Team N:N project binding state
  const [bindProjectSlug, setBindProjectSlug] = useState("");
  const [bindRole, setBindRole] = useState<RbacRole>("developer");
  const [addMemberUserId, setAddMemberUserId] = useState("");

  // Local user creation
  const [userEmail, setUserEmail] = useState("");
  const [userName, setUserName] = useState("");
  const [userPassword, setUserPassword] = useState("");
  const [userRole, setUserRole] = useState<RbacRole>("developer");
  const [userErr, setUserErr] = useState<string | null>(null);

  useEffect(() => {
    setOrgName(organization.name);
    setOrgQg((organization.quality_gate_min_severity as QualityGateSeverity) || "high");
    setAllowDevAr(organization.allow_developer_accepted_risk);
    setOrgFeedback(null);
    setSelectedTeamSlug(null);
  }, [organization.id, organization.name, organization.quality_gate_min_severity, organization.allow_developer_accepted_risk]);

  const teamsQuery = useQuery({
    queryKey: ["teams", organization.slug],
    queryFn: () => api.listTeams(organization.slug),
  });

  const membersQuery = useQuery({
    queryKey: ["org-members", organization.slug],
    queryFn: () => api.listOrgMembers(organization.slug),
  });

  const projectsQuery = useQuery({
    queryKey: ["projects", organization.slug],
    queryFn: () => api.listProjects(organization.slug),
  });

  const teamDetailQuery = useQuery({
    queryKey: ["team-detail", organization.slug, selectedTeamSlug],
    queryFn: () => api.getTeam(organization.slug, selectedTeamSlug!),
    enabled: Boolean(selectedTeamSlug),
  });

  const updateOrgMutation = useMutation({
    mutationFn: () =>
      api.updateOrganization(organization.slug, {
        name: orgName.trim(),
        quality_gate_min_severity: orgQg,
        allow_developer_accepted_risk: allowDevAr,
      }),
    onSuccess: () => {
      setOrgFeedback("Paramètres Organization enregistrés.");
      void queryClient.invalidateQueries({ queryKey: ["organizations"] });
    },
    onError: (err) => {
      setOrgFeedback(err instanceof ApiClientError ? err.message : "Erreur de mise à jour.");
    },
  });

  const createOrgMutation = useMutation({
    mutationFn: () =>
      api.createOrganization({
        slug: newOrgSlug.trim(),
        name: newOrgName.trim(),
      }),
    onSuccess: (created) => {
      setNewOrgSlug("");
      setNewOrgName("");
      setCreateOrgErr(null);
      void queryClient.invalidateQueries({ queryKey: ["organizations"] });
      void queryClient.invalidateQueries({ queryKey: ["auth-me"] });
      onSelectOrganization(created.slug);
    },
    onError: (err) => {
      setCreateOrgErr(err instanceof ApiClientError ? err.message : "Erreur de création.");
    },
  });

  const createTeamMutation = useMutation({
    mutationFn: () =>
      api.createTeam(organization.slug, {
        slug: teamSlug.trim(),
        name: teamName.trim(),
      }),
    onSuccess: (created) => {
      setTeamSlug("");
      setTeamName("");
      setTeamErr(null);
      setSelectedTeamSlug(created.slug);
      void queryClient.invalidateQueries({ queryKey: ["teams", organization.slug] });
    },
    onError: (err) => {
      setTeamErr(err instanceof ApiClientError ? err.message : "Impossible de créer l'équipe.");
    },
  });

  const deleteTeamMutation = useMutation({
    mutationFn: (slug: string) => api.deleteTeam(organization.slug, slug),
    onSuccess: (_, slug) => {
      if (selectedTeamSlug === slug) setSelectedTeamSlug(null);
      void queryClient.invalidateQueries({ queryKey: ["teams", organization.slug] });
    },
  });

  const bindProjectMutation = useMutation({
    mutationFn: () =>
      api.upsertTeamProjectRole(organization.slug, selectedTeamSlug!, bindProjectSlug, bindRole),
    onSuccess: () => {
      setBindProjectSlug("");
      void queryClient.invalidateQueries({
        queryKey: ["team-detail", organization.slug, selectedTeamSlug],
      });
    },
  });

  const unbindProjectMutation = useMutation({
    mutationFn: (projectSlug: string) =>
      api.removeTeamProjectRole(organization.slug, selectedTeamSlug!, projectSlug),
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: ["team-detail", organization.slug, selectedTeamSlug],
      });
    },
  });

  const addTeamMemberMutation = useMutation({
    mutationFn: () => api.addTeamMember(organization.slug, selectedTeamSlug!, addMemberUserId),
    onSuccess: () => {
      setAddMemberUserId("");
      void queryClient.invalidateQueries({
        queryKey: ["team-detail", organization.slug, selectedTeamSlug],
      });
    },
  });

  const removeTeamMemberMutation = useMutation({
    mutationFn: (userId: string) =>
      api.removeTeamMember(organization.slug, selectedTeamSlug!, userId),
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: ["team-detail", organization.slug, selectedTeamSlug],
      });
    },
  });

  const createUserMutation = useMutation({
    mutationFn: () =>
      api.createLocalUser(organization.slug, {
        email: userEmail.trim(),
        display_name: userName.trim(),
        password: userPassword,
        role: userRole,
      }),
    onSuccess: () => {
      setUserEmail("");
      setUserName("");
      setUserPassword("");
      setUserErr(null);
      void queryClient.invalidateQueries({ queryKey: ["org-members", organization.slug] });
    },
    onError: (err) => {
      setUserErr(err instanceof ApiClientError ? err.message : "Erreur de création utilisateur.");
    },
  });

  const teams = teamsQuery.data ?? [];
  const members = membersQuery.data ?? [];
  const projects = projectsQuery.data ?? [];

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      {/* Organization Settings + Create Org */}
      <div style={{ display: "grid", gridTemplateColumns: "1.3fr 1fr", gap: 16 }}>
        <section className="cc-card">
          <h3 style={{ margin: "0 0 10px", fontSize: 14, color: "var(--text-strong)" }}>
            Paramètres Organization — <span className="font-mono">{organization.slug}</span>
          </h3>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              updateOrgMutation.mutate();
            }}
            style={{ display: "flex", flexDirection: "column", gap: 10 }}
          >
            <div style={{ display: "grid", gridTemplateColumns: "1fr 160px", gap: 10 }}>
              <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
                <span style={{ color: "var(--text-muted)" }}>Nom d&apos;affichage</span>
                <input
                  className="cc-input"
                  value={orgName}
                  onChange={(e) => setOrgName(e.target.value)}
                  required
                />
              </label>
              <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
                <span style={{ color: "var(--text-muted)" }}>Quality Gate défaut</span>
                <select
                  className="cc-input"
                  value={orgQg}
                  onChange={(e) => setOrgQg(e.target.value as QualityGateSeverity)}
                >
                  {SEVERITIES.map((s) => (
                    <option key={s} value={s}>
                      {s.toUpperCase()}
                    </option>
                  ))}
                </select>
              </label>
            </div>
            <label
              style={{
                display: "flex",
                alignItems: "center",
                gap: 8,
                fontSize: 12.5,
                color: "var(--text-secondary)",
              }}
            >
              <input
                type="checkbox"
                checked={allowDevAr}
                onChange={(e) => setAllowDevAr(e.target.checked)}
              />
              Autoriser les développeurs (Developer) à enregistrer des décisions AcceptedRisk
            </label>
            <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
              <button
                type="submit"
                className="cc-btn cc-btn-primary"
                disabled={updateOrgMutation.isPending}
              >
                Enregistrer
              </button>
              {orgFeedback && (
                <span style={{ fontSize: 12, color: "var(--text-muted)" }}>{orgFeedback}</span>
              )}
            </div>
          </form>
        </section>

        <section className="cc-card">
          <h3 style={{ margin: "0 0 10px", fontSize: 14, color: "var(--text-strong)" }}>
            Nouvelle Organization
          </h3>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              createOrgMutation.mutate();
            }}
            style={{ display: "flex", flexDirection: "column", gap: 8 }}
          >
            <input
              className="cc-input font-mono"
              placeholder="Slug (ex. acme-corp)"
              value={newOrgSlug}
              onChange={(e) => setNewOrgSlug(e.target.value)}
              required
            />
            <input
              className="cc-input"
              placeholder="Nom (ex. Acme Security)"
              value={newOrgName}
              onChange={(e) => setNewOrgName(e.target.value)}
              required
            />
            {createOrgErr && <div style={{ fontSize: 12, color: "#f87171" }}>{createOrgErr}</div>}
            <button
              type="submit"
              className="cc-btn cc-btn-primary"
              disabled={createOrgMutation.isPending}
            >
              <Plus size={13} /> Créer Organization
            </button>
          </form>
        </section>
      </div>

      {/* Teams CRUD & N:N Project Role Bindings */}
      <section className="cc-card" data-testid="teams-section">
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            marginBottom: 12,
            flexWrap: "wrap",
            gap: 10,
          }}
        >
          <h3
            style={{
              margin: 0,
              fontSize: 14,
              color: "var(--text-strong)",
              display: "inline-flex",
              alignItems: "center",
              gap: 7,
            }}
          >
            <Users size={15} /> Équipes (Teams) & liaisons N:N Projets
          </h3>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              createTeamMutation.mutate();
            }}
            style={{ display: "flex", gap: 8, flexWrap: "wrap" }}
          >
            <input
              className="cc-input font-mono"
              data-testid="team-slug-input"
              placeholder="slug (ex. appsec)"
              value={teamSlug}
              onChange={(e) => setTeamSlug(e.target.value)}
              required
              style={{ width: 150 }}
            />
            <input
              className="cc-input"
              data-testid="team-name-input"
              placeholder="Nom de l'équipe"
              value={teamName}
              onChange={(e) => setTeamName(e.target.value)}
              required
              style={{ width: 190 }}
            />
            <button
              type="submit"
              className="cc-btn cc-btn-primary"
              data-testid="create-team-btn"
              disabled={createTeamMutation.isPending}
            >
              <Plus size={13} /> Créer Team
            </button>
          </form>
        </div>

        {teamErr && (
          <div style={{ fontSize: 12, color: "#f87171", marginBottom: 10 }}>{teamErr}</div>
        )}

        <div style={{ display: "grid", gridTemplateColumns: "1fr 1.4fr", gap: 14 }}>
          <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            {teams.length === 0 ? (
              <div style={{ fontSize: 12.5, color: "var(--text-muted)" }}>
                Aucune équipe dans cette Organization.
              </div>
            ) : (
              teams.map((t) => (
                <div
                  key={t.id}
                  data-testid={`team-item-${t.slug}`}
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    padding: "8px 10px",
                    borderRadius: 7,
                    border: "1px solid var(--border-subtle)",
                    background:
                      selectedTeamSlug === t.slug ? "var(--bg-row-selected)" : "var(--bg-input)",
                  }}
                >
                  <button
                    type="button"
                    onClick={() => setSelectedTeamSlug(t.slug)}
                    style={{
                      background: "transparent",
                      border: "none",
                      color: "var(--text-strong)",
                      textAlign: "left",
                      padding: 0,
                      flex: 1,
                    }}
                  >
                    <div style={{ fontWeight: 600, fontSize: 13 }}>{t.name}</div>
                    <div className="font-mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                      {t.slug}
                    </div>
                  </button>
                  <button
                    type="button"
                    className="cc-btn"
                    title="Supprimer l'équipe"
                    onClick={() => deleteTeamMutation.mutate(t.slug)}
                    style={{ padding: "4px 6px" }}
                  >
                    <Trash2 size={12} />
                  </button>
                </div>
              ))
            )}
          </div>

          <div
            style={{
              background: "var(--bg-input)",
              border: "1px solid var(--border-subtle)",
              borderRadius: 8,
              padding: 12,
            }}
          >
            {!selectedTeamSlug ? (
              <div style={{ fontSize: 12.5, color: "var(--text-muted)" }}>
                Sélectionne une équipe pour gérer ses membres et ses rôles par projet.
              </div>
            ) : teamDetailQuery.isLoading || !teamDetailQuery.data ? (
              <div style={{ fontSize: 12.5, color: "var(--text-muted)" }}>Chargement…</div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
                <div>
                  <strong style={{ fontSize: 13.5, color: "var(--text-strong)" }}>
                    {teamDetailQuery.data.team.name}
                  </strong>{" "}
                  <span className="font-mono" style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                    ({teamDetailQuery.data.team.slug})
                  </span>
                </div>

                {/* Members */}
                <div>
                  <div style={{ fontSize: 11, fontWeight: 700, color: "var(--text-muted)", marginBottom: 6 }}>
                    MEMBRES ({teamDetailQuery.data.members.length})
                  </div>
                  <div style={{ display: "flex", gap: 6, marginBottom: 6 }}>
                    <select
                      className="cc-input"
                      value={addMemberUserId}
                      onChange={(e) => setAddMemberUserId(e.target.value)}
                      style={{ flex: 1 }}
                    >
                      <option value="">Ajouter un utilisateur…</option>
                      {members.map((m) => (
                        <option key={m.user_id} value={m.user_id}>
                          {m.display_name} ({m.email})
                        </option>
                      ))}
                    </select>
                    <button
                      type="button"
                      className="cc-btn"
                      disabled={!addMemberUserId || addTeamMemberMutation.isPending}
                      onClick={() => addTeamMemberMutation.mutate()}
                    >
                      Ajouter
                    </button>
                  </div>
                  <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                    {teamDetailQuery.data.members.map((m) => (
                      <span
                        key={m.id}
                        className="cc-badge"
                        style={{
                          background: "var(--bg-surface)",
                          borderColor: "var(--border-strong)",
                          color: "var(--text-secondary)",
                        }}
                      >
                        {m.email}
                        <button
                          type="button"
                          onClick={() => removeTeamMemberMutation.mutate(m.id)}
                          style={{
                            background: "none",
                            border: "none",
                            color: "var(--text-muted)",
                            padding: 0,
                            marginLeft: 4,
                          }}
                        >
                          ×
                        </button>
                      </span>
                    ))}
                  </div>
                </div>

                {/* N:N Project Roles */}
                <div>
                  <div style={{ fontSize: 11, fontWeight: 700, color: "var(--text-muted)", marginBottom: 6 }}>
                    PROJETS ASSIGNÉS ({teamDetailQuery.data.project_roles.length})
                  </div>
                  <div style={{ display: "flex", gap: 6, marginBottom: 6 }}>
                    <select
                      className="cc-input"
                      value={bindProjectSlug}
                      onChange={(e) => setBindProjectSlug(e.target.value)}
                      style={{ flex: 1 }}
                    >
                      <option value="">Associer un projet…</option>
                      {projects.map((p) => (
                        <option key={p.id} value={p.slug}>
                          {p.name} ({p.slug})
                        </option>
                      ))}
                    </select>
                    <select
                      className="cc-input"
                      value={bindRole}
                      onChange={(e) => setBindRole(e.target.value as RbacRole)}
                    >
                      {ROLES.map((r) => (
                        <option key={r} value={r}>
                          {roleLabel(r)}
                        </option>
                      ))}
                    </select>
                    <button
                      type="button"
                      className="cc-btn cc-btn-primary"
                      disabled={!bindProjectSlug || bindProjectMutation.isPending}
                      onClick={() => bindProjectMutation.mutate()}
                    >
                      Lier
                    </button>
                  </div>
                  <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                    {teamDetailQuery.data.project_roles.map((pr) => (
                      <div
                        key={pr.project_id}
                        style={{
                          display: "flex",
                          justifyContent: "space-between",
                          alignItems: "center",
                          fontSize: 12,
                          padding: "4px 8px",
                          background: "var(--bg-surface)",
                          borderRadius: 6,
                        }}
                      >
                        <span className="font-mono">{pr.project_slug}</span>
                        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                          <span className="cc-badge" style={{ background: "var(--bg-count)" }}>
                            {roleLabel(pr.role)}
                          </span>
                          <button
                            type="button"
                            className="cc-btn"
                            onClick={() => unbindProjectMutation.mutate(pr.project_slug)}
                            style={{ padding: "2px 6px", fontSize: 11 }}
                          >
                            Retirer
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      </section>

      {/* Local User Provisioning & Organization Members */}
      <section className="cc-card">
        <h3
          style={{
            margin: "0 0 10px",
            fontSize: 14,
            color: "var(--text-strong)",
            display: "inline-flex",
            alignItems: "center",
            gap: 7,
          }}
        >
          <UserPlus size={15} /> Membres & Comptes locaux
        </h3>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            createUserMutation.mutate();
          }}
          style={{
            display: "grid",
            gridTemplateColumns: "1fr 1fr 1fr 140px auto",
            gap: 8,
            marginBottom: 12,
          }}
        >
          <input
            type="email"
            className="cc-input"
            placeholder="email@company.local"
            value={userEmail}
            onChange={(e) => setUserEmail(e.target.value)}
            required
          />
          <input
            className="cc-input"
            placeholder="Nom complet"
            value={userName}
            onChange={(e) => setUserName(e.target.value)}
            required
          />
          <input
            type="password"
            className="cc-input"
            placeholder="Mot de passe (8+ car.)"
            value={userPassword}
            onChange={(e) => setUserPassword(e.target.value)}
            minLength={8}
            required
          />
          <select
            className="cc-input"
            value={userRole}
            onChange={(e) => setUserRole(e.target.value as RbacRole)}
          >
            {ROLES.map((r) => (
              <option key={r} value={r}>
                {roleLabel(r)}
              </option>
            ))}
          </select>
          <button
            type="submit"
            className="cc-btn cc-btn-primary"
            disabled={createUserMutation.isPending}
          >
            Créer
          </button>
        </form>
        {userErr && <div style={{ fontSize: 12, color: "#f87171", marginBottom: 8 }}>{userErr}</div>}

        <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12.5 }}>
          <thead>
            <tr style={{ borderBottom: "1px solid var(--border-subtle)", textAlign: "left" }}>
              <th style={{ padding: "6px 8px", color: "var(--text-dim)" }}>Utilisateur</th>
              <th style={{ padding: "6px 8px", color: "var(--text-dim)" }}>Email</th>
              <th style={{ padding: "6px 8px", color: "var(--text-dim)" }}>Rôle Org</th>
              <th style={{ padding: "6px 8px", color: "var(--text-dim)" }}>Statut</th>
            </tr>
          </thead>
          <tbody>
            {members.map((m) => (
              <tr key={m.user_id} style={{ borderBottom: "1px solid var(--border-row)" }}>
                <td style={{ padding: "7px 8px", fontWeight: 600 }}>{m.display_name}</td>
                <td className="font-mono" style={{ padding: "7px 8px", color: "var(--text-muted)" }}>
                  {m.email}
                </td>
                <td style={{ padding: "7px 8px" }}>
                  <span className="cc-badge" style={{ background: "var(--bg-count)" }}>
                    {roleLabel(m.role)}
                  </span>
                </td>
                <td style={{ padding: "7px 8px", color: "var(--text-muted)" }}>
                  {m.is_active ? "Actif" : "Désactivé"}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </div>
  );
}
