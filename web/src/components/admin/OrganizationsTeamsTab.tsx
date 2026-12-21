import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Building2, Pencil, Plus, Trash2, UserPlus, Users } from "lucide-react";

import { api, ApiClientError } from "../../api/client";
import type { AdminTabProps } from "../../extensions/registry";
import type { QualityGateSeverity, RbacRole } from "../../types/domain";
import { roleLabel } from "../../types/domain";
import { AdminModal } from "./AdminModal";

const SEVERITIES: QualityGateSeverity[] = ["info", "low", "medium", "high", "critical"];
const ROLES: RbacRole[] = ["viewer", "developer", "security_lead", "admin"];

export function OrganizationsTeamsTab({ organization, onSelectOrganization }: AdminTabProps) {
  const queryClient = useQueryClient();
  const [activeModal, setActiveModal] = useState<"organization" | "teams" | "members" | null>(null);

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
  const [editingTeamSlug, setEditingTeamSlug] = useState<string | null>(null);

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
  const [editingMemberId, setEditingMemberId] = useState<string | null>(null);
  const [memberRole, setMemberRole] = useState<RbacRole>("developer");
  const [memberErr, setMemberErr] = useState<string | null>(null);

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
      setOrgFeedback(null);
      void queryClient.invalidateQueries({ queryKey: ["organizations"] });
      setActiveModal(null);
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
      setActiveModal(null);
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
      setEditingTeamSlug(null);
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
    onError: (err) => {
      setTeamErr(err instanceof ApiClientError ? err.message : "Impossible de supprimer l’équipe.");
    },
  });

  const updateTeamMutation = useMutation({
    mutationFn: () => {
      if (!editingTeamSlug) throw new Error("Select a team before editing it.");
      return api.updateTeam(organization.slug, editingTeamSlug, teamName.trim());
    },
    onSuccess: (updated) => {
      setEditingTeamSlug(null);
      setTeamSlug("");
      setTeamName("");
      setTeamErr(null);
      setSelectedTeamSlug(updated.slug);
      void queryClient.invalidateQueries({ queryKey: ["teams", organization.slug] });
      void queryClient.invalidateQueries({
        queryKey: ["team-detail", organization.slug, updated.slug],
      });
    },
    onError: (err) => {
      setTeamErr(err instanceof ApiClientError ? err.message : "Impossible de modifier l’équipe.");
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

  const updateMemberRoleMutation = useMutation({
    mutationFn: () => {
      if (!editingMemberId) throw new Error("Select a member before changing its role.");
      return api.upsertOrgMember(organization.slug, editingMemberId, memberRole);
    },
    onSuccess: () => {
      setEditingMemberId(null);
      setMemberErr(null);
      void queryClient.invalidateQueries({ queryKey: ["org-members", organization.slug] });
    },
    onError: (err) => {
      setMemberErr(
        err instanceof ApiClientError ? err.message : "Impossible de modifier le rôle du membre.",
      );
    },
  });

  const teams = teamsQuery.data ?? [];
  const members = membersQuery.data ?? [];
  const projects = projectsQuery.data ?? [];

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      <div className="cc-admin-action-grid">
        <section className="cc-card cc-admin-action-card">
          <Building2 size={18} aria-hidden="true" />
          <div>
            <h3>Organisation</h3>
            <p>{organization.name} <span className="font-mono">({organization.slug})</span></p>
          </div>
          <button
            type="button"
            className="cc-btn cc-btn-primary"
            data-testid="open-organization-modal"
            onClick={() => setActiveModal("organization")}
          >
            Gérer l’organisation
          </button>
        </section>
        <section className="cc-card cc-admin-action-card">
          <Users size={18} aria-hidden="true" />
          <div>
            <h3>Équipes</h3>
            <p>{teams.length} équipe{teams.length === 1 ? "" : "s"} dans cette organisation.</p>
          </div>
          <button
            type="button"
            className="cc-btn cc-btn-primary"
            data-testid="open-teams-modal"
            onClick={() => setActiveModal("teams")}
          >
            Gérer les équipes
          </button>
        </section>
        <section className="cc-card cc-admin-action-card">
          <UserPlus size={18} aria-hidden="true" />
          <div>
            <h3>Membres & comptes locaux</h3>
            <p>{members.length} membre{members.length === 1 ? "" : "s"} dans cette organisation.</p>
          </div>
          <button
            type="button"
            className="cc-btn cc-btn-primary"
            data-testid="open-members-modal"
            onClick={() => setActiveModal("members")}
          >
            Gérer les membres
          </button>
        </section>
      </div>

      <AdminModal
        open={activeModal === "organization"}
        title="Organisation"
        description="Modifier les paramètres de l’organisation active ou en créer une autre."
        onClose={() => setActiveModal(null)}
        busy={updateOrgMutation.isPending || createOrgMutation.isPending}
        testId="organization-management-modal"
      >
      <div style={{ display: "grid", gridTemplateColumns: "1.3fr 1fr", gap: 16 }}>
        <section className="cc-card">
          <h3 style={{ margin: "0 0 10px", fontSize: 14, color: "var(--text-strong)" }}>
            Paramètres de l’organisation — <span className="font-mono">{organization.slug}</span>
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
                <span style={{ color: "var(--text-muted)" }}>Security Gate par défaut</span>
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
            Créer une organisation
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
              data-testid="organization-create-slug"
              placeholder="Slug (ex. acme-corp)"
              value={newOrgSlug}
              onChange={(e) => setNewOrgSlug(e.target.value)}
              required
            />
            <input
              className="cc-input"
              data-testid="organization-create-name"
              placeholder="Nom (ex. Acme Security)"
              value={newOrgName}
              onChange={(e) => setNewOrgName(e.target.value)}
              required
            />
            {createOrgErr && <div style={{ fontSize: 12, color: "#f87171" }}>{createOrgErr}</div>}
            <button
              type="submit"
              className="cc-btn cc-btn-primary"
              data-testid="create-organization-btn"
              disabled={createOrgMutation.isPending}
            >
              <Plus size={13} /> Créer Organization
            </button>
          </form>
        </section>
      </div>
      </AdminModal>

      {/* Teams CRUD & N:N Project Role Bindings */}
      <AdminModal
        open={activeModal === "teams"}
        title="Équipes"
        description="Créer, modifier et gérer les membres et les accès projet des équipes."
        onClose={() => setActiveModal(null)}
        busy={createTeamMutation.isPending || updateTeamMutation.isPending}
        testId="teams-management-modal"
      >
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
              if (editingTeamSlug) updateTeamMutation.mutate();
              else createTeamMutation.mutate();
            }}
            style={{ display: "flex", gap: 8, flexWrap: "wrap" }}
          >
            <input
              className="cc-input font-mono"
              data-testid="team-slug-input"
              placeholder="slug (ex. appsec)"
              value={teamSlug}
              onChange={(e) => setTeamSlug(e.target.value)}
              disabled={Boolean(editingTeamSlug)}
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
              data-testid={editingTeamSlug ? "save-team-btn" : "create-team-btn"}
              disabled={createTeamMutation.isPending || updateTeamMutation.isPending}
            >
              {editingTeamSlug ? "Enregistrer" : <><Plus size={13} /> Créer une équipe</>}
            </button>
            {editingTeamSlug && (
              <button
                type="button"
                className="cc-btn"
                onClick={() => {
                  setEditingTeamSlug(null);
                  setTeamSlug("");
                  setTeamName("");
                  setTeamErr(null);
                }}
              >
                Annuler
              </button>
            )}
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
                    data-testid={`edit-team-${t.slug}`}
                    aria-label={`Modifier l’équipe ${t.name}`}
                    onClick={() => {
                      setSelectedTeamSlug(t.slug);
                      setEditingTeamSlug(t.slug);
                      setTeamSlug(t.slug);
                      setTeamName(t.name);
                      setTeamErr(null);
                    }}
                    style={{ padding: "4px 6px" }}
                  >
                    <Pencil size={12} />
                  </button>
                  <button
                    type="button"
                    className="cc-btn cc-btn-danger"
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
                          className="cc-btn cc-btn-danger"
                          aria-label={`Retirer ${m.email} de l’équipe`}
                          onClick={() => removeTeamMemberMutation.mutate(m.id)}
                          style={{
                            padding: "1px 3px",
                            minWidth: 18,
                            minHeight: 18,
                            marginLeft: 4,
                            fontSize: 10,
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
      </AdminModal>

      {/* Local User Provisioning & Organization Members */}
      <AdminModal
        open={activeModal === "members"}
        title="Membres & comptes locaux"
        description="Créer un compte local et gérer les rôles des membres de l’organisation."
        onClose={() => setActiveModal(null)}
        busy={createUserMutation.isPending || updateMemberRoleMutation.isPending}
        testId="members-management-modal"
      >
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
            data-testid="local-user-email"
            placeholder="email@company.local"
            value={userEmail}
            onChange={(e) => setUserEmail(e.target.value)}
            required
          />
          <input
            className="cc-input"
            data-testid="local-user-name"
            placeholder="Nom complet"
            value={userName}
            onChange={(e) => setUserName(e.target.value)}
            required
          />
          <input
            type="password"
            className="cc-input"
            data-testid="local-user-password"
            placeholder="Mot de passe (8+ car.)"
            value={userPassword}
            onChange={(e) => setUserPassword(e.target.value)}
            minLength={8}
            required
          />
          <select
            className="cc-input"
            data-testid="local-user-role"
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
            data-testid="create-local-user-btn"
            disabled={createUserMutation.isPending}
          >
            Créer
          </button>
        </form>
        {userErr && <div style={{ fontSize: 12, color: "#f87171", marginBottom: 8 }}>{userErr}</div>}
        {memberErr && <div style={{ fontSize: 12, color: "#f87171", marginBottom: 8 }}>{memberErr}</div>}

        <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12.5 }}>
          <thead>
            <tr style={{ borderBottom: "1px solid var(--border-subtle)", textAlign: "left" }}>
              <th style={{ padding: "6px 8px", color: "var(--text-dim)" }}>Utilisateur</th>
              <th style={{ padding: "6px 8px", color: "var(--text-dim)" }}>Email</th>
              <th style={{ padding: "6px 8px", color: "var(--text-dim)" }}>Rôle organisation</th>
              <th style={{ padding: "6px 8px", color: "var(--text-dim)" }}>Statut</th>
              <th style={{ padding: "6px 8px", color: "var(--text-dim)" }}>Actions</th>
            </tr>
          </thead>
          <tbody>
            {members.map((m) => (
              <tr
                key={m.user_id}
                data-testid={`org-member-${m.email}`}
                style={{ borderBottom: "1px solid var(--border-row)" }}
              >
                <td style={{ padding: "7px 8px", fontWeight: 600 }}>{m.display_name}</td>
                <td className="font-mono" style={{ padding: "7px 8px", color: "var(--text-muted)" }}>
                  {m.email}
                </td>
                <td style={{ padding: "7px 8px" }}>
                  {editingMemberId === m.user_id ? (
                    <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
                      <select
                        className="cc-input"
                        data-testid="member-role-select"
                        value={memberRole}
                        onChange={(e) => setMemberRole(e.target.value as RbacRole)}
                      >
                        {ROLES.map((role) => (
                          <option key={role} value={role}>
                            {roleLabel(role)}
                          </option>
                        ))}
                      </select>
                      <button
                        type="button"
                        className="cc-btn cc-btn-primary"
                        data-testid="save-member-role-btn"
                        disabled={updateMemberRoleMutation.isPending}
                        onClick={() => updateMemberRoleMutation.mutate()}
                      >
                        Enregistrer
                      </button>
                    </div>
                  ) : (
                    <span className="cc-badge" style={{ background: "var(--bg-count)" }}>
                      {roleLabel(m.role)}
                    </span>
                  )}
                </td>
                <td style={{ padding: "7px 8px", color: "var(--text-muted)" }}>
                  {m.is_active ? "Actif" : "Désactivé"}
                </td>
                <td style={{ padding: "7px 8px" }}>
                  {editingMemberId !== m.user_id && (
                    <button
                      type="button"
                      className="cc-btn"
                      data-testid="edit-member-role"
                      onClick={() => {
                        setEditingMemberId(m.user_id);
                        setMemberRole(m.role);
                        setMemberErr(null);
                      }}
                    >
                      <Pencil size={12} /> Modifier le rôle
                    </button>
                  )}
                  {editingMemberId === m.user_id && (
                    <button
                      type="button"
                      className="cc-btn"
                      onClick={() => {
                        setEditingMemberId(null);
                        setMemberErr(null);
                      }}
                    >
                      Annuler
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
      </AdminModal>
    </div>
  );
}
