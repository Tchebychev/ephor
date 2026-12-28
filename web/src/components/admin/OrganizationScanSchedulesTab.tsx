import { useState, type FormEvent } from "react";

import type { AdminTabProps } from "../../extensions/registry";
import type {
  OrganizationScanScheduleRequest,
  OrganizationScanScheduleResponse,
  PreviewScanScheduleResponse,
} from "../../types/domain";
import {
  effectiveOrgRole,
  effectiveProjectRole,
  roleSatisfies,
} from "../../types/domain";
import { OrganizationScanScheduleForm } from "./OrganizationScanScheduleForm";
import { OrganizationScanScheduleList } from "./OrganizationScanScheduleList";
import { useOrganizationScanSchedules } from "./useOrganizationScanSchedules";

function messageFromError(error: unknown, fallback: string): string {
  return error instanceof Error ? error.message : fallback;
}

export function OrganizationScanSchedulesTab({ me, organization }: AdminTabProps) {
  const [editingId, setEditingId] = useState<string | null>(null);
  const [cronExpr, setCronExpr] = useState("0 2 * * *");
  const [timezone, setTimezone] = useState("UTC");
  const [scope, setScope] = useState<"selected" | "all">("selected");
  const [projectSearch, setProjectSearch] = useState("");
  const [selectedProjectIds, setSelectedProjectIds] = useState<string[]>([]);
  const [preview, setPreview] = useState<PreviewScanScheduleResponse | null>(null);
  const [feedback, setFeedback] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [scheduleToDelete, setScheduleToDelete] =
    useState<OrganizationScanScheduleResponse | null>(null);

  const canManageAllProjects = roleSatisfies(
    effectiveOrgRole(me, organization.id),
    "security_lead",
  );
  const {
    projectsQuery,
    schedulesQuery,
    previewMutation,
    saveMutation,
    toggleMutation,
    deleteMutation,
  } = useOrganizationScanSchedules(organization);
  const projects = projectsQuery.data ?? [];
  const schedules = schedulesQuery.data ?? [];
  const manageableProjects = projects.filter((project) =>
    roleSatisfies(
      effectiveProjectRole(me, organization.id, project.id),
      "security_lead",
    ),
  );
  const editingSchedule = schedules.find((schedule) => schedule.id === editingId) ?? null;

  function resetForm() {
    setEditingId(null);
    setCronExpr("0 2 * * *");
    setTimezone("UTC");
    setScope("selected");
    setProjectSearch("");
    setSelectedProjectIds([]);
    setPreview(null);
  }

  function startEditing(schedule: OrganizationScanScheduleResponse) {
    setEditingId(schedule.id);
    setCronExpr(schedule.cron_expr);
    setTimezone(schedule.timezone);
    setScope(schedule.all_projects ? "all" : "selected");
    setSelectedProjectIds(schedule.all_projects ? [] : schedule.project_ids);
    setPreview(null);
    setFeedback(null);
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setFeedback(null);
    if (scope === "selected" && selectedProjectIds.length === 0) {
      setFeedback({ kind: "err", text: "Sélectionnez au moins un projet." });
      return;
    }
    const payload: OrganizationScanScheduleRequest = {
      all_projects: scope === "all",
      project_ids: scope === "all" ? [] : selectedProjectIds,
      cron_expr: cronExpr.trim(),
      timezone: timezone.trim() || "UTC",
      ref_kind: editingSchedule?.ref_kind ?? "branch",
      ref_name: editingSchedule?.ref_short_name ?? null,
      pillars: editingSchedule?.pillars ?? ["sast", "sca", "secrets"],
      enabled: editingSchedule?.enabled ?? true,
    };
    saveMutation.mutate(
      { scheduleId: editingId, payload },
      {
        onSuccess: () => {
          const wasEditing = Boolean(editingId);
          resetForm();
          setFeedback({
            kind: "ok",
            text: wasEditing ? "Planification organisationnelle mise à jour." : "Planification créée.",
          });
        },
        onError: (error) =>
          setFeedback({
            kind: "err",
            text: messageFromError(error, "Impossible d’enregistrer la planification."),
          }),
      },
    );
  }

  function previewSchedule() {
    previewMutation.mutate(
      { cronExpr: cronExpr.trim(), timezone: timezone.trim() || "UTC" },
      {
        onSuccess: (result) => {
          setPreview(result);
          setFeedback(null);
        },
        onError: (error) => {
          setPreview(null);
          setFeedback({ kind: "err", text: messageFromError(error, "Expression cron invalide.") });
        },
      },
    );
  }

  function toggleProject(projectId: string) {
    setSelectedProjectIds((current) =>
      current.includes(projectId)
        ? current.filter((id) => id !== projectId)
        : [...current, projectId],
    );
  }

  return (
    <div
      data-testid="organization-scan-schedules-tab"
      style={{ display: "flex", flexDirection: "column", gap: 14, fontSize: 12 }}
    >
      {(projectsQuery.isError || schedulesQuery.isError) && (
        <p role="alert">
          {projectsQuery.isError
            ? "Impossible de charger les projets de cette organisation."
            : "Impossible de charger ses planifications."}
        </p>
      )}
      <OrganizationScanScheduleForm
        editing={Boolean(editingId)}
        canManageAllProjects={canManageAllProjects}
        manageableProjects={manageableProjects}
        projectsLoading={projectsQuery.isPending}
        projectsError={projectsQuery.isError}
        cronExpr={cronExpr}
        timezone={timezone}
        scope={scope}
        projectSearch={projectSearch}
        selectedProjectIds={selectedProjectIds}
        preview={preview}
        previewPending={previewMutation.isPending}
        savePending={saveMutation.isPending}
        canSave={
          !projectsQuery.isPending &&
          !projectsQuery.isError &&
          (scope === "all" || selectedProjectIds.length > 0)
        }
        feedback={feedback}
        onCronChange={(value) => {
          setCronExpr(value);
          setPreview(null);
        }}
        onTimezoneChange={(value) => {
          setTimezone(value);
          setPreview(null);
        }}
        onScopeChange={setScope}
        onProjectSearchChange={setProjectSearch}
        onToggleProject={toggleProject}
        onPreview={previewSchedule}
        onCancel={resetForm}
        onSubmit={submit}
      />
      <OrganizationScanScheduleList
        schedules={schedules}
        projects={projects}
        isLoading={schedulesQuery.isPending}
        isError={schedulesQuery.isError}
        isToggling={toggleMutation.isPending}
        scheduleToDelete={scheduleToDelete}
        deleting={deleteMutation.isPending}
        onEdit={startEditing}
        onToggle={(schedule) =>
          toggleMutation.mutate(schedule, {
            onError: (error) =>
              setFeedback({
                kind: "err",
                text: messageFromError(error, "Impossible de modifier la planification."),
              }),
          })
        }
        onDeleteRequest={setScheduleToDelete}
        onDeleteCancel={() => setScheduleToDelete(null)}
        onDeleteConfirm={() => {
          if (!scheduleToDelete) return;
          deleteMutation.mutate(scheduleToDelete, {
            onSuccess: () => {
              if (scheduleToDelete.id === editingId) resetForm();
              setScheduleToDelete(null);
            },
            onError: (error) => {
              setScheduleToDelete(null);
              setFeedback({
                kind: "err",
                text: messageFromError(error, "Impossible de supprimer la planification."),
              });
            },
          });
        }}
      />
    </div>
  );
}
