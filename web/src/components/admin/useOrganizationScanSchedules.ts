import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { api } from "../../api/client";
import type { Organization } from "../../types/domain";
import type {
  OrganizationScanScheduleRequest,
  OrganizationScanScheduleResponse,
} from "../../types/domain";

function requestFromSchedule(
  schedule: OrganizationScanScheduleResponse,
  enabled = schedule.enabled,
): OrganizationScanScheduleRequest {
  return {
    all_projects: schedule.all_projects,
    project_ids: schedule.all_projects ? [] : schedule.project_ids,
    cron_expr: schedule.cron_expr,
    timezone: schedule.timezone,
    ref_kind: schedule.ref_kind,
    ref_name: schedule.ref_short_name,
    pillars: schedule.pillars,
    enabled,
  };
}

export function useOrganizationScanSchedules(organization: Organization) {
  const queryClient = useQueryClient();
  const schedulesQuery = useQuery({
    queryKey: ["organization-scan-schedules", organization.slug],
    queryFn: () => api.listOrganizationScanSchedules(organization.slug),
  });
  const projectsQuery = useQuery({
    queryKey: ["projects", organization.slug],
    queryFn: () => api.listProjects(organization.slug),
  });

  const invalidateSchedules = () => {
    void queryClient.invalidateQueries({
      queryKey: ["organization-scan-schedules", organization.slug],
    });
  };
  const previewMutation = useMutation({
    mutationFn: ({ cronExpr, timezone }: { cronExpr: string; timezone: string }) =>
      api.previewScanSchedule(organization.slug, { cron_expr: cronExpr, timezone }),
  });
  const saveMutation = useMutation({
    mutationFn: ({
      scheduleId,
      payload,
    }: {
      scheduleId: string | null;
      payload: OrganizationScanScheduleRequest;
    }) =>
      scheduleId
        ? api.updateOrganizationScanSchedule(organization.slug, scheduleId, payload)
        : api.createOrganizationScanSchedule(organization.slug, payload),
    onSuccess: () => {
      invalidateSchedules();
      void queryClient.invalidateQueries({ queryKey: ["project-scan-schedules"] });
    },
  });
  const toggleMutation = useMutation({
    mutationFn: (schedule: OrganizationScanScheduleResponse) =>
      api.updateOrganizationScanSchedule(
        organization.slug,
        schedule.id,
        requestFromSchedule(schedule, !schedule.enabled),
      ),
    onSuccess: invalidateSchedules,
  });
  const deleteMutation = useMutation({
    mutationFn: (schedule: OrganizationScanScheduleResponse) =>
      api.deleteOrganizationScanSchedule(organization.slug, schedule.id),
    onSuccess: invalidateSchedules,
  });

  return {
    projectsQuery,
    schedulesQuery,
    previewMutation,
    saveMutation,
    toggleMutation,
    deleteMutation,
  };
}
