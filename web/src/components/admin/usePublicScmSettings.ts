import { useQuery } from "@tanstack/react-query";

import { api } from "../../api/client";

export function usePublicScmSettings(organizationSlug: string, enabled: boolean) {
  return useQuery({
    queryKey: ["public-scm-settings", organizationSlug],
    queryFn: () => api.getPublicScmSettings(organizationSlug),
    enabled,
    retry: false,
    refetchInterval: 30_000,
  });
}
