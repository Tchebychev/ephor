import { useMemo } from "react";
import { useQuery } from "@tanstack/react-query";

import { api } from "../../api/client";
import type { IntegrationHealthResponse } from "../../types/domain";

export function useIntegrationHealth(organizationSlug: string) {
  const query = useQuery({
    queryKey: ["integration-health", organizationSlug],
    queryFn: () => api.listIntegrationHealth(organizationSlug),
    refetchInterval: 30_000,
  });

  const healthById = useMemo(() => {
    const result = new Map<string, IntegrationHealthResponse>();
    for (const entry of query.data ?? []) result.set(entry.integration_id, entry);
    return result;
  }, [query.data]);

  return {
    ...query,
    healthById,
    unavailable: query.isError && (!query.data || query.data.length === 0),
  };
}
