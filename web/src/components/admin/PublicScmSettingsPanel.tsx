import { useEffect, useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";

import { api, ApiClientError } from "../../api/client";
import type {
  Organization,
  PublicScmProvider,
  PublicScmSettingsResponse,
  UpdatePublicScmSettingsRequest,
} from "../../types/domain";
import { PublicScmSettingsForm } from "./PublicScmSettingsForm";

export function PublicScmSettingsPanel({
  organization,
  provider,
  settings,
  isLoading,
  isError,
}: {
  organization: Organization;
  provider: PublicScmProvider;
  settings: PublicScmSettingsResponse | undefined;
  isLoading: boolean;
  isError: boolean;
}) {
  const queryClient = useQueryClient();
  const [cacheTtl, setCacheTtl] = useState("600");
  const [maxActiveJobs, setMaxActiveJobs] = useState("0");
  const [githubToken, setGithubToken] = useState("");
  const [gitlabToken, setGitlabToken] = useState("");
  const [clearGithubToken, setClearGithubToken] = useState(false);
  const [clearGitlabToken, setClearGitlabToken] = useState(false);
  const [isDirty, setIsDirty] = useState(false);
  const [feedback, setFeedback] = useState<{ kind: "ok" | "error"; message: string } | null>(
    null,
  );

  useEffect(() => {
    if (!settings || isDirty) return;
    setCacheTtl(String(settings.inventory_cache_ttl_secs));
    setMaxActiveJobs(String(settings.max_active_scan_jobs));
  }, [settings?.inventory_cache_ttl_secs, settings?.max_active_scan_jobs, isDirty]);

  const cacheTtlValue = Number(cacheTtl);
  const maxActiveJobsValue = Number(maxActiveJobs);

  const updateMutation = useMutation({
    mutationFn: () => {
      const payload: UpdatePublicScmSettingsRequest = {
        inventory_cache_ttl_secs: cacheTtlValue,
        max_active_scan_jobs: maxActiveJobsValue,
      };
      if (githubToken.trim()) payload.github_token = githubToken;
      if (gitlabToken.trim()) payload.gitlab_token = gitlabToken;
      if (clearGithubToken) payload.clear_github_token = true;
      if (clearGitlabToken) payload.clear_gitlab_token = true;
      return api.updatePublicScmSettings(organization.slug, payload);
    },
    onSuccess: (updated) => {
      setFeedback({ kind: "ok", message: "Paramètres des dépôts publics enregistrés." });
      setGithubToken("");
      setGitlabToken("");
      setClearGithubToken(false);
      setClearGitlabToken(false);
      setIsDirty(false);
      queryClient.setQueryData(["public-scm-settings", organization.slug], updated);
      void queryClient.invalidateQueries({ queryKey: ["projects", organization.slug] });
    },
    onError: (error) => {
      setFeedback({
        kind: "error",
        message:
          error instanceof ApiClientError || error instanceof Error
            ? error.message
            : "Impossible d’enregistrer les paramètres.",
      });
    },
  });

  return (
    <section className="cc-card" data-testid="public-scm-settings-card">
      <div style={{ display: "flex", justifyContent: "space-between", gap: 12, flexWrap: "wrap" }}>
        <div>
          <h2 style={{ margin: 0, fontSize: 14, color: "var(--text-strong)" }}>
            Dépôts publics {provider === "github" ? "GitHub" : "GitLab"}
          </h2>
          <p style={{ margin: "5px 0 0", color: "var(--text-muted)", fontSize: 12 }}>
            Les paramètres sont partagés entre GitHub et GitLab. Une limite de 0 signifie illimitée;
            le nombre de scans réellement exécutés en parallèle dépend des workers. Le jeton
            facultatif ci-dessous sert uniquement aux appels API en lecture; les fetch Git restent
            anonymes.
          </p>
        </div>
      </div>

      {isLoading && (
        <p role="status" style={{ color: "var(--text-muted)", fontSize: 12 }}>
          Chargement des paramètres…
        </p>
      )}
      {isError && (
        <p role="alert" style={{ color: "var(--st-open-fg)", fontSize: 12 }}>
          Impossible de lire les paramètres des dépôts publics.
        </p>
      )}
      {settings && (
        <PublicScmSettingsForm
          settings={settings}
          provider={provider}
          cacheTtl={cacheTtl}
          maxActiveJobs={maxActiveJobs}
          githubToken={githubToken}
          gitlabToken={gitlabToken}
          clearGithubToken={clearGithubToken}
          clearGitlabToken={clearGitlabToken}
          feedback={feedback}
          pending={updateMutation.isPending || isLoading || isError}
          onCacheTtlChange={(value) => {
            setCacheTtl(value);
            setIsDirty(true);
          }}
          onMaxActiveJobsChange={(value) => {
            setMaxActiveJobs(value);
            setIsDirty(true);
          }}
          onGithubTokenChange={(value) => {
            setGithubToken(value);
            setIsDirty(true);
          }}
          onGitlabTokenChange={(value) => {
            setGitlabToken(value);
            setIsDirty(true);
          }}
          onClearGithubTokenChange={(clear) => {
            setClearGithubToken(clear);
            setGithubToken("");
            setIsDirty(true);
          }}
          onClearGitlabTokenChange={(clear) => {
            setClearGitlabToken(clear);
            setGitlabToken("");
            setIsDirty(true);
          }}
          onSubmit={(event) => {
            event.preventDefault();
            setFeedback(null);
            updateMutation.mutate();
          }}
        />
      )}
    </section>
  );
}
