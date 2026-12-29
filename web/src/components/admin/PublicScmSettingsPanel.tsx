import { useState } from "react";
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
  const [githubToken, setGithubToken] = useState("");
  const [gitlabToken, setGitlabToken] = useState("");
  const [clearGithubToken, setClearGithubToken] = useState(false);
  const [clearGitlabToken, setClearGitlabToken] = useState(false);
  const [feedback, setFeedback] = useState<{ kind: "ok" | "error"; message: string } | null>(
    null,
  );
  const providerName = provider === "github" ? "GitHub" : "GitLab";

  const updateMutation = useMutation({
    mutationFn: () => {
      const payload: UpdatePublicScmSettingsRequest = {};
      if (githubToken.trim()) payload.github_token = githubToken;
      if (gitlabToken.trim()) payload.gitlab_token = gitlabToken;
      if (clearGithubToken) payload.clear_github_token = true;
      if (clearGitlabToken) payload.clear_gitlab_token = true;
      return api.updatePublicScmSettings(organization.slug, payload);
    },
    onSuccess: (updated) => {
      const tokenCleared = provider === "github" ? clearGithubToken : clearGitlabToken;
      setFeedback({
        kind: "ok",
        message: tokenCleared
          ? `Token ${providerName} supprimé.`
          : `Token ${providerName} enregistré.`,
      });
      setGithubToken("");
      setGitlabToken("");
      setClearGithubToken(false);
      setClearGitlabToken(false);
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
    <div data-testid="public-scm-settings-card">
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
          githubToken={githubToken}
          gitlabToken={gitlabToken}
          clearGithubToken={clearGithubToken}
          clearGitlabToken={clearGitlabToken}
          feedback={feedback}
          pending={updateMutation.isPending || isLoading || isError}
          onGithubTokenChange={(value) => {
            setGithubToken(value);
          }}
          onGitlabTokenChange={(value) => {
            setGitlabToken(value);
          }}
          onClearGithubTokenChange={(clear) => {
            setClearGithubToken(clear);
            setGithubToken("");
          }}
          onClearGitlabTokenChange={(clear) => {
            setClearGitlabToken(clear);
            setGitlabToken("");
          }}
          onSubmit={(event) => {
            event.preventDefault();
            setFeedback(null);
            updateMutation.mutate();
          }}
        />
      )}
    </div>
  );
}
