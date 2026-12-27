import { ApiClientError } from "../../api/client";

export function PublicRepositoryImportFeedback({
  error,
  projectsLoading,
  projectsError,
}: {
  error: unknown;
  projectsLoading: boolean;
  projectsError: boolean;
}) {
  const message =
    error instanceof ApiClientError || error instanceof Error
      ? error.message
      : error
        ? "Impossible de vérifier ou importer le dépôt public."
        : null;

  return (
    <>
      {message && (
        <p role="alert" style={{ margin: 0, color: "var(--st-open-fg)", fontSize: 12 }}>
          {message}
        </p>
      )}
      {projectsLoading && (
        <p role="status" style={{ margin: 0, color: "var(--text-muted)", fontSize: 12 }}>
          Vérification des projets existants…
        </p>
      )}
      {projectsError && (
        <p role="alert" style={{ margin: 0, color: "var(--st-open-fg)", fontSize: 12 }}>
          Impossible de vérifier l’unicité des slugs de projet.
        </p>
      )}
    </>
  );
}
