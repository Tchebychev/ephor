import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Pencil, Plug, Plus, Trash2 } from "lucide-react";

import { api, ApiClientError } from "../../api/client";
import type { AdminTabProps } from "../../extensions/registry";
import type { RegistryEcosystem, RegistryResponse } from "../../types/domain";
import { formatTimestamp } from "../../types/domain";
import { ConfirmDialog } from "../ConfirmDialog";
import { AdminListWithDetails } from "./AdminListWithDetails";
import { AdminModal } from "./AdminModal";

const ECOSYSTEM_LABELS: Record<RegistryEcosystem, string> = {
  maven: "Maven / Gradle",
  go: "Go (GOPROXY)",
};

const PUBLIC_PRESETS: { ecosystem: RegistryEcosystem; name: string; url: string }[] = [
  { ecosystem: "maven", name: "central", url: "https://repo.maven.apache.org/maven2/" },
  { ecosystem: "go", name: "golang-proxy", url: "https://proxy.golang.org/" },
];

interface Draft {
  ecosystem: RegistryEcosystem;
  name: string;
  url: string;
  username: string;
  password: string;
  clearPassword: boolean;
}

const EMPTY_DRAFT: Draft = {
  ecosystem: "maven",
  name: "",
  url: "",
  username: "",
  password: "",
  clearPassword: false,
};

function errorMessage(error: unknown, fallback: string): string {
  return error instanceof ApiClientError ? error.message : fallback;
}

export function RegistriesTab({ organization }: AdminTabProps) {
  const queryClient = useQueryClient();
  const queryKey = ["registries", organization.slug];
  const registriesQuery = useQuery({
    queryKey,
    queryFn: () => api.listRegistries(organization.slug),
  });
  const registries = registriesQuery.data?.registries ?? [];

  const [editor, setEditor] = useState<{ registry: RegistryResponse | null } | null>(null);
  const [draft, setDraft] = useState<Draft>(EMPTY_DRAFT);
  const [formError, setFormError] = useState<string | null>(null);
  const [toDelete, setToDelete] = useState<RegistryResponse | null>(null);
  const [feedback, setFeedback] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [pendingResolution, setPendingResolution] = useState<boolean | null>(null);

  const refresh = () => void queryClient.invalidateQueries({ queryKey });

  const resolutionMutation = useMutation({
    mutationFn: (enabled: boolean) => api.setRegistryResolution(organization.slug, enabled),
    onSuccess: (updated) => queryClient.setQueryData(queryKey, updated),
    onError: (error) =>
      setFeedback({ kind: "err", text: errorMessage(error, "Impossible de modifier la résolution.") }),
    onSettled: () => setPendingResolution(null),
  });

  const saveMutation = useMutation({
    mutationFn: () => {
      const registry = editor?.registry;
      const username = draft.username.trim() || null;
      const password = draft.password || null;
      return registry
        ? api.updateRegistry(organization.slug, registry.id, {
            name: draft.name.trim(),
            url: draft.url.trim(),
            username,
            password,
            clear_password: draft.clearPassword,
          })
        : api.createRegistry(organization.slug, {
            ecosystem: draft.ecosystem,
            name: draft.name.trim(),
            url: draft.url.trim(),
            username,
            password,
          });
    },
    onSuccess: (saved) => {
      setEditor(null);
      setFeedback({ kind: "ok", text: `Registre « ${saved.name} » enregistré.` });
      refresh();
    },
    onError: (error) =>
      setFormError(errorMessage(error, "Impossible d’enregistrer le registre.")),
  });

  const testMutation = useMutation({
    mutationFn: (registry: RegistryResponse) => api.testRegistry(organization.slug, registry.id),
    onSuccess: (result, registry) =>
      setFeedback(
        result.ok
          ? { kind: "ok", text: `${registry.name} : connexion réussie.` }
          : { kind: "err", text: `${registry.name} : échec de la connexion (${result.message}).` },
      ),
    onError: (error) =>
      setFeedback({ kind: "err", text: errorMessage(error, "Échec du test de connexion.") }),
  });

  const deleteMutation = useMutation({
    mutationFn: (registry: RegistryResponse) => api.deleteRegistry(organization.slug, registry.id),
    onSuccess: (_data, registry) => {
      setToDelete(null);
      setFeedback({ kind: "ok", text: `Registre « ${registry.name} » supprimé.` });
      refresh();
    },
    onError: (error) => {
      setToDelete(null);
      setFeedback({ kind: "err", text: errorMessage(error, "Échec de la suppression.") });
    },
  });

  function openEditor(registry: RegistryResponse | null) {
    setDraft(
      registry
        ? {
            ecosystem: registry.ecosystem,
            name: registry.name,
            url: registry.url,
            username: registry.username ?? "",
            password: "",
            clearPassword: false,
          }
        : EMPTY_DRAFT,
    );
    setFormError(null);
    setEditor({ registry });
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setFormError(null);
    saveMutation.mutate();
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }} data-testid="registries-tab">
      <section className="cc-card">
        <label style={{ display: "flex", alignItems: "flex-start", gap: 8, fontSize: 13 }}>
          <input
            type="checkbox"
            data-testid="registry-resolution-toggle"
            checked={pendingResolution ?? registriesQuery.data?.resolution_enabled ?? false}
            disabled={!registriesQuery.data || resolutionMutation.isPending}
            onChange={(event) => {
              setPendingResolution(event.target.checked);
              resolutionMutation.mutate(event.target.checked);
            }}
          />
          <span>
            Résoudre les dépendances Maven, Gradle et Go pendant les ScanJobs
            <span style={{ display: "block", fontSize: 11.5, color: "var(--text-muted)" }}>
              Désactivé par défaut. Seuls les registres ci-dessous sont contactés, et aucun outil de
              build n’est exécuté.
            </span>
          </span>
        </label>
      </section>

      {feedback && (
        <div role="status" className={`cc-conn-detail cc-conn-detail-${feedback.kind === "ok" ? "ok" : "error"}`} data-testid="registry-feedback">
          {feedback.text}
        </div>
      )}

      <section className="cc-card">
        <div className="cc-admin-section-header">
          <h3 style={{ margin: 0, fontSize: 14, color: "var(--text-strong)" }}>
            Registres de paquets ({registries.length})
          </h3>
          <button
            type="button"
            className="cc-btn cc-btn-primary"
            data-testid="add-registry-btn"
            onClick={() => openEditor(null)}
          >
            <Plus size={13} /> Ajouter un registre
          </button>
        </div>
        {registriesQuery.isError ? (
          <div role="alert">Impossible de charger les registres.</div>
        ) : (
          <AdminListWithDetails
            listLabel="Registres configurés"
            emptyMessage="Aucun registre configuré : la résolution ne contacte aucun serveur."
            items={registries.map((registry) => ({
              id: registry.id,
              testId: `registry-details-${registry.name}`,
              selectorTestId: `registry-select-${registry.name}`,
              name: registry.name,
              kind: ECOSYSTEM_LABELS[registry.ecosystem],
              subtitle: registry.url,
              summary: registry.has_password
                ? "Authentifié (mot de passe chiffré)"
                : "Accès anonyme",
              statusLabel: ECOSYSTEM_LABELS[registry.ecosystem],
              statusTone: "muted" as const,
              details: [
                { label: "URL", value: registry.url },
                { label: "Utilisateur", value: registry.username ?? "—" },
                { label: "Mis à jour", value: formatTimestamp(registry.updated_at) },
              ],
            }))}
            renderActions={(item) => {
              const registry = registries.find((candidate) => candidate.id === item.id);
              if (!registry) return null;
              return (
                <>
                  <button
                    type="button"
                    className="cc-btn"
                    data-testid={`test-registry-${registry.name}`}
                    disabled={testMutation.isPending}
                    onClick={() => testMutation.mutate(registry)}
                  >
                    <Plug size={12} /> Tester
                  </button>
                  <button
                    type="button"
                    className="cc-btn"
                    data-testid={`edit-registry-${registry.name}`}
                    onClick={() => openEditor(registry)}
                  >
                    <Pencil size={12} /> Modifier
                  </button>
                  <button
                    type="button"
                    className="cc-btn cc-btn-danger"
                    data-testid={`delete-registry-${registry.name}`}
                    onClick={() => setToDelete(registry)}
                  >
                    <Trash2 size={12} /> Supprimer
                  </button>
                </>
              );
            }}
          />
        )}
      </section>

      <AdminModal
        open={editor !== null}
        title={editor?.registry ? `Modifier ${editor.registry.name}` : "Ajouter un registre"}
        description="Le mot de passe ou jeton est chiffré et n’est jamais réaffiché."
        onClose={() => setEditor(null)}
        busy={saveMutation.isPending}
        testId="registry-editor-modal"
      >
        <form className="cc-project-editor-form" onSubmit={submit}>
          {!editor?.registry && (
            <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
              {PUBLIC_PRESETS.map((preset) => (
                <button
                  key={preset.name}
                  type="button"
                  className="cc-chip"
                  onClick={() => setDraft({ ...draft, ...preset })}
                >
                  Préremplir : {preset.name}
                </button>
              ))}
            </div>
          )}
          <div className="cc-project-editor-fields">
            <label className="cc-wizard-field">
              <span>Type</span>
              <select
                className="cc-input"
                data-testid="registry-ecosystem-select"
                value={draft.ecosystem}
                disabled={Boolean(editor?.registry)}
                onChange={(event) =>
                  setDraft({ ...draft, ecosystem: event.target.value as RegistryEcosystem })
                }
              >
                <option value="maven">{ECOSYSTEM_LABELS.maven}</option>
                <option value="go">{ECOSYSTEM_LABELS.go}</option>
              </select>
            </label>
            <label className="cc-wizard-field">
              <span>
                {draft.ecosystem === "maven" ? "Identifiant (id du dépôt Maven)" : "Nom"}
              </span>
              <input
                className="cc-input font-mono"
                data-testid="registry-name-input"
                value={draft.name}
                pattern="[A-Za-z0-9._\-]+"
                onChange={(event) => setDraft({ ...draft, name: event.target.value })}
                required
              />
            </label>
            <label className="cc-wizard-field">
              <span>URL</span>
              <input
                type="url"
                className="cc-input font-mono"
                data-testid="registry-url-input"
                value={draft.url}
                onChange={(event) => setDraft({ ...draft, url: event.target.value })}
                required
              />
            </label>
            <label className="cc-wizard-field">
              <span>Utilisateur (facultatif)</span>
              <input
                className="cc-input"
                data-testid="registry-username-input"
                autoComplete="off"
                value={draft.username}
                onChange={(event) => setDraft({ ...draft, username: event.target.value })}
              />
            </label>
            <label className="cc-wizard-field">
              <span>Mot de passe ou jeton (facultatif)</span>
              <input
                type="password"
                className="cc-input"
                data-testid="registry-password-input"
                autoComplete="new-password"
                placeholder={editor?.registry?.has_password ? "Laisser vide pour conserver" : ""}
                value={draft.password}
                disabled={draft.clearPassword}
                onChange={(event) => setDraft({ ...draft, password: event.target.value })}
              />
            </label>
            {editor?.registry?.has_password && (
              <label style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 12 }}>
                <input
                  type="checkbox"
                  checked={draft.clearPassword}
                  onChange={(event) =>
                    setDraft({ ...draft, clearPassword: event.target.checked, password: "" })
                  }
                />
                Supprimer le mot de passe enregistré
              </label>
            )}
          </div>
          {formError && (
            <p className="cc-wizard-feedback" role="alert" data-testid="registry-editor-error">
              {formError}
            </p>
          )}
          <div className="cc-dialog-actions">
            <button
              type="button"
              className="cc-btn"
              onClick={() => setEditor(null)}
              disabled={saveMutation.isPending}
            >
              Annuler
            </button>
            <button
              type="submit"
              className="cc-btn cc-btn-primary"
              data-testid="save-registry-btn"
              disabled={saveMutation.isPending}
            >
              {saveMutation.isPending ? "Enregistrement…" : "Enregistrer"}
            </button>
          </div>
        </form>
      </AdminModal>

      <ConfirmDialog
        open={toDelete !== null}
        title="Supprimer le registre"
        description={`Le registre « ${toDelete?.name ?? ""} » et son mot de passe seront supprimés.`}
        confirmLabel="Supprimer"
        pending={deleteMutation.isPending}
        onCancel={() => setToDelete(null)}
        onConfirm={() => toDelete && deleteMutation.mutate(toDelete)}
      />
    </div>
  );
}
