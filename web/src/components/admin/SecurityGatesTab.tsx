import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus } from "lucide-react";

import { api, ApiClientError } from "../../api/client";
import type { AdminTabProps } from "../../extensions/registry";
import type { CreateSecurityGateRequest, SecurityGateResponse } from "../../types/domain";
import { ConfirmDialog } from "../ConfirmDialog";
import { SecurityGateCard } from "./SecurityGateCard";
import { SecurityGateDefaultSelector } from "./SecurityGateDefaultSelector";
import { SecurityGateEditorModal } from "./SecurityGateEditorModal";

function errorMessage(error: unknown): string {
  return error instanceof ApiClientError || error instanceof Error
    ? error.message
    : "Une erreur est survenue pendant la gestion des Security Gates.";
}

export function SecurityGatesTab({ organization }: AdminTabProps) {
  const queryClient = useQueryClient();
  const [selectedDefaultId, setSelectedDefaultId] = useState(organization.default_security_gate_id);
  const [editorOpen, setEditorOpen] = useState(false);
  const [editingGate, setEditingGate] = useState<SecurityGateResponse | null>(null);
  const [gateToDelete, setGateToDelete] = useState<SecurityGateResponse | null>(null);
  const [editorError, setEditorError] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ message: string; isError: boolean } | null>(null);

  const gatesQuery = useQuery({
    queryKey: ["security-gates", organization.slug],
    queryFn: () => api.listSecurityGates(organization.slug),
  });
  const gates = gatesQuery.data ?? [];

  useEffect(() => {
    setSelectedDefaultId(organization.default_security_gate_id);
  }, [organization.id, organization.default_security_gate_id]);

  function invalidateGateData() {
    void queryClient.invalidateQueries({ queryKey: ["security-gates", organization.slug] });
    void queryClient.invalidateQueries({ queryKey: ["organizations"] });
    void queryClient.invalidateQueries({ queryKey: ["projects", organization.slug] });
  }

  const defaultMutation = useMutation({
    mutationFn: () => api.setDefaultSecurityGate(organization.slug, selectedDefaultId),
    onSuccess: ({ default_security_gate_id: defaultGateId }) => {
      setSelectedDefaultId(defaultGateId);
      setFeedback({ message: "Security Gate par défaut mise à jour.", isError: false });
      invalidateGateData();
    },
    onError: (error) => setFeedback({ message: errorMessage(error), isError: true }),
  });

  const saveMutation = useMutation({
    mutationFn: (payload: CreateSecurityGateRequest) =>
      editingGate
        ? api.updateSecurityGate(organization.slug, editingGate.id, payload)
        : api.createSecurityGate(organization.slug, payload),
    onSuccess: () => {
      setEditorOpen(false);
      setEditingGate(null);
      setEditorError(null);
      setFeedback({ message: "Security Gate enregistrée.", isError: false });
      invalidateGateData();
    },
    onError: (error) => setEditorError(errorMessage(error)),
  });

  const deleteMutation = useMutation({
    mutationFn: (gateId: string) => api.deleteSecurityGate(organization.slug, gateId),
    onSuccess: () => {
      setGateToDelete(null);
      setFeedback({ message: "Security Gate supprimée.", isError: false });
      invalidateGateData();
    },
    onError: (error) => setFeedback({ message: errorMessage(error), isError: true }),
  });

  function openCreateEditor() {
    setEditingGate(null);
    setEditorError(null);
    setEditorOpen(true);
  }

  function openEditEditor(gate: SecurityGateResponse) {
    setEditingGate(gate);
    setEditorError(null);
    setEditorOpen(true);
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }} data-testid="security-gates-admin">
      <section className="cc-card">
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "flex-start",
            gap: 14,
            flexWrap: "wrap",
          }}
        >
          <div>
            <h2 style={{ margin: 0, fontSize: 14, color: "var(--text-strong)" }}>
              Security Gates de {organization.name}
            </h2>
            <p style={{ margin: "6px 0 0", fontSize: 12, color: "var(--text-muted)" }}>
              Chaque Gate combine ses conditions en ET ou OU et évalue les alertes ouvertes et non triées.
            </p>
          </div>
          <button
            type="button"
            className="cc-btn cc-btn-primary"
            data-testid="open-security-gate-create"
            disabled={gatesQuery.isLoading || gatesQuery.isError}
            onClick={openCreateEditor}
          >
            <Plus size={13} /> Nouvelle Security Gate
          </button>
        </div>

        {feedback && (
          <p
            role={feedback.isError ? "alert" : "status"}
            className="cc-wizard-feedback"
            style={{ marginBottom: 0 }}
          >
            {feedback.message}
          </p>
        )}
        {gatesQuery.isLoading && (
          <p
            role="status"
            aria-busy="true"
            style={{ color: "var(--text-muted)", fontSize: 12 }}
          >
            Chargement des Security Gates…
          </p>
        )}
        {gatesQuery.isError && (
          <p role="alert" className="cc-wizard-feedback">
            {errorMessage(gatesQuery.error)}
          </p>
        )}
        {!gatesQuery.isLoading && !gatesQuery.isError && gates.length === 0 && (
          <p role="status" style={{ color: "var(--text-muted)", fontSize: 12 }}>
            Aucune Security Gate disponible.
          </p>
        )}

        {gates.length > 0 && (
          <>
            <SecurityGateDefaultSelector
              gates={gates}
              selectedGateId={selectedDefaultId}
              currentGateId={organization.default_security_gate_id}
              saving={defaultMutation.isPending}
              onSelect={setSelectedDefaultId}
              onSave={() => {
                setFeedback(null);
                defaultMutation.mutate();
              }}
            />

            <div style={{ display: "flex", flexDirection: "column", gap: 10, marginTop: 14 }}>
              {gates.map((gate) => (
                <SecurityGateCard
                  key={gate.id}
                  gate={gate}
                  deleting={deleteMutation.isPending}
                  onEdit={() => openEditEditor(gate)}
                  onDelete={() => setGateToDelete(gate)}
                />
              ))}
            </div>
          </>
        )}
      </section>

      <SecurityGateEditorModal
        open={editorOpen}
        gate={editingGate}
        saving={saveMutation.isPending}
        error={editorError}
        onClose={() => {
          if (!saveMutation.isPending) setEditorOpen(false);
        }}
        onSave={(payload) => {
          setEditorError(null);
          saveMutation.mutate(payload);
        }}
      />

      <ConfirmDialog
        open={Boolean(gateToDelete)}
        title="Supprimer la Security Gate ?"
        description={
          gateToDelete ? (
            <>
              La Security Gate <strong>{gateToDelete.name}</strong> sera définitivement supprimée.
            </>
          ) : null
        }
        confirmLabel="Supprimer"
        pendingLabel="Suppression…"
        pending={deleteMutation.isPending}
        onCancel={() => setGateToDelete(null)}
        onConfirm={() => {
          if (gateToDelete) deleteMutation.mutate(gateToDelete.id);
        }}
      />
    </div>
  );
}
