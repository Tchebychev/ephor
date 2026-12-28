import { useEffect, useState } from "react";

import type { ScanJobLogResponse, ScanJobStatus } from "../types/domain";

type StreamState =
  | { kind: "connecting" }
  | { kind: "live" }
  | { kind: "reconnecting" }
  | { kind: "complete"; status: ScanJobStatus }
  | { kind: "error"; message: string };

function isScanJobLogResponse(value: unknown): value is ScanJobLogResponse {
  if (typeof value !== "object" || value === null) return false;
  const record = value as Record<string, unknown>;
  return (
    typeof record.id === "string" &&
    /^\d+$/.test(record.id) &&
    typeof record.created_at === "string" &&
    (record.level === "info" || record.level === "warning" || record.level === "error") &&
    typeof record.message === "string"
  );
}

function terminalStatus(value: unknown): ScanJobStatus | null {
  return value === "succeeded" || value === "failed" || value === "cancelled" ? value : null;
}

function connectionMessage(state: StreamState): string {
  switch (state.kind) {
    case "connecting":
      return "Connexion au flux des logs…";
    case "live":
      return "En direct";
    case "reconnecting":
      return "Connexion interrompue ; reconnexion automatique…";
    case "complete":
      return state.status === "succeeded"
        ? "Analyse terminée."
        : state.status === "failed"
          ? "Analyse échouée."
          : "Analyse annulée.";
    case "error":
      return state.message;
  }
}

export function useScanJobLogs(
  organizationSlug: string,
  projectSlug: string,
  jobId: string,
) {
  const [entries, setEntries] = useState<ScanJobLogResponse[]>([]);
  const [streamState, setStreamState] = useState<StreamState>({ kind: "connecting" });

  useEffect(() => {
    setEntries([]);
    setStreamState({ kind: "connecting" });
    const url = `/api/v1/organizations/${encodeURIComponent(organizationSlug)}/projects/${encodeURIComponent(projectSlug)}/scan-jobs/${encodeURIComponent(jobId)}/logs`;
    const source = new EventSource(url);
    let disposed = false;
    const fail = (message: string) => {
      if (disposed) return;
      source.close();
      setStreamState({ kind: "error", message });
    };

    source.addEventListener("open", () => {
      if (!disposed) setStreamState({ kind: "live" });
    });
    source.addEventListener("log", (event: Event) => {
      if (!(event instanceof MessageEvent) || typeof event.data !== "string") {
        fail("Le flux a renvoyé un événement de log invalide.");
        return;
      }

      let payload: unknown;
      try {
        payload = JSON.parse(event.data);
      } catch {
        fail("Le flux a renvoyé un événement de log invalide.");
        return;
      }
      if (!isScanJobLogResponse(payload)) {
        fail("Le flux a renvoyé un événement de log invalide.");
        return;
      }

      setEntries((current) =>
        current.some((entry) => entry.id === payload.id) ? current : [...current, payload],
      );
    });
    source.addEventListener("complete", (event: Event) => {
      if (!(event instanceof MessageEvent)) {
        fail("Le flux a renvoyé un statut de fin invalide.");
        return;
      }
      const status = terminalStatus(event.data);
      if (!status) {
        fail("Le flux a renvoyé un statut de fin invalide.");
        return;
      }
      if (!disposed) {
        setStreamState({ kind: "complete", status });
        source.close();
      }
    });
    source.addEventListener("stream_error", (event: Event) => {
      const message =
        event instanceof MessageEvent && typeof event.data === "string"
          ? event.data
          : "Impossible de charger les logs de cette analyse.";
      fail(message);
    });
    source.onerror = () => {
      if (disposed) return;
      if (source.readyState === EventSource.CONNECTING) {
        setStreamState({ kind: "reconnecting" });
      } else if (source.readyState === EventSource.CLOSED) {
        setStreamState({
          kind: "error",
          message: "Impossible de se connecter aux logs de cette analyse.",
        });
      }
    };

    return () => {
      disposed = true;
      source.close();
    };
  }, [organizationSlug, projectSlug, jobId]);

  return { entries, streamState, connectionText: connectionMessage(streamState) };
}
