import type { FormEvent } from "react";

import type { SecurityGateResponse } from "../../types/domain";

export function SecurityGateDefaultSelector({
  gates,
  selectedGateId,
  currentGateId,
  saving,
  onSelect,
  onSave,
}: {
  gates: SecurityGateResponse[];
  selectedGateId: string;
  currentGateId: string;
  saving: boolean;
  onSelect: (gateId: string) => void;
  onSave: () => void;
}) {
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    onSave();
  }

  return (
    <form
      onSubmit={submit}
      style={{
        display: "flex",
        alignItems: "end",
        gap: 10,
        flexWrap: "wrap",
        marginTop: 16,
        padding: 12,
        border: "1px solid var(--border-subtle)",
        borderRadius: 8,
      }}
    >
      <label className="cc-wizard-field" style={{ minWidth: 240, flex: 1 }}>
        <span>Security Gate par défaut de l’organisation</span>
        <select
          className="cc-input"
          data-testid="security-gate-default-select"
          value={selectedGateId}
          onChange={(event) => onSelect(event.target.value)}
        >
          {gates.map((gate) => (
            <option key={gate.id} value={gate.id}>
              {gate.name}
            </option>
          ))}
        </select>
      </label>
      <button
        type="submit"
        className="cc-btn"
        data-testid="save-security-gate-default-btn"
        disabled={saving || selectedGateId === currentGateId}
      >
        {saving ? "Enregistrement…" : "Définir par défaut"}
      </button>
    </form>
  );
}
