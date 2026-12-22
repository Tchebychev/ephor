import { useEffect, useState, type FormEvent } from "react";

import type {
  CreateSecurityGateRequest,
  SecurityGateCondition,
  SecurityGateExpression,
  SecurityGateExpressionNode,
  SecurityGateResponse,
} from "../../types/domain";
import { AdminModal } from "./AdminModal";
import { SecurityGateExpressionEditor } from "./SecurityGateExpressionEditor";

function defaultExpression(): SecurityGateExpression {
  return {
    operator: "or",
    children: [
      {
        type: "condition",
        condition: {
          type: "severity_threshold",
          pillar: "sast",
          minimum_severity: "high",
        },
      },
    ],
  };
}

function expressionConditions(expression: SecurityGateExpression): SecurityGateCondition[] {
  function collect(nodes: SecurityGateExpressionNode[]): SecurityGateCondition[] {
    return nodes.flatMap((node) =>
      node.type === "condition" ? [node.condition] : collect(node.children),
    );
  }

  return collect(expression.children);
}

export function SecurityGateEditorModal({
  open,
  gate,
  saving,
  error,
  onClose,
  onSave,
}: {
  open: boolean;
  gate: SecurityGateResponse | null;
  saving: boolean;
  error: string | null;
  onClose: () => void;
  onSave: (payload: CreateSecurityGateRequest) => void;
}) {
  const [name, setName] = useState("");
  const [expression, setExpression] = useState<SecurityGateExpression>(defaultExpression);
  const [validationError, setValidationError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setName(gate?.name ?? "");
    setExpression(
      gate?.expression ?? {
        operator: gate?.condition_logic ?? "or",
        children:
          gate?.conditions.map((condition) => ({ type: "condition", condition })) ??
          defaultExpression().children,
      },
    );
    setValidationError(null);
  }, [open, gate]);

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setValidationError(null);
    if (!name.trim()) {
      setValidationError("Le nom de la Security Gate est obligatoire.");
      return;
    }
    const conditions = expressionConditions(expression);
    if (
      conditions.length === 0 ||
      conditions.some(
        (condition) =>
          condition.type === "maximum_alerts" &&
          (!Number.isSafeInteger(condition.maximum_count) ||
            condition.maximum_count < 0 ||
            condition.maximum_count > 4294967295),
      )
    ) {
      setValidationError("La Security Gate doit contenir des conditions valides.");
      return;
    }

    onSave({
      name: name.trim(),
      expression,
    });
  }

  return (
    <AdminModal
      open={open}
      title={gate ? `Modifier ${gate.name}` : "Créer une Security Gate"}
      description="Les groupes ET/OU combinent les violations; la Security Gate échoue si l’expression est vraie."
      onClose={onClose}
      busy={saving}
      testId="security-gate-editor-modal"
    >
      <form onSubmit={submit} style={{ display: "flex", flexDirection: "column", gap: 14 }}>
        <label className="cc-wizard-field">
          <span>Nom</span>
          <input
            className="cc-input"
            data-testid="security-gate-name-input"
            value={name}
            onChange={(event) => setName(event.target.value)}
            maxLength={64}
            required
            data-admin-modal-initial-focus
          />
        </label>

        <SecurityGateExpressionEditor expression={expression} onChange={setExpression} />

        {(validationError || error) && (
          <p className="cc-wizard-feedback" role="alert" data-testid="security-gate-form-error">
            {validationError ?? error}
          </p>
        )}
        <div className="cc-dialog-actions">
          <button type="button" className="cc-btn" onClick={onClose} disabled={saving}>
            Annuler
          </button>
          <button
            type="submit"
            className="cc-btn cc-btn-primary"
            data-testid="save-security-gate-btn"
            disabled={saving || expressionConditions(expression).length === 0}
          >
            {saving ? "Enregistrement…" : "Enregistrer"}
          </button>
        </div>
      </form>
    </AdminModal>
  );
}
