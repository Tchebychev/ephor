import { Pencil, Trash2 } from "lucide-react";

import type {
  SecurityGateCondition,
  SecurityGateExpression,
  SecurityGateExpressionNode,
  SecurityGatePillar,
  SecurityGateResponse,
} from "../../types/domain";

const PILLAR_LABELS: Record<SecurityGatePillar, string> = {
  sast: "SAST",
  sca: "SCA",
  secrets: "Secrets",
};

function conditionLabel(condition: SecurityGateCondition): string {
  if (condition.type === "severity_threshold") {
    return `${PILLAR_LABELS[condition.pillar]} ≥ ${condition.minimum_severity.toUpperCase()}`;
  }
  return `${PILLAR_LABELS[condition.pillar]} ${condition.severity.toUpperCase()} ≤ ${condition.maximum_count}`;
}

function formatExpressionNode(node: SecurityGateExpressionNode): string {
  if (node.type === "condition") return conditionLabel(node.condition);
  return `(${formatExpression(node)})`;
}

function formatExpression(expression: SecurityGateExpression): string {
  const operator = expression.operator === "and" ? " ET " : " OU ";
  return expression.children.map(formatExpressionNode).join(operator);
}

function gateExpression(gate: SecurityGateResponse): SecurityGateExpression {
  return (
    gate.expression ?? {
      operator: gate.condition_logic ?? "or",
      children: gate.conditions.map((condition) => ({ type: "condition", condition })),
    }
  );
}

export function SecurityGateCard({
  gate,
  deleting,
  onEdit,
  onDelete,
}: {
  gate: SecurityGateResponse;
  deleting: boolean;
  onEdit: () => void;
  onDelete: () => void;
}) {
  const expression = gateExpression(gate);
  const isAssigned = gate.is_default || gate.project_assignments > 0;
  const deleteTitle = gate.is_default
    ? "Choisir un autre défaut avant la suppression"
    : gate.project_assignments > 0
      ? "Réaffecter les projets avant la suppression"
      : "Supprimer la Security Gate";

  return (
    <article
      className="cc-card"
      data-testid={`security-gate-${gate.id}`}
      style={{ padding: 12 }}
    >
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "flex-start",
          gap: 12,
          flexWrap: "wrap",
        }}
      >
        <div style={{ minWidth: 0, flex: 1 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <h3 style={{ margin: 0, fontSize: 13, color: "var(--text-strong)" }}>{gate.name}</h3>
            {gate.is_default && <span className="cc-chip">Par défaut</span>}
            <span className="cc-chip">
              Conditions en {expression.operator === "and" ? "ET" : "OU"}
            </span>
          </div>
          <div
            data-testid={`security-gate-expression-${gate.id}`}
            style={{ display: "flex", gap: 6, flexWrap: "wrap", marginTop: 8, minWidth: 0 }}
          >
            {expression.children.map((node, index) => (
              <span className="cc-chip" key={`${gate.id}-${index}`}>
                {formatExpressionNode(node)}
              </span>
            ))}
          </div>
          <div style={{ marginTop: 8, fontSize: 11, color: "var(--text-muted)" }}>
            {gate.project_assignments} surcharge{gate.project_assignments === 1 ? "" : "s"} de projet
          </div>
        </div>
        <div style={{ display: "flex", gap: 6 }}>
          <button
            type="button"
            className="cc-btn"
            data-testid={`edit-security-gate-${gate.id}`}
            onClick={onEdit}
          >
            <Pencil size={12} /> Modifier
          </button>
          <button
            type="button"
            className="cc-btn cc-btn-danger"
            data-testid={`delete-security-gate-${gate.id}`}
            disabled={isAssigned || deleting}
            title={deleteTitle}
            onClick={onDelete}
          >
            <Trash2 size={12} /> Supprimer
          </button>
        </div>
      </div>
    </article>
  );
}
