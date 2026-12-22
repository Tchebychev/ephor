import { Trash2 } from "lucide-react";

import type {
  QualityGateSeverity,
  SecurityGateCondition,
  SecurityGatePillar,
} from "../../types/domain";

const SEVERITIES: QualityGateSeverity[] = ["info", "low", "medium", "high", "critical"];
const PILLARS: { value: SecurityGatePillar; label: string }[] = [
  { value: "sast", label: "SAST" },
  { value: "sca", label: "SCA" },
  { value: "secrets", label: "Secrets" },
];

function isPillar(value: string): value is SecurityGatePillar {
  return PILLARS.some((pillar) => pillar.value === value);
}

function isSeverity(value: string): value is QualityGateSeverity {
  return SEVERITIES.some((severity) => severity === value);
}

export function SecurityGateConditionEditor({
  condition,
  index,
  canRemove,
  onChange,
  onRemove,
}: {
  condition: SecurityGateCondition;
  index: number;
  canRemove: boolean;
  onChange: (condition: SecurityGateCondition) => void;
  onRemove: () => void;
}) {
  function changeType(type: SecurityGateCondition["type"]) {
    if (type === condition.type) return;
    onChange(
      type === "severity_threshold"
        ? {
            type,
            pillar: condition.pillar,
            minimum_severity: "high",
          }
        : {
            type,
            pillar: condition.pillar,
            severity: "critical",
            maximum_count: 0,
          },
    );
  }

  return (
    <div
      data-testid={`security-gate-condition-${index}`}
      style={{
        display: "grid",
        gridTemplateColumns: "repeat(auto-fit, minmax(140px, 1fr))",
        gap: 8,
        alignItems: "end",
        padding: 10,
        border: "1px solid var(--border-subtle)",
        borderRadius: 8,
      }}
    >
      <label className="cc-wizard-field">
        <span>Type</span>
        <select
          className="cc-input"
          data-testid={`security-gate-condition-type-${index}`}
          value={condition.type}
          onChange={(event) => {
            if (
              event.target.value === "severity_threshold" ||
              event.target.value === "maximum_alerts"
            ) {
              changeType(event.target.value);
            }
          }}
        >
          <option value="severity_threshold">Seuil de sévérité</option>
          <option value="maximum_alerts">Nombre maximal</option>
        </select>
      </label>

      <label className="cc-wizard-field">
        <span>Pilier</span>
        <select
          className="cc-input"
          value={condition.pillar}
          onChange={(event) => {
            if (isPillar(event.target.value)) {
              onChange({ ...condition, pillar: event.target.value });
            }
          }}
        >
          {PILLARS.map((pillar) => (
            <option key={pillar.value} value={pillar.value}>
              {pillar.label}
            </option>
          ))}
        </select>
      </label>

      {condition.type === "severity_threshold" ? (
        <label className="cc-wizard-field">
          <span>Échoue à partir de</span>
          <select
            className="cc-input"
            value={condition.minimum_severity}
            onChange={(event) => {
              if (isSeverity(event.target.value)) {
                onChange({ ...condition, minimum_severity: event.target.value });
              }
            }}
          >
            {SEVERITIES.map((severity) => (
              <option key={severity} value={severity}>
                {severity.toUpperCase()}
              </option>
            ))}
          </select>
        </label>
      ) : (
        <>
          <label className="cc-wizard-field">
            <span>Sévérité</span>
            <select
              className="cc-input"
              data-testid={`security-gate-condition-severity-${index}`}
              value={condition.severity}
              onChange={(event) => {
                if (isSeverity(event.target.value)) {
                  onChange({ ...condition, severity: event.target.value });
                }
              }}
            >
              {SEVERITIES.map((severity) => (
                <option key={severity} value={severity}>
                  {severity.toUpperCase()}
                </option>
              ))}
            </select>
          </label>
          <label className="cc-wizard-field">
            <span>Maximum</span>
            <input
              className="cc-input"
              data-testid={`security-gate-condition-maximum-${index}`}
              type="number"
              min={0}
              max={4294967295}
              step={1}
              value={condition.maximum_count}
              onChange={(event) =>
                onChange({
                  ...condition,
                  maximum_count: event.currentTarget.valueAsNumber,
                })
              }
            />
          </label>
        </>
      )}

      <button
        type="button"
        className="cc-btn cc-btn-danger"
        aria-label={`Supprimer la condition ${index + 1}`}
        title={canRemove ? "Supprimer cette condition" : "Une Security Gate doit garder une condition"}
        disabled={!canRemove}
        onClick={onRemove}
      >
        <Trash2 size={12} />
      </button>
    </div>
  );
}
