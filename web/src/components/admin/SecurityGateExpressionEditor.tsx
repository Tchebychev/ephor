import { Plus, Trash2 } from "lucide-react";

import type {
  SecurityGateCondition,
  SecurityGateExpression,
  SecurityGateExpressionNode,
} from "../../types/domain";
import { SecurityGateConditionEditor } from "./SecurityGateConditionEditor";

const MAX_CONDITIONS = 18;
const MAX_GROUP_DEPTH = 8;

type GroupLike = Pick<SecurityGateExpression, "operator" | "children">;

function newThresholdCondition(): SecurityGateCondition {
  return {
    type: "severity_threshold",
    pillar: "sast",
    minimum_severity: "high",
  };
}

function countNodeConditions(node: SecurityGateExpressionNode): number {
  return node.type === "condition"
    ? 1
    : node.children.reduce((total, child) => total + countNodeConditions(child), 0);
}

function countConditions(group: GroupLike): number {
  return group.children.reduce((total, child) => total + countNodeConditions(child), 0);
}

function conditionIndices(group: GroupLike): Map<string, number> {
  const indices = new Map<string, number>();
  let nextIndex = 0;

  function visit(children: SecurityGateExpressionNode[], parentPath: number[]) {
    children.forEach((child, index) => {
      const path = [...parentPath, index];
      if (child.type === "condition") {
        indices.set(path.join("."), nextIndex);
        nextIndex += 1;
      } else {
        visit(child.children, path);
      }
    });
  }

  visit(group.children, []);
  return indices;
}

function updateGroupAtPath(
  group: GroupLike,
  path: number[],
  update: (current: GroupLike) => GroupLike,
): GroupLike {
  if (path.length === 0) return update(group);

  const [childIndex, ...nestedPath] = path;
  const child = group.children[childIndex];
  if (!child || child.type !== "group") return group;

  const updatedChild = updateGroupAtPath(child, nestedPath, update);
  return {
    ...group,
    children: group.children.map((node, index) =>
      index === childIndex ? { type: "group", ...updatedChild } : node,
    ),
  };
}

function updateNodeAtPath(
  expression: SecurityGateExpression,
  path: number[],
  update: (node: SecurityGateExpressionNode) => SecurityGateExpressionNode,
): SecurityGateExpression {
  const parentPath = path.slice(0, -1);
  const nodeIndex = path[path.length - 1];
  return updateGroupAtPath(expression, parentPath, (parent) => ({
    ...parent,
    children: parent.children.map((child, index) =>
      index === nodeIndex ? update(child) : child,
    ),
  }));
}

function removeNodeAtPath(expression: SecurityGateExpression, path: number[]): SecurityGateExpression {
  const parentPath = path.slice(0, -1);
  const nodeIndex = path[path.length - 1];
  return updateGroupAtPath(expression, parentPath, (parent) => ({
    ...parent,
    children: parent.children.filter((_child, index) => index !== nodeIndex),
  }));
}

export function SecurityGateExpressionEditor({
  expression,
  onChange,
}: {
  expression: SecurityGateExpression;
  onChange: (expression: SecurityGateExpression) => void;
}) {
  const totalConditions = countConditions(expression);
  const indices = conditionIndices(expression);

  function renderNode(
    node: SecurityGateExpressionNode,
    path: number[],
    siblingCount: number,
    parentDepth: number,
  ) {
    const pathKey = path.join(".");
    if (node.type === "condition") {
      return (
        <SecurityGateConditionEditor
          key={pathKey}
          condition={node.condition}
          index={indices.get(pathKey) ?? 0}
          canRemove={siblingCount > 1}
          onChange={(condition) =>
            onChange(
              updateNodeAtPath(expression, path, (current) =>
                current.type === "condition" ? { ...current, condition } : current,
              ),
            )
          }
          onRemove={() => onChange(removeNodeAtPath(expression, path))}
        />
      );
    }

    return renderGroup(node, path, parentDepth + 1, siblingCount, false);
  }

  function renderGroup(
    group: GroupLike,
    path: number[],
    depth: number,
    parentSiblingCount: number,
    isRoot: boolean,
  ) {
    const pathKey = isRoot ? "root" : path.join(".");
    const groupNode: SecurityGateExpressionNode = {
      type: "group",
      operator: group.operator,
      children: group.children,
    };
    const canRemove =
      !isRoot &&
      parentSiblingCount > 1 &&
      totalConditions - countNodeConditions(groupNode) > 0;

    return (
      <fieldset
        key={pathKey}
        className="cc-card"
        data-testid={`security-gate-expression-group-${pathKey}`}
        style={{
          display: "flex",
          flexDirection: "column",
          gap: 8,
          minWidth: 0,
          maxWidth: "100%",
          margin: 0,
          padding: 10,
          border: "1px solid var(--border-subtle)",
          borderRadius: 8,
        }}
      >
        <legend style={{ padding: "0 4px", fontSize: 11, color: "var(--text-muted)" }}>
          {isRoot ? "Security Gate" : `Groupe ${pathKey}`}
        </legend>
        <div
          style={{
            display: "flex",
            alignItems: "end",
            justifyContent: "space-between",
            flexWrap: "wrap",
            gap: 8,
            minWidth: 0,
          }}
        >
          <label className="cc-wizard-field" style={{ flex: "1 1 180px", minWidth: 0 }}>
            <span>{isRoot ? "Combinaison des conditions" : "Combinaison du groupe"}</span>
            <select
              className="cc-input"
              data-testid={
                isRoot
                  ? "security-gate-condition-logic"
                  : `security-gate-group-operator-${pathKey}`
              }
              value={group.operator}
              onChange={(event) => {
                if (event.target.value === "and" || event.target.value === "or") {
                  const operator = event.target.value === "and" ? "and" : "or";
                  onChange(
                    updateGroupAtPath(expression, path, (current) => ({
                      ...current,
                      operator,
                    })),
                  );
                }
              }}
            >
              <option value="or">OU — au moins une violation</option>
              <option value="and">ET — toutes les violations</option>
            </select>
          </label>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
            <button
              type="button"
              className="cc-btn"
              data-testid={
                isRoot ? "add-security-gate-condition" : `add-security-gate-condition-${pathKey}`
              }
              disabled={totalConditions >= MAX_CONDITIONS}
              onClick={() =>
                onChange(
                  updateGroupAtPath(expression, path, (current) => ({
                    ...current,
                    children: [
                      ...current.children,
                      { type: "condition", condition: newThresholdCondition() },
                    ],
                  })),
                )
              }
            >
              <Plus size={12} /> Ajouter une condition
            </button>
            {depth < MAX_GROUP_DEPTH && (
              <button
                type="button"
                className="cc-btn"
                data-testid={
                  isRoot ? "add-security-gate-group-root" : `add-security-gate-group-${pathKey}`
                }
                disabled={totalConditions >= MAX_CONDITIONS}
                onClick={() =>
                  onChange(
                    updateGroupAtPath(expression, path, (current) => ({
                      ...current,
                      children: [
                        ...current.children,
                        {
                          type: "group",
                          operator: "and",
                          children: [
                            { type: "condition", condition: newThresholdCondition() },
                          ],
                        },
                      ],
                    })),
                  )
                }
              >
                <Plus size={12} /> Ajouter un groupe
              </button>
            )}
            {canRemove && (
              <button
                type="button"
                className="cc-btn cc-btn-danger"
                aria-label={`Supprimer le groupe ${pathKey}`}
                data-testid={`remove-security-gate-group-${pathKey}`}
                onClick={() => onChange(removeNodeAtPath(expression, path))}
              >
                <Trash2 size={12} /> Supprimer le groupe
              </button>
            )}
          </div>
        </div>
        <div style={{ display: "flex", flexDirection: "column", gap: 8, minWidth: 0 }}>
          {group.children.map((child, index) =>
            renderNode(child, [...path, index], group.children.length, depth),
          )}
        </div>
      </fieldset>
    );
  }

  return renderGroup(expression, [], 1, 0, true);
}
