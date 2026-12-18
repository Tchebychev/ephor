import type { CSSProperties } from "react";

import type {
  AlertPillar,
  EffectiveAlertBucket,
  QualityGateSeverity,
  QualityGateStatus,
  TriageDecisionKind,
} from "../types/domain";

const SEV_STYLES: Record<QualityGateSeverity, CSSProperties> = {
  critical: {
    background: "var(--sev-critical-bg)",
    color: "var(--sev-critical-fg)",
    borderColor: "var(--sev-critical-bd)",
  },
  high: {
    background: "var(--sev-high-bg)",
    color: "var(--sev-high-fg)",
    borderColor: "var(--sev-high-bd)",
  },
  medium: {
    background: "var(--sev-medium-bg)",
    color: "var(--sev-medium-fg)",
    borderColor: "var(--sev-medium-bd)",
  },
  low: {
    background: "var(--sev-low-bg)",
    color: "var(--sev-low-fg)",
    borderColor: "var(--sev-low-bd)",
  },
  info: {
    background: "var(--sev-info-bg)",
    color: "var(--sev-info-fg)",
    borderColor: "var(--sev-info-bd)",
  },
};

const PILLAR_STYLES: Record<AlertPillar, CSSProperties> = {
  sast: {
    background: "var(--pil-sast-bg)",
    color: "var(--pil-sast-fg)",
    borderColor: "var(--pil-sast-bd)",
  },
  sca: {
    background: "var(--pil-sca-bg)",
    color: "var(--pil-sca-fg)",
    borderColor: "var(--pil-sca-bd)",
  },
  secrets: {
    background: "var(--pil-secrets-bg)",
    color: "var(--pil-secrets-fg)",
    borderColor: "var(--pil-secrets-bd)",
  },
};

export function SeverityBadge({ severity }: { severity: QualityGateSeverity }) {
  return (
    <span className="cc-badge" style={SEV_STYLES[severity]}>
      {severity.toUpperCase()}
    </span>
  );
}

export function PillarBadge({ pillar }: { pillar: AlertPillar }) {
  return (
    <span className="cc-badge" style={PILLAR_STYLES[pillar]}>
      {pillar.toUpperCase()}
    </span>
  );
}

export function triageLabel(decision: TriageDecisionKind, pillar: AlertPillar): string {
  switch (decision) {
    case "false_positive":
      return "FalsePositive";
    case "accepted_risk":
      return "AcceptedRisk";
    case "mitigated":
      return pillar === "secrets" ? "Mitigated (Revoked)" : "Mitigated";
  }
}

export function AlertStatusBadge({
  bucket,
  pillar,
  triageDecision,
}: {
  bucket: EffectiveAlertBucket;
  pillar: AlertPillar;
  triageDecision?: TriageDecisionKind | null;
}) {
  if (bucket === "fixed") {
    return (
      <span
        className="cc-badge"
        style={{ background: "var(--st-fixed-bg)", color: "var(--st-fixed-fg)" }}
      >
        Fixed
      </span>
    );
  }
  if (bucket === "triaged" && triageDecision) {
    const style: CSSProperties =
      triageDecision === "false_positive"
        ? { background: "var(--st-fp-bg)", color: "var(--st-fp-fg)" }
        : triageDecision === "accepted_risk"
          ? { background: "var(--st-accepted-bg)", color: "var(--st-accepted-fg)" }
          : { background: "var(--st-mitigated-bg)", color: "var(--st-mitigated-fg)" };
    return (
      <span className="cc-badge" style={style}>
        {triageLabel(triageDecision, pillar)}
      </span>
    );
  }
  if (bucket === "suppressed") {
    return (
      <span
        className="cc-badge"
        style={{ background: "var(--st-suppressed-bg)", color: "var(--st-suppressed-fg)" }}
      >
        SuppressedInCode
      </span>
    );
  }
  return (
    <span
      className="cc-badge"
      style={{ background: "var(--st-open-bg)", color: "var(--st-open-fg)" }}
    >
      Open
    </span>
  );
}

export function QualityGateBadge({
  status,
  blockingAlerts,
  compact = false,
}: {
  status: QualityGateStatus;
  blockingAlerts?: number;
  compact?: boolean;
}) {
  if (status === "fail") {
    const suffix = !compact && blockingAlerts && blockingAlerts > 0 ? ` (${blockingAlerts} bloquant)` : "";
    return (
      <span
        data-testid="quality-gate-badge"
        style={{
          background: "#dc2626",
          color: "#ffffff",
          padding: "3px 9px",
          borderRadius: 6,
          fontSize: 11,
          fontWeight: 700,
          whiteSpace: "nowrap",
        }}
      >
        FAIL{suffix}
      </span>
    );
  }
  if (status === "pass") {
    return (
      <span
        data-testid="quality-gate-badge"
        style={{
          background: "#16a34a",
          color: "#ffffff",
          padding: "3px 9px",
          borderRadius: 6,
          fontSize: 11,
          fontWeight: 700,
          whiteSpace: "nowrap",
        }}
      >
        PASS
      </span>
    );
  }
  return (
    <span
      data-testid="quality-gate-badge"
      style={{
        background: "var(--bg-count)",
        color: "var(--text-muted)",
        padding: "3px 9px",
        borderRadius: 6,
        fontSize: 11,
        fontWeight: 700,
        whiteSpace: "nowrap",
      }}
    >
      PENDING
    </span>
  );
}
