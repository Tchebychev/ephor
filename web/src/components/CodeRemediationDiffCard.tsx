import { useMemo } from "react";
import { ExternalLink, GitCompareArrows, Wrench } from "lucide-react";

import type { AlertDetailResponse } from "../types/domain";
import { buildSastInlineDiff, buildScaInlineDiff } from "../utils/remediationDiff";

export interface CodeRemediationDiffCardProps {
  alert: AlertDetailResponse;
  safeRefUrl: string | null;
  safeScmUrl: string | null;
}

export function scmProviderLabel(provider: string | null | undefined): string {
  switch (provider?.toLowerCase()) {
    case "github":
      return "GitHub";
    case "gitlab":
      return "GitLab";
    default:
      return "SCM";
  }
}

export function ScmFileLink({
  provider,
  url,
  compact = false,
}: {
  provider: string | null | undefined;
  url: string | null;
  compact?: boolean;
}) {
  if (!url) return null;
  return (
    <a
      href={url}
      target="_blank"
      rel="noopener noreferrer"
      data-testid="inspector-scm-link"
      className={compact ? "cc-diff-scm-link" : "cc-btn"}
      style={
        compact
          ? undefined
          : {
              padding: "3px 8px",
              fontSize: 11,
              textDecoration: "none",
            }
      }
      title={`Ouvrir le fichier dans ${scmProviderLabel(provider)}`}
    >
      <span>Voir sur {scmProviderLabel(provider)}</span>
      <ExternalLink size={11} />
    </a>
  );
}

function formatFallbackSnippet(snippet: string, startLine: number): string {
  const baseLine = startLine > 0 ? startLine : 1;
  return snippet
    .replace(/\r\n/g, "\n")
    .split("\n")
    .map((line, idx) => `${String(baseLine + idx).padStart(4, " ")} | ${line}`)
    .join("\n");
}

export function CodeRemediationDiffCard({
  alert,
  safeRefUrl,
  safeScmUrl,
}: CodeRemediationDiffCardProps) {
  const diff = useMemo(() => {
    if (alert.pillar === "sca") {
      return buildScaInlineDiff({
        snippet: alert.snippet,
        startLine: alert.start_line,
        fixedVersion: alert.fixed_version,
        metadata: alert.metadata,
      });
    }
    return buildSastInlineDiff({
      snippet: alert.snippet,
      startLine: alert.start_line,
      remediationSummary: alert.remediation_summary,
      metadata: alert.metadata,
    });
  }, [
    alert.pillar,
    alert.snippet,
    alert.start_line,
    alert.fixed_version,
    alert.remediation_summary,
    alert.metadata,
  ]);

  const hasLineNumbers = Boolean(
    diff?.lines.some((line) => line.oldLineNumber !== null || line.newLineNumber !== null),
  );

  const guidanceText =
    alert.pillar === "sast"
      ? (diff?.explanation ?? alert.remediation_summary ?? alert.message)
      : (alert.remediation_summary || alert.message);

  const lineRangeSuffix =
    alert.start_line > 0
      ? alert.end_line && alert.end_line > alert.start_line
        ? `:${alert.start_line}-${alert.end_line}`
        : `:${alert.start_line}`
      : "";

  return (
    <section className="cc-card" data-testid="inspector-remediation-card">
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          marginBottom: 9,
          gap: 8,
          flexWrap: "wrap",
        }}
      >
        <h3
          style={{
            margin: 0,
            fontSize: 11,
            fontWeight: 700,
            textTransform: "uppercase",
            letterSpacing: "0.06em",
            color: "var(--text-muted)",
            display: "inline-flex",
            alignItems: "center",
            gap: 5,
          }}
        >
          <Wrench size={11} />
          Extrait &amp; Remédiation ({alert.engine})
        </h3>

        <div style={{ display: "inline-flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
          {alert.fixed_version && (
            <span
              data-testid="inspector-fixed-version"
              className="cc-badge font-mono"
              style={{
                background: "var(--st-fixed-bg)",
                color: "var(--st-fixed-fg)",
              }}
            >
              {diff?.oldVersion
                ? `${diff.oldVersion} → ${alert.fixed_version}`
                : `Fix : ${alert.fixed_version}`}
            </span>
          )}
          {!diff && safeScmUrl && (
            <ScmFileLink provider={alert.scm_provider} url={safeScmUrl} />
          )}
        </div>
      </div>

      {/* Unified Git-style Inline Diff (removed in red, added in green) */}
      {diff ? (
        <div
          className="cc-diff"
          data-testid={alert.pillar === "sca" ? "sca-inline-diff" : "sast-inline-diff"}
        >
          <div className="cc-diff-header font-mono">
            <span
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: 6,
                minWidth: 0,
                overflow: "hidden",
                textOverflow: "ellipsis",
                whiteSpace: "nowrap",
              }}
              title={`${alert.file_path}${lineRangeSuffix}`}
            >
              <GitCompareArrows size={12} style={{ flexShrink: 0, color: "#94a3b8" }} />
              <span style={{ overflow: "hidden", textOverflow: "ellipsis" }}>
                {alert.file_path}
                {lineRangeSuffix}
              </span>
            </span>

            <span style={{ display: "inline-flex", alignItems: "center", gap: 10, flexShrink: 0 }}>
              {diff.hasProposedPatch ? (
                <span className="cc-diff-stats">
                  {diff.removedCount > 0 && (
                    <span className="cc-diff-stat-del">−{diff.removedCount}</span>
                  )}
                  {diff.addedCount > 0 && (
                    <span className="cc-diff-stat-add">+{diff.addedCount}</span>
                  )}
                </span>
              ) : (
                <span className="cc-diff-badge-modify" data-testid="sast-modify-badge">
                  ~ À modifier
                </span>
              )}
              <ScmFileLink provider={alert.scm_provider} url={safeScmUrl} compact />
            </span>
          </div>

          <div
            className="cc-diff-body font-mono"
            data-testid="inspector-snippet"
            role="region"
            aria-label={`Diff de remédiation ${alert.pillar.toUpperCase()}`}
          >
            {diff.lines.map((line, index) => {
              const sign =
                line.kind === "removed"
                  ? "-"
                  : line.kind === "added"
                    ? "+"
                    : line.kind === "modify"
                      ? "~"
                      : " ";
              const rowColsClass = !hasLineNumbers
                ? "cc-diff-row-unnumbered"
                : diff.hasProposedPatch
                  ? "cc-diff-row-numbered"
                  : "cc-diff-row-single-numbered";
              return (
                <div
                  key={`${line.kind}-${index}`}
                  data-diff-kind={line.kind}
                  className={`cc-diff-row cc-diff-row-${line.kind} ${rowColsClass}`}
                >
                  {hasLineNumbers && (
                    <>
                      <span className="cc-diff-ln" aria-hidden="true">
                        {line.oldLineNumber ?? ""}
                      </span>
                      {diff.hasProposedPatch && (
                        <span className="cc-diff-ln" aria-hidden="true">
                          {line.newLineNumber ?? ""}
                        </span>
                      )}
                    </>
                  )}
                  <span className="cc-diff-sign" aria-hidden="true">
                    {sign}
                  </span>
                  <span className="cc-diff-code">
                    {line.segments.map((seg, segIdx) =>
                      seg.emphasized ? (
                        <mark
                          key={segIdx}
                          className={
                            line.kind === "removed"
                              ? "cc-diff-mark-removed"
                              : "cc-diff-mark-added"
                          }
                        >
                          {seg.text}
                        </mark>
                      ) : (
                        <span key={segIdx}>{seg.text}</span>
                      ),
                    )}
                  </span>
                </div>
              );
            })}
          </div>
        </div>
      ) : alert.snippet ? (
        <pre className="cc-code-block font-mono" data-testid="inspector-snippet">
          {formatFallbackSnippet(alert.snippet, alert.start_line)}
        </pre>
      ) : null}

      {guidanceText && (
        <div
          style={{
            marginTop: 10,
            fontSize: 12.5,
            lineHeight: 1.5,
            color: "var(--text-secondary)",
          }}
        >
          {guidanceText}
        </div>
      )}

      {alert.pillar === "sca" && !alert.fixed_version && (
        <div style={{ marginTop: 6, fontSize: 11.5, color: "var(--text-dim)" }}>
          Aucune version corrigée n&apos;est encore publiée pour générer un diff automatique.
        </div>
      )}

      {safeRefUrl && (
        <a
          href={safeRefUrl}
          target="_blank"
          rel="noopener noreferrer"
          style={{
            display: "inline-flex",
            alignItems: "center",
            gap: 4,
            marginTop: 8,
            fontSize: 11.5,
            color: "var(--accent-border)",
            textDecoration: "none",
          }}
        >
          Documentation / Advisory <ExternalLink size={11} />
        </a>
      )}
    </section>
  );
}
