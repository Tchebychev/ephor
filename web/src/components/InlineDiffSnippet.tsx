import type { AlertPillar } from "../types/domain";
import type { InlineDiffModel } from "../utils/remediationDiff";

const LINE_SIGNS = { context: " ", removed: "-", added: "+", modify: "~" };

export function ModifySnippetBadge() {
  return <span className="cc-diff-badge-modify">~ À modifier</span>;
}

export function InlineDiffSnippet({ diff, pillar }: { diff: InlineDiffModel; pillar: AlertPillar }) {
  const hasLineNumbers = diff.lines.some(
    (line) => line.oldLineNumber !== null || line.newLineNumber !== null,
  );
  const rowColsClass = !hasLineNumbers
    ? "cc-diff-row-unnumbered"
    : diff.hasProposedPatch
      ? "cc-diff-row-numbered"
      : "cc-diff-row-single-numbered";
  const pillarLabel = pillar.toUpperCase();

  return (
    <div
      className="cc-diff-body font-mono"
      data-testid="inspector-snippet"
      role="region"
      aria-label={
        diff.hasProposedPatch
          ? `Diff de remédiation ${pillarLabel}`
          : `Extrait à modifier (${pillarLabel})`
      }
    >
      {diff.lines.map((line, index) => (
        <div
          key={index}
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
            {LINE_SIGNS[line.kind]}
          </span>
          <code className="cc-diff-code">
            {line.segments.map((segment, segmentIndex) =>
              segment.emphasized ? (
                <mark
                  key={segmentIndex}
                  className={
                    line.kind === "removed" ? "cc-diff-mark-removed" : "cc-diff-mark-added"
                  }
                >
                  {segment.text}
                </mark>
              ) : (
                <span key={segmentIndex}>{segment.text}</span>
              ),
            )}
          </code>
        </div>
      ))}
    </div>
  );
}
