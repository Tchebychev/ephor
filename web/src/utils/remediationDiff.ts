export interface DiffSegment {
  text: string;
  emphasized?: boolean;
}

export interface InlineDiffLine {
  kind: "context" | "removed" | "added" | "modify";
  oldLineNumber: number | null;
  newLineNumber: number | null;
  segments: DiffSegment[];
}

export interface InlineDiffModel {
  oldVersion: string | null;
  newVersion: string | null;
  removedCount: number;
  addedCount: number;
  modifiedCount: number;
  hasProposedPatch: boolean;
  explanation: string | null;
  lines: InlineDiffLine[];
}

interface VersionMatch {
  start: number;
  end: number;
  value: string;
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function readMetadataString(metadata: unknown, key: string): string | null {
  if (!metadata || typeof metadata !== "object") return null;
  const raw = (metadata as Record<string, unknown>)[key];
  if (typeof raw === "string" && raw.trim()) {
    return raw.trim();
  }
  return null;
}

function formatReplacementVersion(matchedOld: string, fixedVersion: string): string {
  const fixedTrimmed = fixedVersion.trim();
  const oldHasV = matchedOld.startsWith("v") || matchedOld.startsWith("V");
  const fixedHasV = fixedTrimmed.startsWith("v") || fixedTrimmed.startsWith("V");

  if (oldHasV && !fixedHasV) {
    return `${matchedOld[0]}${fixedTrimmed}`;
  }
  if (!oldHasV && fixedHasV) {
    return fixedTrimmed.slice(1);
  }
  return fixedTrimmed;
}

function findCapturedSpan(line: string, pattern: RegExp): VersionMatch | null {
  const match = pattern.exec(line);
  if (!match || match[1] === undefined || match.index === undefined) return null;
  const captured = match[1];
  const relOffset = match[0].indexOf(captured);
  if (relOffset < 0) return null;
  const start = match.index + relOffset;
  return { start, end: start + captured.length, value: captured };
}

function findVersionInLine(
  line: string,
  metadataVersion: string | null,
  allowLooseSemver: boolean,
): VersionMatch | null {
  if (metadataVersion) {
    const bareMeta = metadataVersion.replace(/^[vV]/, "");
    const exactRe = new RegExp(
      `(?<![0-9A-Za-z.])(v?${escapeRegExp(bareMeta)})(?![0-9A-Za-z.])`,
    );
    const exact = findCapturedSpan(line, exactRe);
    if (exact) return exact;
  }

  const keyedPatterns = [
    /["']?version["']?\s*[:=]\s*["']?[\^~]?(v?\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.-]+)?)["']?/i,
    /<version>\s*(v?\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.-]+)?)\s*<\/version>/i,
  ];
  for (const re of keyedPatterns) {
    const hit = findCapturedSpan(line, re);
    if (hit) return hit;
  }

  const specifierPatterns = [
    /(?:==|>=|<=|~=|!=|[@=:])\s*[\^~]?(v?\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.-]+)?)/,
    /["'][\^~]?(v?\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.-]+)?)["']/,
    /(?:^|\s)(v\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)(?=\s|$)/,
  ];
  for (const re of specifierPatterns) {
    const hit = findCapturedSpan(line, re);
    if (hit) return hit;
  }

  if (allowLooseSemver) {
    const looseRe = /(?<![0-9A-Za-z.])(v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)(?![0-9A-Za-z.])/;
    return findCapturedSpan(line, looseRe);
  }

  return null;
}

function makeSpanSegments(
  line: string,
  start: number,
  end: number,
  replacement?: string,
): DiffSegment[] {
  const segments: DiffSegment[] = [];
  const before = line.slice(0, start);
  const middle = replacement ?? line.slice(start, end);
  const after = line.slice(end);
  if (before) segments.push({ text: before });
  if (middle) segments.push({ text: middle, emphasized: true });
  if (after) segments.push({ text: after });
  return segments;
}

/**
 * Computes inline character-level diff segments between a removed line and an added line
 * by preserving their longest common prefix and suffix.
 */
function computeInlinePairSegments(
  oldLine: string,
  newLine: string,
): { removed: DiffSegment[]; added: DiffSegment[] } {
  let prefix = 0;
  const maxPrefix = Math.min(oldLine.length, newLine.length);
  while (prefix < maxPrefix && oldLine[prefix] === newLine[prefix]) {
    prefix += 1;
  }

  let suffix = 0;
  const maxSuffix = Math.min(oldLine.length - prefix, newLine.length - prefix);
  while (
    suffix < maxSuffix &&
    oldLine[oldLine.length - 1 - suffix] === newLine[newLine.length - 1 - suffix]
  ) {
    suffix += 1;
  }

  const build = (source: string): DiffSegment[] => {
    const segs: DiffSegment[] = [];
    const pre = source.slice(0, prefix);
    const mid = source.slice(prefix, source.length - suffix);
    const suf = suffix > 0 ? source.slice(source.length - suffix) : "";
    if (pre) segs.push({ text: pre });
    if (mid) segs.push({ text: mid, emphasized: true });
    if (suf) segs.push({ text: suf });
    return segs.length > 0 ? segs : [{ text: source }];
  };

  return { removed: build(oldLine), added: build(newLine) };
}

/**
 * Builds a Git-style inline diff for an SCA alert by replacing the vulnerable
 * dependency version inside the snippet with `fixedVersion` and preserving
 * surrounding context lines.
 */
export function buildScaInlineDiff(params: {
  snippet: string | null | undefined;
  startLine: number;
  fixedVersion: string | null | undefined;
  metadata: unknown;
}): InlineDiffModel | null {
  const fixedVersion = params.fixedVersion?.trim() ?? "";
  if (!fixedVersion) return null;

  const metadataVersion = readMetadataString(params.metadata, "version");
  const metadataPackage = readMetadataString(params.metadata, "package");
  const rawSnippet = params.snippet?.replace(/\r\n/g, "\n").trimEnd() ?? "";

  if (!rawSnippet) {
    if (!metadataPackage) return null;
    const oldVer = metadataVersion ?? "vulnerable";
    const oldPrefix = `${metadataPackage}@`;
    return {
      oldVersion: metadataVersion,
      newVersion: fixedVersion,
      removedCount: 1,
      addedCount: 1,
      modifiedCount: 0,
      hasProposedPatch: true,
      explanation: null,
      lines: [
        {
          kind: "removed",
          oldLineNumber: params.startLine > 0 ? params.startLine : null,
          newLineNumber: null,
          segments: [{ text: oldPrefix }, { text: oldVer, emphasized: true }],
        },
        {
          kind: "added",
          oldLineNumber: null,
          newLineNumber: params.startLine > 0 ? params.startLine : null,
          segments: [{ text: oldPrefix }, { text: fixedVersion, emphasized: true }],
        },
      ],
    };
  }

  const rawLines = rawSnippet.split("\n");
  const hasLineNumbers = params.startLine > 0;

  let matches = rawLines.map((line) => findVersionInLine(line, metadataVersion, false));
  if (!matches.some(Boolean)) {
    matches = rawLines.map((line) => findVersionInLine(line, metadataVersion, true));
  }

  const diffLines: InlineDiffLine[] = [];
  let oldCursor = hasLineNumbers ? params.startLine : 1;
  let newCursor = hasLineNumbers ? params.startLine : 1;
  let detectedOldVersion: string | null = metadataVersion;
  let removedCount = 0;
  let addedCount = 0;

  for (let i = 0; i < rawLines.length; i += 1) {
    const line = rawLines[i];
    const match = matches[i];

    if (match) {
      const replacement = formatReplacementVersion(match.value, fixedVersion);
      if (replacement !== match.value) {
        if (!detectedOldVersion) {
          detectedOldVersion = match.value.replace(/^[vV]/, "");
        }
        diffLines.push({
          kind: "removed",
          oldLineNumber: hasLineNumbers ? oldCursor : null,
          newLineNumber: null,
          segments: makeSpanSegments(line, match.start, match.end),
        });
        diffLines.push({
          kind: "added",
          oldLineNumber: null,
          newLineNumber: hasLineNumbers ? newCursor : null,
          segments: makeSpanSegments(line, match.start, match.end, replacement),
        });
        oldCursor += 1;
        newCursor += 1;
        removedCount += 1;
        addedCount += 1;
        continue;
      }
    }

    diffLines.push({
      kind: "context",
      oldLineNumber: hasLineNumbers ? oldCursor : null,
      newLineNumber: hasLineNumbers ? newCursor : null,
      segments: [{ text: line }],
    });
    oldCursor += 1;
    newCursor += 1;
  }

  if (removedCount === 0) {
    const fallbackOld = rawLines.map((line, idx): InlineDiffLine => ({
      kind: "removed",
      oldLineNumber: hasLineNumbers ? params.startLine + idx : null,
      newLineNumber: null,
      segments: [{ text: line }],
    }));
    const targetPrefix = metadataPackage ? `${metadataPackage}@` : `${rawLines[0]} → `;
    return {
      oldVersion: metadataVersion,
      newVersion: fixedVersion,
      removedCount: fallbackOld.length,
      addedCount: 1,
      modifiedCount: 0,
      hasProposedPatch: true,
      explanation: null,
      lines: [
        ...fallbackOld,
        {
          kind: "added",
          oldLineNumber: null,
          newLineNumber: hasLineNumbers ? params.startLine : null,
          segments: [{ text: targetPrefix }, { text: fixedVersion, emphasized: true }],
        },
      ],
    };
  }

  return {
    oldVersion: detectedOldVersion,
    newVersion: fixedVersion,
    removedCount,
    addedCount,
    modifiedCount: 0,
    hasProposedPatch: true,
    explanation: null,
    lines: diffLines,
  };
}

const PROSE_STARTER_RE =
  /^(?:utiliser|utilisez|use|migrer|migrez|migrate|remplacer|remplacez|replace|passer|passez|pass|sanitizer|sanitize|canonicaliser|canonicalize|éviter|évitez|avoid|review|upgrade|mettre|vérifier|verify|valider|validate|préférer|prefer|ne\s+pas|do\s+not|never)\b/i;

function looksLikeCodeSnippet(text: string): boolean {
  const trimmed = text.trim();
  if (!trimmed) return false;
  if (trimmed.includes("\n")) return true;
  if (PROSE_STARTER_RE.test(trimmed)) return false;

  const hasCall = /[A-Za-z_][\w.]*\s*\([^)]*\)/.test(trimmed);
  const hasAssignment = /(?:^|\s)(?:const|let|var|return|val|mut)?\s*[A-Za-z_][\w.]*\s*(?::=|=)\s*\S/.test(
    trimmed,
  );
  const hasCodePunctuation = /=>|::|;|<\/?[A-Za-z][\w.-]*|\{\s*[\w"']/.test(trimmed);
  return hasCall || hasAssignment || hasCodePunctuation;
}

function alignSingleLinePrefix(originalLine: string, candidateCode: string): string {
  const origTrimmed = originalLine.trim();
  const candTrimmed = candidateCode.trim();
  const leadingIndent = originalLine.match(/^\s*/)?.[0] ?? "";

  // Already includes its own statement prefix (assignment or return)
  if (/^(?:return\s+|(?:const|let|var)\s+|[\w.]+\s*(?::=|=)\s*)/.test(candTrimmed)) {
    return `${leadingIndent}${candTrimmed}`;
  }

  // Preserve assignment prefix (`cfg = ...`, `const x = ...`) or `return ` when replacing an expression
  const prefixMatch = origTrimmed.match(
    /^((?:const|let|var)\s+[A-Za-z_][\w]*\s*=\s*|[A-Za-z_][\w.,\s]*\s*(?::=|=)\s*|return\s+)/,
  );
  if (prefixMatch) {
    const rhs = origTrimmed.slice(prefixMatch[1].length);
    const endsWithSemi = rhs.endsWith(";") && !candTrimmed.endsWith(";");
    return `${leadingIndent}${prefixMatch[1]}${candTrimmed}${endsWithSemi ? ";" : ""}`;
  }

  const endsWithSemi = origTrimmed.endsWith(";") && !candTrimmed.endsWith(";");
  return `${leadingIndent}${candTrimmed}${endsWithSemi ? ";" : ""}`;
}

function extractSastReplacement(
  snippetLines: string[],
  remediationSummary: string | null | undefined,
  metadata: unknown,
): { replacementLines: string[] | null; explanation: string | null } {
  const summary = remediationSummary?.replace(/\r\n/g, "\n").trim() ?? "";

  // 1. Explicit structured fix in metadata (`metadata.fix` / `metadata.suggested_fix`)
  const metaFix =
    readMetadataString(metadata, "fix") ?? readMetadataString(metadata, "suggested_fix");
  if (metaFix) {
    return {
      replacementLines: metaFix.replace(/\r\n/g, "\n").split("\n"),
      explanation: summary || null,
    };
  }

  if (!summary) {
    return { replacementLines: null, explanation: null };
  }

  // 2. Markdown fenced code block inside remediation summary
  const fenceMatch = summary.match(/```[A-Za-z0-9_-]*\n([\s\S]*?)```/);
  if (fenceMatch && fenceMatch[1].trim()) {
    const code = fenceMatch[1].trimEnd();
    const prose = summary.replace(fenceMatch[0], "").trim();
    return {
      replacementLines: code.split("\n"),
      explanation: prose || null,
    };
  }

  // 3. Colon-introduced code example: e.g. "Use parameterized queries: cursor.execute(...)"
  // Guard against code colons such as Python `def foo():` or Go/TS object literals.
  const firstLineEnd = summary.indexOf("\n");
  const colonIdx = summary.indexOf(":");
  if (
    colonIdx > 0 &&
    colonIdx < summary.length - 1 &&
    (firstLineEnd === -1 || colonIdx < firstLineEnd)
  ) {
    const lhs = summary.slice(0, colonIdx).trim();
    const rhs = summary.slice(colonIdx + 1).trim();
    const lhsIsBlockHeader =
      /^(?:async\s+def|def|class|if|elif|else|for|while|with|try|except|finally|match|case|switch|default)\b/.test(
        lhs,
      ) || lhs.endsWith(")");
    if (!lhsIsBlockHeader && !looksLikeCodeSnippet(lhs) && looksLikeCodeSnippet(rhs)) {
      const replacementLines =
        snippetLines.length === 1 && !rhs.includes("\n")
          ? [alignSingleLinePrefix(snippetLines[0], rhs)]
          : rhs.split("\n");
      return {
        replacementLines,
        explanation: lhs || summary,
      };
    }
  }

  // 4. Inline backtick code span (`yaml.safe_load(stream)`)
  const backtickMatch = summary.match(/`([^`\n]+)`/);
  if (backtickMatch && looksLikeCodeSnippet(backtickMatch[1])) {
    const code = backtickMatch[1].trim();
    const replacementLines =
      snippetLines.length === 1
        ? [alignSingleLinePrefix(snippetLines[0], code)]
        : code.split("\n");
    return {
      replacementLines,
      explanation: summary,
    };
  }

  // 5. Raw OpenGrep autofix stored directly in remediation_summary
  if (looksLikeCodeSnippet(summary)) {
    const replacementLines =
      snippetLines.length === 1 && !summary.includes("\n")
        ? [alignSingleLinePrefix(snippetLines[0], summary)]
        : summary.split("\n");
    return {
      replacementLines,
      explanation: null,
    };
  }

  // 6. Imperative single-call replacement: "Utiliser yaml.safe_load(stream)."
  if (snippetLines.length === 1) {
    const callDirective = summary.match(
      /^(?:utiliser|utilisez|use|replace\s+with|remplacer\s+par)\s+([A-Za-z_][\w.]*\([^)\n]+\))\.?$/i,
    );
    if (callDirective && callDirective[1]) {
      return {
        replacementLines: [alignSingleLinePrefix(snippetLines[0], callDirective[1])],
        explanation: summary,
      };
    }

    // 7. Unambiguous same-namespace drop-in method swap (e.g. hashlib.md5 -> hashlib.sha256)
    // Only apply when remediation does not require adding extra parameters ("avec" / "with").
    if (!/\b(?:avec|with|sans|without)\b/i.test(summary)) {
      const dottedCandidates = summary.match(/\b([A-Za-z_][\w]*)\.([A-Za-z_][\w]*)\b/g) ?? [];
      for (const candidate of dottedCandidates) {
        const [ns, nextFn] = candidate.split(".");
        const oldCallRe = new RegExp(`\\b(${escapeRegExp(ns)})\\.([A-Za-z_][\\w]*)\\s*\\(`);
        const oldMatch = oldCallRe.exec(snippetLines[0]);
        if (oldMatch && oldMatch[2] !== nextFn) {
          const patched = snippetLines[0].replace(
            `${ns}.${oldMatch[2]}(`,
            `${ns}.${nextFn}(`,
          );
          return {
            replacementLines: [patched],
            explanation: summary,
          };
        }
      }
    }
  }

  return { replacementLines: null, explanation: summary };
}

/**
 * Builds a Git-style inline diff for a SAST alert.
 *
 * When a concrete replacement snippet is available (OpenGrep `extra.fix`, `metadata.fix`,
 * fenced/backtick/colon-introduced code, or safe drop-in call replacement), emits both
 * red (`-`) and green (`+`) lines with intra-line character highlighting.
 * Otherwise emits the vulnerable lines flagged in red (`-`) alongside the textual guidance
 * so Snippet and Remediation still live in a single unified view without fabricating code.
 */
export function buildSastInlineDiff(params: {
  snippet: string | null | undefined;
  startLine: number;
  remediationSummary: string | null | undefined;
  metadata: unknown;
}): InlineDiffModel | null {
  const rawSnippet = params.snippet?.replace(/\r\n/g, "\n").trimEnd() ?? "";
  if (!rawSnippet) return null;

  const oldLines = rawSnippet.split("\n");
  const hasLineNumbers = params.startLine > 0;
  const { replacementLines, explanation } = extractSastReplacement(
    oldLines,
    params.remediationSummary,
    params.metadata,
  );

  if (!replacementLines || replacementLines.join("\n") === oldLines.join("\n")) {
    return {
      oldVersion: null,
      newVersion: null,
      removedCount: 0,
      addedCount: 0,
      modifiedCount: oldLines.length,
      hasProposedPatch: false,
      explanation,
      lines: oldLines.map((line, idx) => ({
        kind: "modify",
        oldLineNumber: hasLineNumbers ? params.startLine + idx : null,
        newLineNumber: null,
        segments: [{ text: line }],
      })),
    };
  }

  // Keep shared leading & trailing context lines unchanged when multi-line snippets match
  let prefixCount = 0;
  while (
    prefixCount < oldLines.length &&
    prefixCount < replacementLines.length &&
    oldLines[prefixCount] === replacementLines[prefixCount]
  ) {
    prefixCount += 1;
  }

  let suffixCount = 0;
  while (
    suffixCount < oldLines.length - prefixCount &&
    suffixCount < replacementLines.length - prefixCount &&
    oldLines[oldLines.length - 1 - suffixCount] ===
      replacementLines[replacementLines.length - 1 - suffixCount]
  ) {
    suffixCount += 1;
  }

  const diffLines: InlineDiffLine[] = [];
  let oldCursor = hasLineNumbers ? params.startLine : 1;
  let newCursor = hasLineNumbers ? params.startLine : 1;

  for (let i = 0; i < prefixCount; i += 1) {
    diffLines.push({
      kind: "context",
      oldLineNumber: hasLineNumbers ? oldCursor : null,
      newLineNumber: hasLineNumbers ? newCursor : null,
      segments: [{ text: oldLines[i] }],
    });
    oldCursor += 1;
    newCursor += 1;
  }

  const removedSlice = oldLines.slice(prefixCount, oldLines.length - suffixCount);
  const addedSlice = replacementLines.slice(prefixCount, replacementLines.length - suffixCount);

  if (removedSlice.length === 1 && addedSlice.length === 1) {
    const pair = computeInlinePairSegments(removedSlice[0], addedSlice[0]);
    diffLines.push({
      kind: "removed",
      oldLineNumber: hasLineNumbers ? oldCursor : null,
      newLineNumber: null,
      segments: pair.removed,
    });
    diffLines.push({
      kind: "added",
      oldLineNumber: null,
      newLineNumber: hasLineNumbers ? newCursor : null,
      segments: pair.added,
    });
    oldCursor += 1;
    newCursor += 1;
  } else {
    for (const line of removedSlice) {
      diffLines.push({
        kind: "removed",
        oldLineNumber: hasLineNumbers ? oldCursor : null,
        newLineNumber: null,
        segments: [{ text: line }],
      });
      oldCursor += 1;
    }
    for (const line of addedSlice) {
      diffLines.push({
        kind: "added",
        oldLineNumber: null,
        newLineNumber: hasLineNumbers ? newCursor : null,
        segments: [{ text: line }],
      });
      newCursor += 1;
    }
  }

  for (let i = oldLines.length - suffixCount; i < oldLines.length; i += 1) {
    diffLines.push({
      kind: "context",
      oldLineNumber: hasLineNumbers ? oldCursor : null,
      newLineNumber: hasLineNumbers ? newCursor : null,
      segments: [{ text: oldLines[i] }],
    });
    oldCursor += 1;
    newCursor += 1;
  }

  return {
    oldVersion: null,
    newVersion: null,
    removedCount: removedSlice.length,
    addedCount: addedSlice.length,
    modifiedCount: 0,
    hasProposedPatch: true,
    explanation,
    lines: diffLines,
  };
}
