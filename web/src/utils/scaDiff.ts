export interface DiffSegment {
  text: string;
  emphasized?: boolean;
}

export interface ScaDiffLine {
  kind: "context" | "removed" | "added";
  oldLineNumber: number | null;
  newLineNumber: number | null;
  segments: DiffSegment[];
}

export interface ScaInlineDiff {
  oldVersion: string | null;
  newVersion: string;
  removedCount: number;
  addedCount: number;
  lines: ScaDiffLine[];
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

function formatReplacement(matchedOld: string, fixedVersion: string): string {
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
  // 1. Exact version from alert metadata (e.g. osv-scanner metadata.version)
  if (metadataVersion) {
    const bareMeta = metadataVersion.replace(/^[vV]/, "");
    const exactRe = new RegExp(
      `(?<![0-9A-Za-z.])(v?${escapeRegExp(bareMeta)})(?![0-9A-Za-z.])`,
    );
    const exact = findCapturedSpan(line, exactRe);
    if (exact) return exact;
  }

  // 2. Keyed version fields: version = "2.2.3", "version": "15.1.3", <version>6.1.12</version>
  const keyedPatterns = [
    /["']?version["']?\s*[:=]\s*["']?[\^~]?(v?\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.-]+)?)["']?/i,
    /<version>\s*(v?\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.-]+)?)\s*<\/version>/i,
  ];
  for (const re of keyedPatterns) {
    const hit = findCapturedSpan(line, re);
    if (hit) return hit;
  }

  // 3. Manifest/lockfile specifiers: Pillow==10.2.0, spring-webmvc=6.1.12, PyPI:urllib3@2.2.3, "lodash": "^4.17.15"
  const specifierPatterns = [
    /(?:==|>=|<=|~=|!=|[@=:])\s*[\^~]?(v?\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.-]+)?)/,
    /["'][\^~]?(v?\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.-]+)?)["']/,
    // Go module lines: golang.org/x/net v0.33.0 h1:...
    /(?:^|\s)(v\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)(?=\s|$)/,
  ];
  for (const re of specifierPatterns) {
    const hit = findCapturedSpan(line, re);
    if (hit) return hit;
  }

  // 4. Fallback bare semver token if nothing more specific matched anywhere in the snippet
  if (allowLooseSemver) {
    const looseRe = /(?<![0-9A-Za-z.])(v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)(?![0-9A-Za-z.])/;
    return findCapturedSpan(line, looseRe);
  }

  return null;
}

function makeSegments(line: string, start: number, end: number, replacement?: string): DiffSegment[] {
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
 * Builds a Git-style inline diff for an SCA alert by replacing the vulnerable
 * dependency version inside the snippet with `fixedVersion` and preserving
 * surrounding context lines.
 */
export function buildScaInlineDiff(params: {
  snippet: string | null | undefined;
  startLine: number;
  fixedVersion: string | null | undefined;
  metadata: unknown;
}): ScaInlineDiff | null {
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

  const diffLines: ScaDiffLine[] = [];
  let oldCursor = hasLineNumbers ? params.startLine : 1;
  let newCursor = hasLineNumbers ? params.startLine : 1;
  let detectedOldVersion: string | null = metadataVersion;
  let removedCount = 0;
  let addedCount = 0;

  for (let i = 0; i < rawLines.length; i += 1) {
    const line = rawLines[i];
    const match = matches[i];

    if (match) {
      const replacement = formatReplacement(match.value, fixedVersion);
      if (replacement !== match.value) {
        if (!detectedOldVersion) {
          detectedOldVersion = match.value.replace(/^[vV]/, "");
        }
        diffLines.push({
          kind: "removed",
          oldLineNumber: hasLineNumbers ? oldCursor : null,
          newLineNumber: null,
          segments: makeSegments(line, match.start, match.end),
        });
        diffLines.push({
          kind: "added",
          oldLineNumber: null,
          newLineNumber: hasLineNumbers ? newCursor : null,
          segments: makeSegments(line, match.start, match.end, replacement),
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
    const fallbackOld = rawLines.map((line, idx): ScaDiffLine => ({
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
    lines: diffLines,
  };
}
