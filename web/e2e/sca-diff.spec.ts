import { expect, test } from "@playwright/test";

import { buildSastInlineDiff, buildScaInlineDiff } from "../src/utils/remediationDiff";

test.describe("buildScaInlineDiff", () => {
  test("preserves context lines and highlights exact version in poetry.lock snippet", () => {
    const diff = buildScaInlineDiff({
      snippet: '[[package]]\nname = "urllib3"\nversion = "2.2.3"',
      startLine: 312,
      fixedVersion: "2.3.1",
      metadata: { package: "urllib3" },
    });

    expect(diff).not.toBeNull();
    expect(diff!.oldVersion).toBe("2.2.3");
    expect(diff!.newVersion).toBe("2.3.1");
    expect(diff!.removedCount).toBe(1);
    expect(diff!.addedCount).toBe(1);
    expect(diff!.lines).toHaveLength(4);
    expect(diff!.lines[0]).toMatchObject({ kind: "context", oldLineNumber: 312, newLineNumber: 312 });
    expect(diff!.lines[1]).toMatchObject({ kind: "context", oldLineNumber: 313, newLineNumber: 313 });
    expect(diff!.lines[2]).toEqual({
      kind: "removed",
      oldLineNumber: 314,
      newLineNumber: null,
      segments: [{ text: 'version = "' }, { text: "2.2.3", emphasized: true }, { text: '"' }],
    });
    expect(diff!.lines[3]).toEqual({
      kind: "added",
      oldLineNumber: null,
      newLineNumber: 314,
      segments: [{ text: 'version = "' }, { text: "2.3.1", emphasized: true }, { text: '"' }],
    });
  });

  test("handles package-lock.json, requirements.txt, gradle.lockfile, go.sum (preserving v prefix), and osv-scanner pkg@ver", () => {
    const cases = [
      {
        snippet: '"node_modules/next": { "version": "15.1.3" }',
        fixedVersion: "15.2.3",
        metadata: {},
        removedMark: "15.1.3",
        addedMark: "15.2.3",
      },
      {
        snippet: "Pillow==10.2.0",
        fixedVersion: "10.3.0",
        metadata: {},
        removedMark: "10.2.0",
        addedMark: "10.3.0",
      },
      {
        snippet: "org.springframework:spring-webmvc=6.1.12",
        fixedVersion: "6.1.14",
        metadata: {},
        removedMark: "6.1.12",
        addedMark: "6.1.14",
      },
      {
        snippet: "golang.org/x/net v0.33.0 h1:abc=",
        fixedVersion: "0.36.0",
        metadata: {},
        removedMark: "v0.33.0",
        addedMark: "v0.36.0",
      },
      {
        snippet: "PyPI:urllib3@2.2.3",
        fixedVersion: "2.3.1",
        metadata: { package: "urllib3", version: "2.2.3", ecosystem: "PyPI" },
        removedMark: "2.2.3",
        addedMark: "2.3.1",
      },
    ];

    for (const tc of cases) {
      const diff = buildScaInlineDiff({
        snippet: tc.snippet,
        startLine: 10,
        fixedVersion: tc.fixedVersion,
        metadata: tc.metadata,
      });
      expect(diff).not.toBeNull();
      const removed = diff!.lines.find((l) => l.kind === "removed");
      const added = diff!.lines.find((l) => l.kind === "added");
      expect(removed?.segments.find((s) => s.emphasized)?.text).toBe(tc.removedMark);
      expect(added?.segments.find((s) => s.emphasized)?.text).toBe(tc.addedMark);
    }
  });

  test("marks the original excerpt for modification when no version change can be shown", () => {
    const cases = [
      { snippet: "Pillow==10.2.0", fixedVersion: null },
      { snippet: 'name = "Pillow"', fixedVersion: "10.3.0" },
      { snippet: "Pillow==10.3.0", fixedVersion: "10.3.0" },
    ];
    for (const { snippet, fixedVersion } of cases) {
      expect(
        buildScaInlineDiff({ snippet, startLine: 10, fixedVersion, metadata: {} }),
      ).toMatchObject({
        hasProposedPatch: false,
        removedCount: 0,
        addedCount: 0,
        lines: [{ kind: "modify", oldLineNumber: 10, segments: [{ text: snippet }] }],
      });
    }
  });

  test("does not fabricate a patch when neither a snippet nor the current version is known", () => {
    expect(
      buildScaInlineDiff({
        snippet: null,
        startLine: 0,
        fixedVersion: "10.3.0",
        metadata: { package: "Pillow" },
      }),
    ).toBeNull();
  });
});

test.describe("buildSastInlineDiff", () => {
  test("extracts colon-introduced parameterized query fix and highlights only changed inner args", () => {
    const diff = buildSastInlineDiff({
      snippet: `cursor.execute(f"SELECT id, total FROM invoices WHERE ref = '{customer_ref}'")`,
      startLine: 47,
      remediationSummary:
        'Use parameterized queries: cursor.execute("SELECT id, total FROM invoices WHERE ref = %s", (customer_ref,))',
      metadata: { cwe: "CWE-89" },
    });

    expect(diff).not.toBeNull();
    expect(diff!.hasProposedPatch).toBe(true);
    expect(diff!.removedCount).toBe(1);
    expect(diff!.addedCount).toBe(1);
    expect(diff!.explanation).toBe("Use parameterized queries");
    expect(diff!.lines[0].kind).toBe("removed");
    expect(diff!.lines[0].segments[0]).toEqual({ text: "cursor.execute(" });
    expect(diff!.lines[1].kind).toBe("added");
    expect(diff!.lines[1].segments[0]).toEqual({ text: "cursor.execute(" });
  });

  test("preserves assignment prefix for single-call replacement and swaps drop-in hashlib method", () => {
    const yamlDiff = buildSastInlineDiff({
      snippet: "cfg = yaml.load(stream, Loader=yaml.Loader)",
      startLine: 95,
      remediationSummary: "Utiliser yaml.safe_load(stream).",
      metadata: {},
    });
    expect(yamlDiff!.hasProposedPatch).toBe(true);
    const yamlAdded = yamlDiff!.lines.find((l) => l.kind === "added")!;
    expect(yamlAdded.segments.map((s) => s.text).join("")).toBe("cfg = yaml.safe_load(stream)");

    const hashDiff = buildSastInlineDiff({
      snippet: "return hashlib.md5(payload).hexdigest()",
      startLine: 18,
      remediationSummary: "Migrer vers hashlib.sha256 ou blake2b.",
      metadata: {},
    });
    expect(hashDiff!.hasProposedPatch).toBe(true);
    const hashRemoved = hashDiff!.lines.find((l) => l.kind === "removed")!;
    const hashAdded = hashDiff!.lines.find((l) => l.kind === "added")!;
    expect(hashRemoved.segments.find((s) => s.emphasized)?.text).toBe("md5");
    expect(hashAdded.segments.find((s) => s.emphasized)?.text).toBe("sha256");
  });

  test("handles multi-line OpenGrep autofix keeping shared context lines", () => {
    const diff = buildSastInlineDiff({
      snippet: "def load(raw):\n    return pickle.loads(raw)\n",
      startLine: 10,
      remediationSummary: "def load(raw):\n    return json.loads(raw)",
      metadata: {},
    });
    expect(diff!.hasProposedPatch).toBe(true);
    expect(diff!.lines[0]).toMatchObject({ kind: "context", oldLineNumber: 10, newLineNumber: 10 });
    expect(diff!.lines[1].kind).toBe("removed");
    expect(diff!.lines[2].kind).toBe("added");
    expect(diff!.lines[1].segments.find((s) => s.emphasized)?.text).toBe("pickle");
    expect(diff!.lines[2].segments.find((s) => s.emphasized)?.text).toBe("json");
  });

  test("marks vulnerable snippet as modify (~) without fabricating broken code for prose-only guidance", () => {
    const diff = buildSastInlineDiff({
      snippet: "return eval(`(${expression})`);",
      startLine: 44,
      remediationSummary: "Remplacer par un parseur d'expressions deterministe (AST).",
      metadata: { cwe: "CWE-95" },
    });
    expect(diff!.hasProposedPatch).toBe(false);
    expect(diff!.removedCount).toBe(0);
    expect(diff!.addedCount).toBe(0);
    expect(diff!.modifiedCount).toBe(1);
    expect(diff!.lines).toHaveLength(1);
    expect(diff!.lines[0].kind).toBe("modify");
  });
});
