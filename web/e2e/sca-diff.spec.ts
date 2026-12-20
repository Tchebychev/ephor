import { expect, test } from "@playwright/test";

import { buildScaInlineDiff } from "../src/utils/scaDiff";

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

  test("returns null when no fixed_version is available", () => {
    const diff = buildScaInlineDiff({
      snippet: "Pillow==10.2.0",
      startLine: 10,
      fixedVersion: null,
      metadata: {},
    });
    expect(diff).toBeNull();
  });
});
