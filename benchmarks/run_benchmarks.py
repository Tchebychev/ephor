#!/usr/bin/env python3
"""Offline TP/FP accuracy and runtime benchmark runner for ephor."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


@dataclass
class SuiteMetrics:
    name: str
    pillar: str
    tp: int
    fp: int | None
    precision: float | None
    duration_ms: int
    exit_code_vuln: int
    exit_code_clean: int | None


@dataclass
class Regression:
    suite: str
    metric: str
    expected: str
    actual: str


def run_offline_scan(
    ephor_bin: Path,
    target: Path,
    pillar: str | None = None,
    extra_args: list[str] | None = None,
) -> tuple[int, dict[str, Any], int]:
    """Executes `ephor scan --offline --format json` and returns (exit_code, parsed_json, duration_ms)."""
    cmd = [str(ephor_bin), "scan", str(target), "--offline", "--format", "json"]
    if pillar:
        cmd.extend(["--only", pillar])
    if extra_args:
        cmd.extend(extra_args)

    env = os.environ.copy()
    # Enforce strict network isolation at process environment level as defense-in-depth.
    env["HTTP_PROXY"] = "http://127.0.0.1:9"
    env["HTTPS_PROXY"] = "http://127.0.0.1:9"
    env["NO_PROXY"] = ""

    start = time.monotonic()
    proc = subprocess.run(cmd, capture_output=True, text=True, env=env, check=False)
    elapsed_ms = int((time.monotonic() - start) * 1000)

    if not proc.stdout.strip():
        raise RuntimeError(
            f"ephor produced empty JSON output (exit {proc.returncode}) for {target}: {proc.stderr.strip()}"
        )
    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            f"invalid JSON from ephor (exit {proc.returncode}) for {target}: {exc}\nstderr: {proc.stderr}"
        ) from exc

    return proc.returncode, payload, elapsed_ms


def compute_precision(tp: int, fp: int) -> float:
    total = tp + fp
    if total == 0:
        return 1.0
    return round(tp / total, 4)


def run_sast_curated(ephor_bin: Path, repo_root: Path) -> SuiteMetrics:
    vuln_dir = repo_root / "tests" / "fixtures" / "sast" / "vulnerable"
    clean_dir = repo_root / "tests" / "fixtures" / "sast" / "clean"

    code_v, data_v, dur_v = run_offline_scan(ephor_bin, vuln_dir, pillar="sast")
    code_c, data_c, dur_c = run_offline_scan(ephor_bin, clean_dir, pillar="sast")

    if data_v["summary"]["engines_failed"] != 0 or data_c["summary"]["engines_failed"] != 0:
        raise RuntimeError("SAST engine failed during curated benchmark")

    tp = len(data_v["findings"])
    fp = len(data_c["findings"])
    return SuiteMetrics(
        name="sast_curated",
        pillar="sast",
        tp=tp,
        fp=fp,
        precision=compute_precision(tp, fp),
        duration_ms=dur_v + dur_c,
        exit_code_vuln=code_v,
        exit_code_clean=code_c,
    )


def run_sca_curated(ephor_bin: Path, repo_root: Path) -> SuiteMetrics:
    sca_root = repo_root / "tests" / "fixtures" / "sca"
    ecosystems = ["npm", "pypi", "go", "maven", "cargo"]
    total_tp = 0
    total_ms = 0
    last_code_v = 0

    for eco in ecosystems:
        code, data, dur = run_offline_scan(ephor_bin, sca_root / eco, pillar="sca")
        if data["summary"]["engines_failed"] != 0:
            raise RuntimeError(f"SCA engine failed on curated fixture '{eco}'")
        total_ms += dur
        last_code_v = code
        if len(data["findings"]) > 0:
            total_tp += 1

    code_c, data_c, dur_c = run_offline_scan(ephor_bin, sca_root / "clean", pillar="sca")
    if data_c["summary"]["engines_failed"] != 0:
        raise RuntimeError("SCA engine failed on clean fixture")

    fp = len(data_c["findings"])
    return SuiteMetrics(
        name="sca_curated",
        pillar="sca",
        tp=total_tp,
        fp=fp,
        precision=compute_precision(total_tp, fp),
        duration_ms=total_ms + dur_c,
        exit_code_vuln=last_code_v,
        exit_code_clean=code_c,
    )


def _init_git(path: Path) -> None:
    subprocess.run(["git", "init", "-b", "main"], cwd=path, check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.name", "ephor-bench"], cwd=path, check=True, capture_output=True
    )
    subprocess.run(
        ["git", "config", "user.email", "bench@ephor.local"],
        cwd=path,
        check=True,
        capture_output=True,
    )


def run_secrets_curated(ephor_bin: Path) -> SuiteMetrics:
    """Builds synthetic TP (working-tree + deleted Git history) and clean FP repos at runtime."""
    tmp_root = Path(tempfile.mkdtemp(prefix="ephor-bench-secrets-"))
    try:
        vuln = tmp_root / "vuln"
        clean = tmp_root / "clean"
        vuln.mkdir()
        clean.mkdir()

        # Construct synthetic test tokens dynamically so zero secret literals exist in source.
        history_token = "".join(["AKIA", "IOSFODNN7", "BENCH01"])
        worktree_token = "".join(["ghp", "_", "9aBcDeFgHiJk", "LmNoPqRsTuVw", "XyZ0123Yzaf6"])

        _init_git(vuln)
        (vuln / "legacy.env").write_text(f"AWS_ACCESS_KEY_ID={history_token}\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=vuln, check=True, capture_output=True)
        subprocess.run(
            ["git", "commit", "-m", "add synthetic key"], cwd=vuln, check=True, capture_output=True
        )
        subprocess.run(["git", "rm", "legacy.env"], cwd=vuln, check=True, capture_output=True)
        subprocess.run(
            ["git", "commit", "-m", "delete key"], cwd=vuln, check=True, capture_output=True
        )
        (vuln / "runtime.env").write_text(f"GITHUB_TOKEN={worktree_token}\n", encoding="utf-8")

        _init_git(clean)
        (clean / "app.env").write_text("API_KEY=YOUR_API_KEY\nMODE=production\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=clean, check=True, capture_output=True)
        subprocess.run(
            ["git", "commit", "-m", "add safe config"], cwd=clean, check=True, capture_output=True
        )

        code_v, data_v, dur_v = run_offline_scan(ephor_bin, vuln, pillar="secrets")
        code_c, data_c, dur_c = run_offline_scan(ephor_bin, clean, pillar="secrets")

        if data_v["summary"]["engines_failed"] != 0 or data_c["summary"]["engines_failed"] != 0:
            raise RuntimeError("Secrets engine failed during curated benchmark")

        serialized_v = json.dumps(data_v)
        if history_token in serialized_v or worktree_token in serialized_v:
            raise RuntimeError("SECURITY REGRESSION: raw synthetic secret leaked into JSON report")

        tp = len(data_v["findings"])
        fp = len(data_c["findings"])
        return SuiteMetrics(
            name="secrets_curated",
            pillar="secrets",
            tp=tp,
            fp=fp,
            precision=compute_precision(tp, fp),
            duration_ms=dur_v + dur_c,
            exit_code_vuln=code_v,
            exit_code_clean=code_c,
        )
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


def run_public_corpus(ephor_bin: Path, corpus_dir: Path) -> SuiteMetrics:
    code, data, dur = run_offline_scan(ephor_bin, corpus_dir, pillar="sast")
    if data["summary"]["engines_failed"] != 0:
        raise RuntimeError(f"SAST engine failed on public corpus {corpus_dir}")
    findings_count = len(data["findings"])
    return SuiteMetrics(
        name="public_owasp_juice_shop",
        pillar="sast",
        tp=findings_count,
        fp=None,
        precision=None,
        duration_ms=dur,
        exit_code_vuln=code,
        exit_code_clean=None,
    )


def run_public_corpus_secrets(ephor_bin: Path, corpus_dir: Path) -> SuiteMetrics:
    code, data, dur = run_offline_scan(ephor_bin, corpus_dir, pillar="secrets")
    if data["summary"]["engines_failed"] != 0:
        raise RuntimeError(f"Secrets engine failed on public corpus {corpus_dir}")
    findings = data["findings"]
    if findings:
        by_rule: dict[str, int] = {}
        for f in findings:
            rid = f.get("rule_id", "unknown")
            by_rule[rid] = by_rule.get(rid, 0) + 1
        print(f"public_owasp_juice_shop_secrets findings by rule: {by_rule}")
    return SuiteMetrics(
        name="public_owasp_juice_shop_secrets",
        pillar="secrets",
        tp=len(findings),
        fp=None,
        precision=None,
        duration_ms=dur,
        exit_code_vuln=code,
        exit_code_clean=None,
    )


def evaluate_thresholds(
    metrics_list: list[SuiteMetrics], thresholds: dict[str, Any]
) -> list[Regression]:
    """Compares observed suite metrics against configured accuracy & latency thresholds."""
    regressions: list[Regression] = []
    suite_rules = thresholds.get("suites", {})

    for m in metrics_list:
        rule = suite_rules.get(m.name)
        if not rule:
            continue

        min_tp = rule.get("min_tp")
        if min_tp is not None and m.tp < min_tp:
            regressions.append(
                Regression(m.name, "tp", f">= {min_tp}", str(m.tp))
            )

        max_fp = rule.get("max_fp")
        if max_fp is not None and m.fp is not None and m.fp > max_fp:
            regressions.append(
                Regression(m.name, "fp", f"<= {max_fp}", str(m.fp))
            )

        max_findings = rule.get("max_findings")
        if max_findings is not None and m.tp > max_findings:
            regressions.append(
                Regression(m.name, "findings", f"<= {max_findings}", str(m.tp))
            )

        max_ms = rule.get("max_duration_ms")
        if max_ms is not None and m.duration_ms > max_ms:
            regressions.append(
                Regression(m.name, "duration_ms", f"<= {max_ms}ms", f"{m.duration_ms}ms")
            )

    return regressions


def format_markdown_summary(
    metrics_list: list[SuiteMetrics], regressions: list[Regression]
) -> str:
    lines = [
        "## ephor Offline Accuracy & Performance Benchmarks",
        "",
        "| Suite | Pillar | TP / Findings | FP | Precision | Duration (ms) | Status |",
        "|---|---|---:|---:|---:|---:|---|",
    ]
    failed_suites = {r.suite for r in regressions}
    for m in metrics_list:
        status = "FAIL" if m.name in failed_suites else "PASS"
        fp_cell = "N/A" if m.fp is None else str(m.fp)
        precision_cell = "N/A" if m.precision is None else f"{m.precision:.2%}"
        lines.append(
            f"| `{m.name}` | `{m.pillar}` | {m.tp} | {fp_cell} | {precision_cell} | {m.duration_ms} | {status} |"
        )

    if regressions:
        lines.extend(["", "### Regressions Detected", ""])
        for r in regressions:
            lines.append(
                f"- **`{r.suite}.{r.metric}`**: expected `{r.expected}`, got `{r.actual}`"
            )
    else:
        lines.extend(["", "All benchmark thresholds passed."])

    return "\n".join(lines) + "\n"


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run offline ephor TP/FP and latency benchmarks.")
    parser.add_argument("--ephor", required=True, type=Path, help="Path to ephor CLI binary")
    parser.add_argument(
        "--thresholds",
        default=Path("benchmarks/thresholds.json"),
        type=Path,
        help="Path to benchmark thresholds JSON",
    )
    parser.add_argument(
        "--repo-root",
        default=Path("."),
        type=Path,
        help="Path to ephor repository root",
    )
    parser.add_argument(
        "--public-corpus",
        default=None,
        type=Path,
        help="Optional local path to pinned public OWASP corpus checkout",
    )
    parser.add_argument(
        "--output",
        default=Path("benchmark-results.json"),
        type=Path,
        help="Output path for JSON benchmark metrics",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    thresholds = json.loads(args.thresholds.read_text(encoding="utf-8"))

    metrics = [
        run_sast_curated(args.ephor, args.repo_root),
        run_sca_curated(args.ephor, args.repo_root),
        run_secrets_curated(args.ephor),
    ]
    if args.public_corpus is not None:
        metrics.append(run_public_corpus(args.ephor, args.public_corpus))
        metrics.append(run_public_corpus_secrets(args.ephor, args.public_corpus))

    regressions = evaluate_thresholds(metrics, thresholds)
    summary_md = format_markdown_summary(metrics, regressions)

    report = {
        "schema_version": 1,
        "suites": [asdict(m) for m in metrics],
        "regressions": [asdict(r) for r in regressions],
        "passed": len(regressions) == 0,
    }
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(summary_md)
    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        with open(step_summary, "a", encoding="utf-8") as fh:
            fh.write(summary_md)

    if regressions:
        print("ERROR: Benchmark regression(s) detected:", file=sys.stderr)
        for r in regressions:
            print(
                f"  - {r.suite}.{r.metric}: expected {r.expected}, got {r.actual}",
                file=sys.stderr,
            )
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
