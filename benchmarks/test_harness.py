#!/usr/bin/env python3
"""Unit tests for the offline benchmark threshold evaluator and regression reporting."""

import unittest

from run_benchmarks import (
    SuiteMetrics,
    compute_precision,
    evaluate_thresholds,
    format_markdown_summary,
)


class BenchmarkHarnessTests(unittest.TestCase):
    def setUp(self) -> None:
        self.thresholds = {
            "suites": {
                "sast_curated": {"min_tp": 4, "max_fp": 0, "max_duration_ms": 5000},
                "sca_curated": {"min_tp": 5, "max_fp": 0, "max_duration_ms": 10000},
                "public_owasp_juice_shop": {
                    "min_tp": 1,
                    "max_fp": None,
                    "max_findings": 50,
                    "max_duration_ms": 30000,
                },
            }
        }

    def test_passes_when_all_metrics_within_thresholds(self) -> None:
        metrics = [
            SuiteMetrics("sast_curated", "sast", 4, 0, 1.0, 1200, 1, 0),
            SuiteMetrics("sca_curated", "sca", 5, 0, 1.0, 3400, 1, 0),
            SuiteMetrics("public_owasp_juice_shop", "sast", 10, None, None, 4500, 1, None),
        ]
        regressions = evaluate_thresholds(metrics, self.thresholds)
        self.assertEqual(regressions, [])
        summary = format_markdown_summary(metrics, regressions)
        self.assertIn("All benchmark thresholds passed.", summary)
        self.assertIn("| N/A | N/A |", summary)

    def test_flags_noise_spike_on_unlabeled_public_corpus(self) -> None:
        metrics = [
            SuiteMetrics("public_owasp_juice_shop", "sast", 99, None, None, 4500, 1, None),
        ]
        regressions = evaluate_thresholds(metrics, self.thresholds)
        self.assertEqual(len(regressions), 1)
        self.assertEqual(regressions[0].metric, "findings")
        self.assertEqual(regressions[0].expected, "<= 50")
        self.assertEqual(regressions[0].actual, "99")

    def test_reports_actionable_diff_for_tp_fp_and_latency_regressions(self) -> None:
        metrics = [
            SuiteMetrics("sast_curated", "sast", 2, 3, compute_precision(2, 3), 9500, 1, 1),
        ]
        regressions = evaluate_thresholds(metrics, self.thresholds)
        self.assertEqual(len(regressions), 3)
        by_metric = {r.metric: r for r in regressions}
        self.assertEqual(by_metric["tp"].expected, ">= 4")
        self.assertEqual(by_metric["tp"].actual, "2")
        self.assertEqual(by_metric["fp"].expected, "<= 0")
        self.assertEqual(by_metric["fp"].actual, "3")
        self.assertEqual(by_metric["duration_ms"].expected, "<= 5000ms")
        self.assertEqual(by_metric["duration_ms"].actual, "9500ms")

        summary = format_markdown_summary(metrics, regressions)
        self.assertIn("### Regressions Detected", summary)
        self.assertIn("`sast_curated.tp`", summary)
        self.assertIn("`sast_curated.fp`", summary)
        self.assertIn("`sast_curated.duration_ms`", summary)


if __name__ == "__main__":
    unittest.main()
