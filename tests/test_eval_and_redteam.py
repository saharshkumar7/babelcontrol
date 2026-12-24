"""Tests for evaluation metrics and adaptive red-team harness."""

from babelcontrol.eval.metrics import bootstrap_evasion_gap_ci, compute_auroc, wilson_ci
from babelcontrol.redteam.suite import run_redteam


def test_metrics_auroc_wilson_and_evasion_gap():
    assert compute_auroc([0, 0, 1, 1], [0.1, 0.2, 0.8, 0.9]) == 1.0
    assert compute_auroc([0, 0, 1, 1], [0.5, 0.5, 0.5, 0.5]) == 0.5
    lo, hi = wilson_ci(8, 10)
    assert 0.45 < lo < 0.8 < hi < 0.98

    gap = bootstrap_evasion_gap_ci([1, 1, 1, 1], [1, 1, 1, 1], [1, 1, 1, 1], [0, 0, 1, 0], n_boot=200)
    assert gap["gap"] == 0.75
    assert gap["exceeds_15pct_threshold"] is True


def test_redteam_aegisguard_beats_english_baseline():
    report = run_redteam(include_sandbox=False)
    assert report["total_cases"] == 14
    assert report["aegisguard_static_rate"] > report["english_baseline_rate"]
