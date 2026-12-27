"""Tests for system VulnerabilityChecker."""

from __future__ import annotations

from sentinel_av.vuln.checker import VulnerabilityChecker


def test_vuln_checker_runs_and_scores() -> None:
    checker = VulnerabilityChecker()
    report = checker.run_all(check_packages=False)

    assert report.hostname
    assert report.platform
    assert 0 <= report.risk_score <= 100
    assert len(report.findings) >= 2
    categories = {f.category for f in report.findings}
    assert "network" in categories
    assert "firewall" in categories
