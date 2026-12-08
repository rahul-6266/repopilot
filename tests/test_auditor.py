"""Tests for OSS readiness and security hygiene auditor."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from repopilot.auditor import run_audit
from repopilot.scanner import scan_repository


class TestAuditor(unittest.TestCase):
    def test_empty_repo_scores_zero_and_flags_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env").write_text("SECRET=123\n", encoding="utf-8")

            snap = scan_repository(root)
            report = run_audit(snap)

            self.assertEqual(report.score, 0)
            self.assertEqual(report.detected_license, "None")
            self.assertTrue(any(f.file_path == ".env" and f.severity == "high" for f in report.security_findings))

    def test_well_configured_repo_scores_full_marks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("# My Project\nA complete README with details.\n", encoding="utf-8")
            (root / "LICENSE").write_text("MIT License\nPermission is hereby granted, free of charge...", encoding="utf-8")
            (root / ".gitignore").write_text("__pycache__/\n", encoding="utf-8")
            (root / "CONTRIBUTING.md").write_text("# Contributing\n", encoding="utf-8")
            (root / "CODE_OF_CONDUCT.md").write_text("# Code of Conduct\n", encoding="utf-8")
            (root / "SECURITY.md").write_text("# Security\n", encoding="utf-8")
            (root / "tests").mkdir()
            (root / "tests" / "test_sample.py").write_text("pass\n", encoding="utf-8")
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ci.yml").write_text("name: CI\non: [push]\n", encoding="utf-8")
            (root / ".github" / "PULL_REQUEST_TEMPLATE.md").write_text("## Summary\n", encoding="utf-8")

            snap = scan_repository(root)
            report = run_audit(snap)

            self.assertEqual(report.score, report.max_score)
            self.assertEqual(report.detected_license, "MIT")
            self.assertEqual(len(report.security_findings), 0)

    def test_detects_pull_request_target_and_unpinned_action(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "pr.yml").write_text(
                "on: pull_request_target\njobs:\n  build:\n    steps:\n      - uses: actions/checkout@v4\n",
                encoding="utf-8",
            )

            snap = scan_repository(root)
            report = run_audit(snap)

            messages = [f.message for f in report.security_findings]
            self.assertTrue(any("pull_request_target" in m for m in messages))
            self.assertTrue(any("not pinned" in m for m in messages))

    def test_detects_bsd_and_mpl_license_variants(self) -> None:
        bsd_base = (
            "Redistribution and use in source and binary forms, with or without "
            "modification, are permitted provided that the following conditions are met.\n"
        )
        samples = {
            "BSD-2-Clause": bsd_base,
            "BSD-3-Clause": bsd_base
            + "Neither the name of the copyright holder nor the names of its "
            "contributors may be used to endorse or promote products.\n",
            "MPL-2.0": "Mozilla Public License Version 2.0\n",
        }
        for expected, license_text in samples.items():
            with self.subTest(expected=expected):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    (root / "LICENSE").write_text(license_text, encoding="utf-8")
                    report = run_audit(scan_repository(root))
                    self.assertEqual(report.detected_license, expected)


if __name__ == "__main__":
    unittest.main()
