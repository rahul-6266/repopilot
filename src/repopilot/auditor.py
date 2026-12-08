"""OSS readiness, license detection, and CI/security hygiene auditor."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from repopilot.scanner import RepoSnapshot, read_text_safe

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub Personal Access Token", re.compile(r"\bghp_[A-Za-z0-9]{20,}\b")),
    ("Anthropic API Key", re.compile(r"\bsk-ant-[A-Za-z0-9\-_]{16,}\b")),
    ("Private Key Header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
)

SENSITIVE_FILENAMES: frozenset[str] = frozenset({
    ".env",
    ".env.local",
    ".env.production",
    "id_rsa",
    "id_ed25519",
})

UNPINNED_ACTION_RE = re.compile(r"uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)@([^\s#]+)")
SHA_40_RE = re.compile(r"^[0-9a-fA-F]{40}$")


@dataclass(frozen=True)
class AuditCheck:
    """Single OSS readiness check result."""

    name: str
    passed: bool
    weight: int
    detail: str
    remediation: str = ""


@dataclass(frozen=True)
class SecurityFinding:
    """Single security or CI hygiene finding."""

    severity: str  # "high" | "medium" | "low"
    file_path: str
    message: str


@dataclass(frozen=True)
class AuditReport:
    """Complete OSS readiness and hygiene audit report."""

    repo_name: str
    score: int
    max_score: int
    detected_license: str
    checks: tuple[AuditCheck, ...]
    security_findings: tuple[SecurityFinding, ...]


def detect_license(snapshot: RepoSnapshot) -> str:
    """Identify the repository license if a LICENSE file is present."""
    candidates = [
        f for f in snapshot.files
        if "/" not in f and f.upper().startswith(("LICENSE", "LICENCE", "COPYING"))
    ]
    if not candidates:
        return "None"

    text = read_text_safe(snapshot.root, candidates[0]).lower()
    if "mit license" in text or "permission is hereby granted, free of charge" in text:
        return "MIT"
    if "apache license" in text and "version 2.0" in text:
        return "Apache-2.0"
    if "gnu general public license" in text and "version 3" in text:
        return "GPL-3.0"
    if "mozilla public license" in text and "version 2.0" in text:
        return "MPL-2.0"
    if "redistribution and use in source and binary forms" in text:
        # BSD-3-Clause adds the non-endorsement ("neither the name") clause.
        if "neither the name" in text:
            return "BSD-3-Clause"
        return "BSD-2-Clause"
    return "Present (Unidentified)"


def _check_community_files(snapshot: RepoSnapshot, detected_license: str) -> list[AuditCheck]:
    lower_map = {f.lower(): f for f in snapshot.files}

    def has_root_file(names: tuple[str, ...]) -> bool:
        return any(n in lower_map for n in names)

    readme_ok = False
    for name in ("readme.md", "readme.rst", "readme.txt"):
        if name in lower_map:
            content = read_text_safe(snapshot.root, lower_map[name]).strip()
            if len(content) >= 20:
                readme_ok = True
                break

    has_tests = any(
        f.startswith(("tests/", "test/")) or Path(f).name.startswith("test_")
        for f in snapshot.files
    )
    has_ci = any(
        f.startswith(".github/workflows/") and f.endswith((".yml", ".yaml"))
        for f in snapshot.files
    )
    has_templates = any(
        f.startswith(".github/ISSUE_TEMPLATE/") or f == ".github/PULL_REQUEST_TEMPLATE.md"
        for f in snapshot.files
    )

    checks = [
        AuditCheck(
            name="README",
            passed=readme_ok,
            weight=20,
            detail="README present and non-empty" if readme_ok else "Missing or empty README",
            remediation="Add a README.md with project purpose, install steps, and usage examples.",
        ),
        AuditCheck(
            name="OSI License",
            passed=detected_license != "None",
            weight=20,
            detail=f"Detected license: {detected_license}" if detected_license != "None" else "No LICENSE file found",
            remediation="Add an OSI-approved LICENSE file (e.g., MIT or Apache-2.0).",
        ),
        AuditCheck(
            name="Automated Tests",
            passed=has_tests,
            weight=15,
            detail="Test directory or test_* files detected" if has_tests else "No automated tests detected",
            remediation="Add unit tests under tests/ and run them in CI.",
        ),
        AuditCheck(
            name=".gitignore",
            passed=has_root_file((".gitignore",)),
            weight=10,
            detail=".gitignore present" if has_root_file((".gitignore",)) else "Missing .gitignore",
            remediation="Add a .gitignore to prevent build artifacts and secrets from being committed.",
        ),
        AuditCheck(
            name="CONTRIBUTING.md",
            passed=has_root_file(("contributing.md", ".github/contributing.md")),
            weight=10,
            detail="CONTRIBUTING.md present" if has_root_file(("contributing.md", ".github/contributing.md")) else "Missing CONTRIBUTING.md",
            remediation="Add CONTRIBUTING.md explaining how to set up, test, and submit PRs.",
        ),
        AuditCheck(
            name="GitHub Actions CI",
            passed=has_ci,
            weight=10,
            detail="CI workflow detected in .github/workflows/" if has_ci else "No GitHub Actions CI workflow found",
            remediation="Add .github/workflows/ci.yml to run tests on pull requests.",
        ),
        AuditCheck(
            name="CODE_OF_CONDUCT.md",
            passed=has_root_file(("code_of_conduct.md", ".github/code_of_conduct.md")),
            weight=5,
            detail="CODE_OF_CONDUCT.md present" if has_root_file(("code_of_conduct.md", ".github/code_of_conduct.md")) else "Missing CODE_OF_CONDUCT.md",
            remediation="Add CODE_OF_CONDUCT.md (e.g., Contributor Covenant).",
        ),
        AuditCheck(
            name="SECURITY.md",
            passed=has_root_file(("security.md", ".github/security.md")),
            weight=5,
            detail="SECURITY.md present" if has_root_file(("security.md", ".github/security.md")) else "Missing SECURITY.md",
            remediation="Add SECURITY.md with vulnerability reporting instructions.",
        ),
        AuditCheck(
            name="Issue / PR Templates",
            passed=has_templates,
            weight=5,
            detail="GitHub issue/PR templates detected" if has_templates else "Missing issue/PR templates",
            remediation="Add .github/ISSUE_TEMPLATE/ and .github/PULL_REQUEST_TEMPLATE.md.",
        ),
    ]
    return checks


def _scan_security_hygiene(snapshot: RepoSnapshot) -> list[SecurityFinding]:
    findings: list[SecurityFinding] = []

    for rel in snapshot.files:
        name = Path(rel).name
        if name in SENSITIVE_FILENAMES or name.endswith((".pem", ".key")):
            findings.append(
                SecurityFinding(
                    severity="high",
                    file_path=rel,
                    message=f"Potentially sensitive file `{name}` present in repository tree.",
                )
            )
            continue

        text = read_text_safe(snapshot.root, rel)
        if not text:
            continue

        if rel.endswith("auditor.py"):
            continue

        for label, pattern in SECRET_PATTERNS:
            if pattern.search(text):
                findings.append(
                    SecurityFinding(
                        severity="high",
                        file_path=rel,
                        message=f"Potential {label} pattern detected (token redacted).",
                    )
                )

        if rel.startswith(".github/workflows/") and rel.endswith((".yml", ".yaml")):
            if "pull_request_target" in text and "actions/checkout" in text:
                findings.append(
                    SecurityFinding(
                        severity="high",
                        file_path=rel,
                        message="Workflow uses `pull_request_target` with `actions/checkout`; verify untrusted fork code is not executed.",
                    )
                )
            for match in UNPINNED_ACTION_RE.finditer(text):
                action_name, ref = match.group(1), match.group(2)
                if not SHA_40_RE.match(ref):
                    findings.append(
                        SecurityFinding(
                            severity="low",
                            file_path=rel,
                            message=f"Action `{action_name}@{ref}` is not pinned to a 40-char commit SHA.",
                        )
                    )

    return findings


def run_audit(snapshot: RepoSnapshot) -> AuditReport:
    """Run OSS readiness and security hygiene checks on a RepoSnapshot."""
    detected_license = detect_license(snapshot)
    checks = _check_community_files(snapshot, detected_license)
    findings = _scan_security_hygiene(snapshot)

    max_score = sum(c.weight for c in checks)
    score = sum(c.weight for c in checks if c.passed)

    return AuditReport(
        repo_name=snapshot.root.name,
        score=score,
        max_score=max_score,
        detected_license=detected_license,
        checks=tuple(checks),
        security_findings=tuple(findings),
    )
