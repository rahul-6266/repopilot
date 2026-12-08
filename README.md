# RepoPilot

**Deterministic repository onboarding, OSS readiness, and CI/security hygiene CLI.**

RepoPilot helps developers quickly understand an unfamiliar repository and helps maintainers verify open-source readiness — **100% offline, cross-platform, with zero paid APIs or external runtime dependencies.**

## Why RepoPilot?

- **Instant Onboarding (`repopilot onboard`):** Detects tech stacks (Python, Node.js, Rust, Go, Verilog/SystemVerilog, Docker, Make), likely entrypoints, directory roles, and install/test commands.
- **OSS Readiness Audit (`repopilot audit`):** Scores repository hygiene (README, OSI license detection, tests, `.gitignore`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`, CI workflows, issue/PR templates) out of 100.
- **CI & Secret Hygiene:** Flags committed `.env` / private key files, common hardcoded token patterns, and risky GitHub Actions patterns (`pull_request_target` + `actions/checkout`, unpinned third-party actions).
- **CI-Ready:** Supports `text`, `markdown`, and `json` output, plus `--fail-under <score>` for pull request checks.

## Installation

Requires **Python 3.10+**.

```bash
pip install -e .
```

Or run directly without installing:

```bash
PYTHONPATH=src python -m repopilot --help
```

## Quickstart

```bash
# Generate an onboarding summary for the current repository
repopilot onboard .

# Output onboarding guide as Markdown
repopilot onboard . --format markdown

# Audit OSS readiness and fail CI if score < 80
repopilot audit . --fail-under 80
```

## Running Tests

```bash
python -m unittest discover -s tests -v
```

## Known Limitations (v0.1.0)

- `.gitignore` matching uses lightweight `fnmatch` patterns and does not implement full Git negation (`!`) or nested `.gitignore` rules.
- Secret pattern scanning uses deterministic regexes on text files up to 256 KiB; it is a hygiene check, not a replacement for dedicated secret-history scanners like `gitleaks`.
- License detection identifies common OSI licenses (MIT, Apache-2.0, GPL-3.0, BSD-2-Clause, BSD-3-Clause, MPL-2.0) by text heuristics.

## License

MIT — see [LICENSE](LICENSE).
