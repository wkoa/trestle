#!/usr/bin/env python3
"""Verify that the Trestle monorepo is safe to transition from Private to Public.

Checks:
1. Required governance, documentation, and license files exist.
2. Every sub-project under `projects/` has a README.md declaring maturity status.
3. Every workspace crate inherits workspace metadata/lints, declares crates.io
   packaging metadata (`description`, `keywords`, `categories`, `readme`,
   `homepage`, `documentation`), and does not escape its crate root via
   `include_str!` / `include_bytes!` with `..`.
4. Full Git history (`git log --all -p`) contains no forbidden secrets,
   copyleft headers, RFC 1918 private IPs, or optional TRESTLE_EXTRA_DENY_PATTERNS.
5. All Git commit author/committer emails match allowed public/noreply patterns
   (unless overridden via TRESTLE_ALLOWED_EMAIL_REGEX).
"""

from __future__ import annotations

import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

REQUIRED_FILES = [
    "AGENTS.md",
    "CHANGELOG.md",
    "Cargo.toml",
    "CONTRIBUTING.md",
    "LICENSE-APACHE",
    "LICENSE-MIT",
    "README.md",
    "SECURITY.md",
    "deny.toml",
    "docs/ARCHITECTURE.md",
    "docs/TAURI-INTEGRATION.md",
    ".gitattributes",
    ".github/ISSUE_TEMPLATE/config.yml",
    ".github/PULL_REQUEST_TEMPLATE.md",
    "scripts/check_leaks.py",
    "scripts/check_dag.py",
]

# Reuse core forbidden patterns without embedding any organization-specific identifiers.
HISTORY_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("private-key-pem", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("github-token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("agpl-license-header", re.compile(r"GNU AFFERO GENERAL PUBLIC LICENSE", re.IGNORECASE)),
    ("gpl-license-header", re.compile(r"GNU GENERAL PUBLIC LICENSE", re.IGNORECASE)),
    ("lgpl-license-header", re.compile(r"GNU LESSER GENERAL PUBLIC LICENSE", re.IGNORECASE)),
    (
        "rfc1918-private-ip",
        re.compile(
            r"\b(?:192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b"
        ),
    ),
]

DEFAULT_EMAIL_RE = re.compile(r"^(?:\d+\+)?[A-Za-z0-9._%+-]+@users\.noreply\.github\.com$")

SKIP_DIFF_PATHS = {
    "scripts/check_leaks.py",
    "scripts/check_public_readiness.py",
    "LICENSE-MIT",
    "LICENSE-APACHE",
    "deny.toml",
}

MATURITY_RE = re.compile(r"\b(?:Experimental|Alpha|Beta|Stable)\b")
INCLUDE_ESCAPE_RE = re.compile(r'include_(?:str|bytes)!\s*\(\s*"[^"]*\.\.[/\\]')

REQUIRED_CRATE_KEYS = [
    "description =",
    "version.workspace = true",
    "edition.workspace = true",
    "rust-version.workspace = true",
    "license.workspace = true",
    "repository.workspace = true",
    "homepage.workspace = true",
    "documentation =",
    "readme =",
    "keywords =",
    "categories =",
    "[lints]",
]


def load_extra_patterns() -> list[tuple[str, re.Pattern[str]]]:
    raw = os.environ.get("TRESTLE_EXTRA_DENY_PATTERNS", "").strip()
    if not raw:
        return []
    out: list[tuple[str, re.Pattern[str]]] = []
    for idx, line in enumerate(raw.splitlines(), start=1):
        expr = line.strip()
        if expr and not expr.startswith("#"):
            out.append((f"extra-rule-{idx}", re.compile(expr, re.IGNORECASE)))
    return out


def run_git(*args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )
    return proc.stdout


def check_required_files() -> list[str]:
    missing = []
    for rel in REQUIRED_FILES:
        if not (ROOT / rel).is_file():
            missing.append(f"missing required governance file: {rel}")
    return missing


def check_subproject_readmes() -> list[str]:
    issues: list[str] = []
    projects_dir = ROOT / "projects"
    if not projects_dir.is_dir():
        return ["missing projects/ directory"]
    for sub in sorted(p for p in projects_dir.iterdir() if p.is_dir()):
        readme = sub / "README.md"
        if not readme.is_file():
            issues.append(f"sub-project projects/{sub.name} missing README.md")
            continue
        text = readme.read_text(encoding="utf-8", errors="replace")
        if not MATURITY_RE.search(text):
            issues.append(
                f"sub-project projects/{sub.name}/README.md missing maturity status (Experimental/Alpha/Beta/Stable)"
            )
    return issues


def check_crate_packaging_hygiene() -> list[str]:
    issues: list[str] = []
    projects_dir = ROOT / "projects"
    for manifest in sorted(projects_dir.glob("*/*/Cargo.toml")):
        rel = manifest.relative_to(ROOT).as_posix()
        text = manifest.read_text(encoding="utf-8", errors="replace")
        for needle in REQUIRED_CRATE_KEYS:
            if needle not in text:
                issues.append(f"{rel}: missing required packaging field '{needle}'")
        if "workspace = true" not in text.split("[lints]", 1)[-1]:
            issues.append(f"{rel}: [lints] must inherit workspace = true")

        crate_dir = manifest.parent
        for rs_file in sorted(crate_dir.rglob("*.rs")):
            rs_rel = rs_file.relative_to(ROOT).as_posix()
            rs_text = rs_file.read_text(encoding="utf-8", errors="replace")
            if INCLUDE_ESCAPE_RE.search(rs_text):
                issues.append(
                    f"{rs_rel}: include_str!/include_bytes! escapes crate root with '..'"
                )
    return issues


def check_commit_emails() -> list[str]:
    if not (ROOT / ".git").exists():
        return []
    email_re_str = os.environ.get("TRESTLE_ALLOWED_EMAIL_REGEX", "").strip()
    email_re = re.compile(email_re_str) if email_re_str else DEFAULT_EMAIL_RE
    raw = run_git("log", "--all", "--format=%H %ae%n%H %ce")
    issues: list[str] = []
    seen: set[tuple[str, str]] = set()
    for line in raw.splitlines():
        parts = line.strip().split(" ", 1)
        if len(parts) != 2:
            continue
        sha, email = parts
        key = (sha[:8], email)
        if key in seen:
            continue
        seen.add(key)
        if not email_re.match(email):
            issues.append(f"commit {sha[:8]} uses non-noreply email '{email}'")
    return issues


def check_git_history(rules: list[tuple[str, re.Pattern[str]]]) -> list[str]:
    if not (ROOT / ".git").exists():
        return []
    diff = run_git("log", "--all", "-p", "--no-color")
    current_commit = "unknown"
    current_path = ""
    issues: list[str] = []

    for line in diff.splitlines():
        if line.startswith("commit "):
            current_commit = line.split(" ", 1)[1][:8]
            current_path = ""
            continue
        if line.startswith("+++ b/"):
            current_path = line[6:]
            continue
        if not line.startswith("+") or line.startswith("+++"):
            continue
        if current_path in SKIP_DIFF_PATHS:
            continue
        added = line[1:]
        for rule_name, pattern in rules:
            if pattern.search(added):
                issues.append(
                    f"history {current_commit} ({current_path}): matched rule '{rule_name}'"
                )
    return issues


def check_commit_messages(rules: list[tuple[str, re.Pattern[str]]]) -> list[str]:
    if not (ROOT / ".git").exists():
        return []
    raw = run_git("log", "--all", "--format=%x1e%H%n%B")
    issues: list[str] = []
    for record in raw.split("\x1e"):
        record = record.strip()
        if not record:
            continue
        lines = record.splitlines()
        sha = lines[0][:8]
        for body_line in lines[1:]:
            for rule_name, pattern in rules:
                if pattern.search(body_line):
                    issues.append(
                        f"commit message {sha}: matched rule '{rule_name}'"
                    )
    return issues


def main() -> int:
    rules = HISTORY_PATTERNS + load_extra_patterns()
    issues = check_required_files()
    issues.extend(check_subproject_readmes())
    issues.extend(check_crate_packaging_hygiene())
    issues.extend(check_commit_emails())
    issues.extend(check_commit_messages(rules))
    issues.extend(check_git_history(rules))

    if issues:
        print("Public-readiness check FAILED:", file=sys.stderr)
        for item in issues:
            print(f"  - {item}", file=sys.stderr)
        return 1

    print(
        "Public-readiness check passed "
        "(governance, READMEs, crate packaging, commit emails, full git history clean)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
