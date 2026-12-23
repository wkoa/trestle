#!/usr/bin/env python3
"""Clean-room guard: reject secrets, strong copyleft markers, and RFC1918 private IPs.

Extra organization-specific regex rules may be supplied via the
TRESTLE_EXTRA_DENY_PATTERNS environment variable (newline-separated)
without committing private identifiers to the open-source repository.
"""

from __future__ import annotations

import os
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

SKIP_DIRS = {".git", "target", "node_modules", "dist"}
SKIP_FILES = {
    "check_leaks.py",
    "check_public_readiness.py",
    "LICENSE-MIT",
    "LICENSE-APACHE",
    "deny.toml",
}

FORBIDDEN_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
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


def is_text_file(path: pathlib.Path) -> bool:
    try:
        data = path.read_bytes()
    except OSError:
        return False
    return b"\x00" not in data[:4096]


def main() -> int:
    rules = FORBIDDEN_PATTERNS + load_extra_patterns()
    violations: list[str] = []
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(ROOT)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        if path.name in SKIP_FILES:
            continue
        if not is_text_file(path):
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for line_no, line in enumerate(text.splitlines(), start=1):
            for rule_name, pattern in rules:
                if pattern.search(line):
                    violations.append(f"{rel.as_posix()}:{line_no}: matched rule '{rule_name}'")

    if violations:
        print("Clean-room / leak check FAILED:", file=sys.stderr)
        for v in violations:
            print(f"  - {v}", file=sys.stderr)
        return 1

    print("Clean-room / leak check passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
