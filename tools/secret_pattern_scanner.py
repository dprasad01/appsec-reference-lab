"""Lightweight regex scanner for accidentally committed secrets in source trees."""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass
from pathlib import Path

SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules"}
TEXT_SUFFIXES = {".py", ".js", ".ts", ".json", ".yaml", ".yml", ".xml", ".plist", ".md", ".txt", ".env", ".cfg", ".ini"}

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("PRIVATE_KEY_BLOCK", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("AWS_ACCESS_KEY_ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GENERIC_API_KEY_ASSIGNMENT", re.compile(r"(?i)\b(?:api_key|client_secret|password)\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"]")),
    ("GITHUB_TOKEN_PREFIX", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
]


@dataclass(frozen=True)
class SecretFinding:
    path: str
    line: int
    rule: str


def scan_text(text: str, source: str = "<string>") -> list[SecretFinding]:
    """Scan text content line by line and return rule hits without printing secret values."""
    findings: list[SecretFinding] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        for rule_name, pattern in SECRET_PATTERNS:
            if pattern.search(line):
                findings.append(SecretFinding(path=source, line=line_no, rule=rule_name))
    return findings


def scan_path(target: Path) -> list[SecretFinding]:
    """Recursively scan supported text files under a file or directory path."""
    if target.is_file():
        return scan_text(target.read_text(encoding="utf-8", errors="ignore"), str(target))

    findings: list[SecretFinding] = []
    for path in sorted(target.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.suffix.lower() not in TEXT_SUFFIXES:
            continue
        # Never report this scanner's own regex definitions
        if path.resolve() == Path(__file__).resolve():
            continue
        content = path.read_text(encoding="utf-8", errors="ignore")
        findings.extend(scan_text(content, str(path)))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Scan files for common hardcoded secret patterns.")
    parser.add_argument("target", type=Path, help="File or directory to scan")
    args = parser.parse_args(argv)

    findings = scan_path(args.target)
    if not findings:
        print(f"[PASS] No hardcoded secret patterns detected in {args.target}")
        return 0

    print(f"[FINDINGS] {len(findings)} potential secret hit(s):")
    for item in findings:
        print(f"  - {item.path}:{item.line} [{item.rule}]")
    return 1


if __name__ == "__main__":
    sys.exit(main())
