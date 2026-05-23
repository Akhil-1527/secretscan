#!/usr/bin/env python3
"""Scan a file or directory tree for hardcoded secrets.

Usage: python3 secretscan.py <path>
"""
import os
import re
import sys

RULES = [
    ("AWS Access Key ID", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("AWS Secret Access Key",
     r"(?i)aws_secret_access_key\s*[=:]\s*[\"']?([A-Za-z0-9/+]{40})[\"']?"),
    ("GitHub Token", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    ("GitHub Fine-grained PAT", r"\bgithub_pat_[A-Za-z0-9_]{82}\b"),
    ("Slack Token", r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    ("Slack Webhook", r"https://hooks\.slack\.com/services/[A-Za-z0-9/]+"),
    ("Google API Key", r"\bAIza[0-9A-Za-z\-_]{35}\b"),
    ("Stripe Secret Key", r"\bsk_live_[0-9a-zA-Z]{24,}\b"),
    ("JSON Web Token",
     r"\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
    ("Private Key",
     r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
    ("Generic Secret Assignment",
     r"(?i)(?:api[_-]?key|secret|token|password|passwd|access[_-]?key)"
     r"\s*[=:]\s*[\"']([^\"']{8,})[\"']"),
]
COMPILED = [(name, re.compile(pat)) for name, pat in RULES]

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__",
             ".mypy_cache", ".pytest_cache", "dist", "build", ".idea"}


def is_binary(path):
    try:
        with open(path, "rb") as fh:
            return b"\x00" in fh.read(1024)
    except OSError:
        return True


def iter_files(root):
    if os.path.isfile(root):
        if not is_binary(root):
            yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            path = os.path.join(dirpath, name)
            if not is_binary(path):
                yield path


def scan_file(path):
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        for lineno, line in enumerate(fh, 1):
            for name, pattern in COMPILED:
                match = pattern.search(line)
                if match:
                    secret = match.group(1) if match.lastindex else match.group(0)
                    print(f"{path}:{lineno}: {name}: {secret}")


def main():
    if len(sys.argv) != 2:
        print("usage: secretscan.py <path>")
        sys.exit(1)
    for path in iter_files(sys.argv[1]):
        scan_file(path)


if __name__ == "__main__":
    main()
