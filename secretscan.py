#!/usr/bin/env python3
"""Scan a source file for hardcoded secrets.

Usage: python3 secretscan.py <file>
"""
import re
import sys

RULES = [
    ("AWS Access Key ID", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("GitHub Token", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    ("Private Key", r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
]
COMPILED = [(name, re.compile(pat)) for name, pat in RULES]


def scan_file(path):
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        for lineno, line in enumerate(fh, 1):
            for name, pattern in COMPILED:
                if pattern.search(line):
                    print(f"{path}:{lineno}: {name}")


def main():
    if len(sys.argv) != 2:
        print("usage: secretscan.py <file>")
        sys.exit(1)
    scan_file(sys.argv[1])


if __name__ == "__main__":
    main()
