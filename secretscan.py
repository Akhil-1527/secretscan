#!/usr/bin/env python3
"""secretscan - find leaked credentials in source files.

Stdlib only. Walks a file or directory tree and flags hardcoded secrets using
a set of named pattern rules plus a Shannon-entropy check for generic
high-entropy strings. Matched secrets are redacted in the output.

Exit status is 1 when any secret is found, which makes it usable as a CI or
pre-commit gate.

Examples:
    python3 secretscan.py .
    python3 secretscan.py src/ --exclude tests --min-entropy 4.5
    python3 secretscan.py config.yaml --json
"""
import argparse
import json
import math
import os
import re
import sys

# --------------------------------------------------------------------------- #
# Detection rules                                                             #
# --------------------------------------------------------------------------- #

# Each rule is (name, severity, pattern). If the pattern has a capture group,
# group 1 is treated as the secret to redact; otherwise the whole match is.
_RAW_RULES = [
    ("AWS Access Key ID", "HIGH", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("AWS Secret Access Key", "CRITICAL",
     r"(?i)aws_secret_access_key\s*[=:]\s*[\"']?([A-Za-z0-9/+]{40})[\"']?"),
    ("GitHub Token", "HIGH", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    ("GitHub Fine-grained PAT", "HIGH", r"\bgithub_pat_[A-Za-z0-9_]{82}\b"),
    ("Slack Token", "HIGH", r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    ("Slack Webhook", "MEDIUM",
     r"https://hooks\.slack\.com/services/[A-Za-z0-9/]+"),
    ("Google API Key", "HIGH", r"\bAIza[0-9A-Za-z\-_]{35}\b"),
    ("Stripe Secret Key", "CRITICAL", r"\bsk_live_[0-9a-zA-Z]{24,}\b"),
    ("JSON Web Token", "MEDIUM",
     r"\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
    ("Private Key", "CRITICAL",
     r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
    ("Generic Secret Assignment", "MEDIUM",
     r"(?i)(?:api[_-]?key|secret|token|password|passwd|access[_-]?key)"
     r"\s*[=:]\s*[\"']([^\"']{8,})[\"']"),
]

RULES = [(name, sev, re.compile(pat)) for name, sev, pat in _RAW_RULES]

# Directories that never hold source worth scanning.
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__",
             ".mypy_cache", ".pytest_cache", "dist", "build", ".idea"}

# Candidate values that look secret-ish but are obvious placeholders.
_PLACEHOLDER = re.compile(
    r"(?i)(example|sample|dummy|test|placeholder|your[_-]?|xxxx|0000|"
    r"changeme|redacted|foobar|<[^>]*>|\{\{.*\}\})"
)

ENTROPY_MIN_LEN = 20
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

_QUOTED = re.compile(r"[\"']([A-Za-z0-9+/=_\-]{%d,})[\"']" % ENTROPY_MIN_LEN)
_ASSIGN = re.compile(r"[=:]\s*([A-Za-z0-9+/=_\-]{%d,})\s*$" % ENTROPY_MIN_LEN)


# --------------------------------------------------------------------------- #
# Helpers                                                                     #
# --------------------------------------------------------------------------- #

def shannon_entropy(value):
    """Return the Shannon entropy (bits per character) of a string."""
    if not value:
        return 0.0
    counts = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    entropy = 0.0
    for n in counts.values():
        p = n / length
        entropy -= p * math.log2(p)
    return entropy


def is_placeholder(value):
    """True if a candidate secret is an obvious placeholder/example value."""
    return bool(_PLACEHOLDER.search(value))


def redact(secret):
    """Mask a secret, keeping the first and last few characters."""
    secret = secret.strip()
    if len(secret) <= 8:
        return "*" * len(secret)
    return f"{secret[:4]}...{secret[-4:]}"


def entropy_candidates(line):
    """Yield long token-like strings from a line that might be secrets."""
    for match in _QUOTED.finditer(line):
        yield match.group(1)
    for match in _ASSIGN.finditer(line):
        yield match.group(1)


def scan_line(line, min_entropy, use_entropy):
    """Return [(rule, severity, secret)] for one line of text."""
    findings = []
    caught = set()
    for name, severity, pattern in RULES:
        for match in pattern.finditer(line):
            secret = match.group(1) if match.lastindex else match.group(0)
            if secret in caught:
                continue
            caught.add(secret)
            findings.append((name, severity, secret))
    if use_entropy:
        for candidate in entropy_candidates(line):
            if candidate in caught or is_placeholder(candidate):
                continue
            if shannon_entropy(candidate) >= min_entropy:
                caught.add(candidate)
                findings.append(("High-entropy String", "MEDIUM", candidate))
    return findings


# --------------------------------------------------------------------------- #
# File traversal                                                              #
# --------------------------------------------------------------------------- #

def is_binary(path):
    """Heuristic: a file is binary if its first chunk contains a NUL byte."""
    try:
        with open(path, "rb") as fh:
            return b"\x00" in fh.read(1024)
    except OSError:
        return True


def iter_files(root, excludes):
    """Yield scannable text files under root, honoring exclude substrings."""
    if os.path.isfile(root):
        if not is_binary(root):
            yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            path = os.path.join(dirpath, name)
            if any(ex in path for ex in excludes):
                continue
            if is_binary(path):
                continue
            yield path


def scan_file(path, min_entropy, use_entropy):
    """Scan a single file and return a list of finding dicts."""
    findings = []
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            for lineno, line in enumerate(fh, 1):
                for name, severity, secret in scan_line(
                    line.rstrip("\n"), min_entropy, use_entropy
                ):
                    findings.append({
                        "file": path,
                        "line": lineno,
                        "rule": name,
                        "severity": severity,
                        "match": redact(secret),
                    })
    except OSError:
        pass
    return findings


# --------------------------------------------------------------------------- #
# CLI                                                                         #
# --------------------------------------------------------------------------- #

def build_parser():
    parser = argparse.ArgumentParser(
        description="Scan files for leaked credentials (stdlib only)."
    )
    parser.add_argument("path", help="file or directory to scan")
    parser.add_argument(
        "-x", "--exclude", action="append", default=[], metavar="SUBSTR",
        help="skip paths containing SUBSTR (repeatable)",
    )
    parser.add_argument(
        "--min-entropy", type=float, default=4.3,
        help="entropy threshold for generic strings (default: 4.3)",
    )
    parser.add_argument(
        "--no-entropy", action="store_true",
        help="disable the high-entropy string check",
    )
    parser.add_argument(
        "--json", action="store_true", help="emit results as JSON"
    )
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    if not os.path.exists(args.path):
        print(f"path not found: {args.path}", file=sys.stderr)
        return 2

    findings = []
    for path in iter_files(args.path, args.exclude):
        findings.extend(scan_file(path, args.min_entropy, not args.no_entropy))

    findings.sort(key=lambda f: (
        SEVERITY_ORDER.get(f["severity"], 9), f["file"], f["line"]
    ))

    if args.json:
        print(json.dumps(findings, indent=2))
    elif not findings:
        print("No secrets found.")
    else:
        for f in findings:
            print(f"[{f['severity']:8}] {f['file']}:{f['line']}  "
                  f"{f['rule']} -> {f['match']}")
        print(f"\n{len(findings)} potential secret(s) found.")

    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
