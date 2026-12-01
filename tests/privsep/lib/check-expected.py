#!/usr/bin/env python3
"""Verify that a privsep report.txt contains every expected counted finding.

Usage: check-expected.py <expected-file> <report.txt>

Each non-empty, non-comment line of <expected-file> is:
    <label><TAB><regex>

Only counted violation lines in <report.txt> are matched (lines starting with
`[scenario/mode] R<1-5>[b] ` that do not carry `INFO`). Exits 0 iff every
expected regex matches at least one counted violation line; exits 1 on any miss
or missing/empty input.
"""

import re
import sys

VIOL_RE = re.compile(r"^\[[^]]+\] R[1-5]b? ")
INFO_RE = re.compile(r" INFO(?: \(x\d+\))?$")


def load_expected(path):
    rules = []
    with open(path, encoding="utf-8") as f:
        for lineno, raw in enumerate(f, 1):
            line = raw.rstrip("\r\n")
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            if "\t" in line:
                label, pat = line.split("\t", 1)
            else:
                label, pat = f"line-{lineno}", line
            label, pat = label.strip(), pat.strip()
            if not label or not pat:
                raise ValueError(f"{path}:{lineno}: empty label or pattern")
            rules.append((label, re.compile(pat)))
    if not rules:
        raise ValueError(f"{path}: contains no expected-finding rules")
    return rules


def counted_lines(report_path):
    lines = []
    with open(report_path, encoding="utf-8", errors="replace") as f:
        for raw in f:
            line = raw.rstrip("\r\n")
            if VIOL_RE.match(line) and not INFO_RE.search(line):
                lines.append(line)
    return lines


def check_expected(expected_path, report_path):
    rules = load_expected(expected_path)
    counted = counted_lines(report_path)
    missing = []
    for label, rx in rules:
        if not any(rx.search(l) for l in counted):
            missing.append((label, rx.pattern))
    return len(rules), missing


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2:
        print("usage: check-expected.py <expected-file> <report.txt>", file=sys.stderr)
        return 2
    expected_path, report_path = args
    try:
        total, missing = check_expected(expected_path, report_path)
    except (OSError, ValueError, re.error) as e:
        print(f"check-expected: error: {e}", file=sys.stderr)
        return 1
    if missing:
        for label, pat in missing:
            print(f"check-expected: MISSING {label}: /{pat}/", file=sys.stderr)
        print(f"check-expected: {total - len(missing)}/{total} expected finding(s) matched", file=sys.stderr)
        return 1
    print(f"check-expected: {total}/{total} expected finding(s) matched")
    return 0


if __name__ == "__main__":
    sys.exit(main())
