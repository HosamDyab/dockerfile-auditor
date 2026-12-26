"""Command line entry point."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .rules import SEVERITIES, audit


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="dockerfile-auditor", description="Check Dockerfiles for security problems.",
        epilog="Exit codes: 0 clean, 1 finding at or above --fail-on, 2 error.")
    parser.add_argument("files", nargs="*", type=Path, default=[Path("Dockerfile")])
    parser.add_argument("--format", choices=["text", "json", "github"], default="text",
                        help="'github' prints annotations for GitHub Actions")
    parser.add_argument("--fail-on", choices=SEVERITIES, default="high")
    args = parser.parse_args(argv)

    results = {}
    for path in args.files:
        try:
            results[str(path)] = audit(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"error: {path}: {exc}", file=sys.stderr)
            return 2

    if args.format == "json":
        print(json.dumps({p: [f.to_dict() for f in fs] for p, fs in results.items()}, indent=2))
    for path, findings in results.items() if args.format != "json" else ():
        for f in findings:
            if args.format == "github":
                level = {"high": "error", "medium": "warning"}.get(f.severity, "notice")
                print(f"::{level} file={path},line={f.line},title={f.rule}::{f.title}. {f.fix}")
            else:
                print(f"{f.severity.upper():<7}{f.rule}  {path}:{f.line}  {f.title}\n       fix: {f.fix}")
        if args.format == "text" and not findings:
            print(f"{path}: no findings")

    limit = SEVERITIES.index(args.fail_on)
    return int(any(SEVERITIES.index(f.severity) >= limit for fs in results.values() for f in fs))
