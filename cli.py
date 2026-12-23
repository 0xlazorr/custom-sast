"""CLI for Custom Static Analysis Rules."""

import argparse
import sys
from pathlib import Path

from engine import scan_folder, scan_source
from report import format_text, to_json


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Custom Python Security Linter")
    parser.add_argument("target", help="Python file or directory to scan")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    args = parser.parse_args(argv)

    p = Path(args.target)
    if p.is_file():
        try:
            findings = scan_source(p.read_text(encoding="utf-8"), str(p))
            warnings: list[str] = []
        except (SyntaxError, UnicodeDecodeError, ValueError, OSError) as exc:
            findings = []
            warnings = [f"{type(exc).__name__} in {p}: {exc}"]
    else:
        findings, warnings = scan_folder(p)

    for w in warnings:
        print(f"Warning: {w}", file=sys.stderr)

    output = to_json(findings) if args.json else format_text(findings)
    if output:
        print(output)
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
