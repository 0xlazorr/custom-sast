"""Text (file:line:col) and JSON formatters for SAST findings."""

import json
from dataclasses import asdict
from rules import LintFinding


def format_text(findings: list[LintFinding]) -> str:
    return "\n".join(
        f"{f.file}:{f.line}:{f.col}: {f.rule_id} [{f.severity}] {f.message}"
        for f in findings
    )


def to_json(findings: list[LintFinding]) -> str:
    return json.dumps([asdict(f) for f in findings], indent=2)
