"""AST-based static analysis engine with token-accurate noqa suppression."""

import ast
import io
import re
import tokenize
from pathlib import Path

from imports import AliasTable
from report import to_json
from rules import ALL_RULES, LintFinding

_NOQA_RE = re.compile(r"^#\s*noqa(?::\s*([A-Za-z0-9_,\s]+))?\b", re.IGNORECASE)


def extract_noqa_map(source: str) -> dict[int, set[str] | None]:
    """Return {line_no: None (suppress all) | set of suppressed rule IDs} from real comments."""
    suppressions: dict[int, set[str] | None] = {}
    try:
        tokens = tokenize.generate_tokens(io.StringIO(source).readline)
        for tok_type, tok_str, (start_line, _), _, _ in tokens:
            if tok_type == tokenize.COMMENT:
                m = _NOQA_RE.match(tok_str.strip())
                if m:
                    codes_raw = m.group(1)
                    if not codes_raw:
                        suppressions[start_line] = None
                    else:
                        codes = {c.strip().upper() for c in codes_raw.split(",") if c.strip()}
                        suppressions[start_line] = codes
    except (tokenize.TokenError, IndentationError):
        pass
    return suppressions


def _is_suppressed(noqa_map: dict[int, set[str] | None], line: int, rule_id: str) -> bool:
    if line not in noqa_map:
        return False
    codes = noqa_map[line]
    return codes is None or rule_id.upper() in codes


def scan_source(source: str, filename: str = "<string>") -> list[LintFinding]:
    tree = ast.parse(source, filename=filename)
    noqa_map = extract_noqa_map(source)

    aliases = AliasTable()
    aliases.visit(tree)

    findings: list[LintFinding] = []
    for rule_cls in ALL_RULES:
        rule = rule_cls(filename, aliases)
        rule.visit(tree)
        for f in rule.findings:
            if not _is_suppressed(noqa_map, f.line, f.rule_id):
                findings.append(f)

    findings.sort(key=lambda item: (item.file, item.line, item.col, item.rule_id))
    return findings


def scan_folder(root: str | Path) -> tuple[list[LintFinding], list[str]]:
    findings: list[LintFinding] = []
    warnings: list[str] = []
    root_path = Path(root)
    for path in sorted(root_path.rglob("*.py")):
        if path.is_symlink() or not path.is_file():
            continue
        try:
            src = path.read_text(encoding="utf-8")
            findings.extend(scan_source(src, str(path)))
        except (SyntaxError, UnicodeDecodeError, ValueError, OSError) as exc:
            warnings.append(f"{type(exc).__name__} in {path}: {exc}")
    return findings, warnings


__all__ = ["LintFinding", "scan_folder", "scan_source", "to_json"]
