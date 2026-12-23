"""Static analysis rule definitions (R001, R002, R003)."""

import ast
from dataclasses import dataclass

from imports import AliasTable, dotted_name

SECRET_NAMES = ("password", "passwd", "secret", "token", "api_key", "apikey")
SUBPROCESS_TARGETS = {
    "subprocess.run",
    "subprocess.call",
    "subprocess.Popen",
    "subprocess.check_output",
    "subprocess.check_call",
}


@dataclass
class LintFinding:
    rule_id: str
    message: str
    severity: str
    file: str
    line: int
    col: int


class BaseRule(ast.NodeVisitor):
    rule_id: str = ""
    severity: str = "MEDIUM"

    def __init__(self, filename: str, aliases: AliasTable) -> None:
        self.filename = filename
        self.aliases = aliases
        self.findings: list[LintFinding] = []

    def emit(self, node: ast.AST, message: str) -> None:
        self.findings.append(
            LintFinding(
                rule_id=self.rule_id,
                message=message,
                severity=self.severity,
                file=self.filename,
                line=getattr(node, "lineno", 1),
                col=getattr(node, "col_offset", 0),
            )
        )


class EvalExecRule(BaseRule):
    """R001: Dangerous calls to eval() or exec()."""

    rule_id = "R001"
    severity = "HIGH"

    def visit_Call(self, node: ast.Call) -> None:
        raw = dotted_name(node.func)
        if raw is not None:
            resolved = self.aliases.resolve(raw)
            if resolved in {"eval", "exec", "builtins.eval", "builtins.exec"}:
                fn = resolved.split(".")[-1]
                self.emit(node, f"Avoid dangerous built-in {fn}()")
        self.generic_visit(node)


class SubprocessShellRule(BaseRule):
    """R002: subprocess calls with shell=True."""

    rule_id = "R002"
    severity = "HIGH"

    def visit_Call(self, node: ast.Call) -> None:
        raw = dotted_name(node.func)
        if raw is not None:
            resolved = self.aliases.resolve(raw)
            if resolved in SUBPROCESS_TARGETS:
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        self.emit(node, f"{resolved} called with shell=True")
        self.generic_visit(node)


class HardcodedSecretRule(BaseRule):
    """R003: Hardcoded non-empty string literal assigned or passed to secret-like names."""

    rule_id = "R003"
    severity = "MEDIUM"

    @staticmethod
    def _is_secret_var(name: str) -> bool:
        lname = name.lower()
        return any(tok in lname for tok in SECRET_NAMES)

    @staticmethod
    def _is_nonempty_str_const(node: ast.AST | None) -> bool:
        return isinstance(node, ast.Constant) and isinstance(node.value, str) and len(node.value.strip()) > 0

    def visit_Assign(self, node: ast.Assign) -> None:
        if self._is_nonempty_str_const(node.value):
            for target in node.targets:
                if isinstance(target, ast.Name) and self._is_secret_var(target.id):
                    self.emit(node, f"Hardcoded secret in '{target.id}'")
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if (
            self._is_nonempty_str_const(node.value)
            and isinstance(node.target, ast.Name)
            and self._is_secret_var(node.target.id)
        ):
            self.emit(node, f"Hardcoded secret in '{node.target.id}'")
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        for kw in node.keywords:
            if kw.arg and self._is_secret_var(kw.arg) and self._is_nonempty_str_const(kw.value):
                self.emit(kw, f"Hardcoded secret passed to keyword '{kw.arg}'")
        self.generic_visit(node)


ALL_RULES = [EvalExecRule, SubprocessShellRule, HardcodedSecretRule]
