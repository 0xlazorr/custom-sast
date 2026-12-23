"""AST import alias tracking and call-target dotted-name resolution."""

import ast


def dotted_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else None
    return None


class AliasTable(ast.NodeVisitor):
    """Collect module and symbol aliases across a Python AST."""

    def __init__(self) -> None:
        self.aliases: dict[str, str] = {}

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.asname:
                self.aliases[alias.asname] = alias.name
            else:
                top = alias.name.split(".")[0]
                self.aliases[top] = top
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        for alias in node.names:
            if alias.name == "*":
                continue
            asname = alias.asname or alias.name
            self.aliases[asname] = f"{mod}.{alias.name}" if mod else alias.name
        self.generic_visit(node)

    def resolve(self, raw_name: str) -> str:
        parts = raw_name.split(".")
        root = self.aliases.get(parts[0], parts[0])
        return ".".join([root, *parts[1:]]) if len(parts) > 1 else root
