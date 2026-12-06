"""Shared helpers and AST-backed server tool resolution for offline audit detectors."""

from __future__ import annotations

import ast
import contextlib
import re
from pathlib import Path

from bugarena.audit.ledger import (
    EvidenceType,
    FindingDraft,
    FindingLocation,
    FindingRepro,
    SeverityLevel,
)
from bugarena.core.filesystem import DEFAULT_EXCLUDED_DIRS, iter_repo_files


def _read_rel(repo: Path, rel_path: str) -> tuple[str, list[str]]:
    p = repo / rel_path
    if not p.is_file():
        return "", []
    text = p.read_text(encoding="utf-8", errors="replace")
    return text, text.splitlines()


def _find_line(lines: list[str], pattern: str, default: int = 1) -> int:
    rx = re.compile(pattern)
    for idx, line in enumerate(lines, 1):
        if rx.search(line):
            return idx
    return default


def _draft(
    *,
    title: str,
    file: str,
    line_start: int,
    line_end: int,
    symbol: str,
    category: str,
    what_it_is: str,
    what_it_does: str,
    root_cause: str,
    inputs: str,
    expected: str,
    actual: str,
    probe_script: str,
    suggested_fix: str,
    risks: str,
    regression_test_idea: str,
    severity: SeverityLevel,
    found_by: str,
    evidence_hint: EvidenceType = EvidenceType.DYNAMIC,
) -> FindingDraft:
    return FindingDraft(
        title=title,
        location=FindingLocation(
            file=file,
            line_start=max(1, line_start),
            line_end=max(max(1, line_start), line_end),
            symbol=symbol,
        ),
        category=category,
        what_it_is=what_it_is,
        what_it_does=what_it_does,
        root_cause=root_cause,
        repro=FindingRepro(
            inputs=inputs,
            expected=expected,
            actual=actual,
            probe_script=probe_script,
        ),
        suggested_fix=suggested_fix,
        risks=risks,
        regression_test_idea=regression_test_idea,
        proposed_severity=severity,
        evidence_hint=evidence_hint,
        found_by=found_by,
    )


def _node_source(source_text: str, node: ast.AST) -> str:
    segment = ast.get_source_segment(source_text, node)
    if segment:
        return segment
    lines = source_text.splitlines()
    start = max(0, getattr(node, "lineno", 1) - 1)
    end = getattr(node, "end_lineno", start + 1) or (start + 1)
    return "\n".join(lines[start:end])


def _collect_imports(tree: ast.Module) -> tuple[dict[str, tuple[str, str]], dict[str, str]]:
    """Return (symbol_to_(module, orig_name), alias_to_module) from AST imports."""
    sym_map: dict[str, tuple[str, str]] = {}
    mod_map: dict[str, str] = {}
    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                local = alias.asname or alias.name
                sym_map[local] = (node.module, alias.name)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                mod_map[local] = alias.name
    return sym_map, mod_map


def _module_to_rel_paths(module_name: str) -> tuple[str, str]:
    rel_mod = module_name.replace(".", "/")
    return f"src/{rel_mod}.py", f"src/{rel_mod}/__init__.py"


def _find_func_in_module(
    repo: Path,
    module_name: str,
    func_name: str,
) -> tuple[bool, ast.FunctionDef | ast.AsyncFunctionDef | None, str]:
    for rel in _module_to_rel_paths(module_name):
        text, _ = _read_rel(repo, rel)
        if not text:
            continue
        try:
            tree = ast.parse(text)
        except SyntaxError:
            return True, None, ""
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == func_name:
                return True, node, _node_source(text, node)
        return True, None, ""
    return False, None, ""


def _extract_mcp_tool_names(repo: Path) -> set[str]:
    """Extract all @mcp.tool-decorated function names from src/bugarena/server.py."""
    srv_text, _ = _read_rel(repo, "src/bugarena/server.py")
    if not srv_text:
        return set()
    try:
        tree = ast.parse(srv_text)
    except SyntaxError:
        return set()

    names: set[str] = set()
    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for dec in node.decorator_list:
            target = dec.func if isinstance(dec, ast.Call) else dec
            if (
                isinstance(target, ast.Attribute)
                and target.attr == "tool"
                and isinstance(target.value, ast.Name)
                and target.value.id == "mcp"
            ):
                names.add(node.name)
                break
    return names


def _resolve_server_tool(
    repo: Path,
    func_name: str,
) -> tuple[ast.FunctionDef | ast.AsyncFunctionDef | None, str]:
    """
    Resolve an @mcp.tool function in src/bugarena/server.py via AST and follow
    delegated helper/handler calls across src/bugarena/ (excluding audit/).
    """
    srv_text, _ = _read_rel(repo, "src/bugarena/server.py")
    if not srv_text:
        return None, ""
    try:
        srv_tree = ast.parse(srv_text)
    except SyntaxError:
        return None, ""

    srv_funcs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {
        node.name: node
        for node in srv_tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    target = srv_funcs.get(func_name)
    if target is None:
        return None, ""

    sym_map, mod_map = _collect_imports(srv_tree)
    chunks: list[str] = [_node_source(srv_text, target)]
    visited: set[tuple[str, str]] = {("bugarena.server", func_name)}

    # Collect direct callee candidates from target body
    pending: list[tuple[str, str]] = []
    for node in ast.walk(target):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                cname = node.func.id
                if cname in srv_funcs:
                    pending.append(("bugarena.server", cname))
                elif cname in sym_map and sym_map[cname][0].startswith("bugarena."):
                    pending.append(sym_map[cname])
            elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                base = node.func.value.id
                if base in mod_map and mod_map[base].startswith("bugarena."):
                    pending.append((mod_map[base], node.func.attr))
                elif base in sym_map and sym_map[base][0].startswith("bugarena."):
                    mod, orig = sym_map[base]
                    pending.append((f"{mod}.{orig}", node.func.attr))
                    pending.append((mod, node.func.attr))

    pkg_dir = repo / "src" / "bugarena"
    fallback_modules: list[str] | None = None

    for mod_name, callee_name in pending:
        if (mod_name, callee_name) in visited:
            continue
        visited.add((mod_name, callee_name))

        if mod_name == "bugarena.server":
            fn = srv_funcs.get(callee_name)
            if fn is not None:
                chunks.append(_node_source(srv_text, fn))
            continue

        if ".audit." in mod_name or mod_name == "bugarena.audit":
            continue

        mod_exists, fn_node, fn_src = _find_func_in_module(repo, mod_name, callee_name)
        if fn_node is not None and fn_src:
            chunks.append(fn_src)
            continue
        if mod_exists:
            # Follow package/module re-exports (e.g. bugarena.services -> bugarena.services.repair_workflow)
            init_rel = f"src/{mod_name.replace('.', '/')}/__init__.py"
            init_text, _ = _read_rel(repo, init_rel)
            if init_text:
                with contextlib.suppress(SyntaxError):
                    init_tree = ast.parse(init_text)
                    re_sym, _ = _collect_imports(init_tree)
                    if callee_name in re_sym:
                        re_mod, re_orig = re_sym[callee_name]
                        if re_mod.startswith("bugarena."):
                            _re_ex, re_fn, re_src = _find_func_in_module(repo, re_mod, re_orig)
                            if re_fn is not None and re_src:
                                chunks.append(re_src)
            continue

        # Fallback: search non-audit bugarena modules for matching function definition
        if fallback_modules is None and pkg_dir.is_dir():
            fallback_modules = []
            for rel_posix, _abs_p in iter_repo_files(
                pkg_dir, excluded_dirs=DEFAULT_EXCLUDED_DIRS, suffixes={".py"}
            ):
                if rel_posix.startswith("audit/"):
                    continue
                mod_cand = "bugarena." + rel_posix.removesuffix(".py").replace("/", ".")
                fallback_modules.append(mod_cand)

        if fallback_modules:
            for cand_mod in fallback_modules:
                if (cand_mod, callee_name) in visited:
                    continue
                _exists, fn_node, fn_src = _find_func_in_module(repo, cand_mod, callee_name)
                if fn_node is not None and fn_src:
                    visited.add((cand_mod, callee_name))
                    chunks.append(fn_src)
                    break

    return target, "\n\n".join(chunks)
