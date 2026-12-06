"""Static ECC bug-detection heuristics for Python repositories."""

from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path

from bugarena.core.filesystem import DEFAULT_EXCLUDED_DIRS, iter_repo_files
from bugarena.core.redaction import scrub_sensitive_data
from bugarena.models.bug import SuspectLocation

_MUTABLE_CALL_NAMES = frozenset({"list", "dict", "set"})
_LOG_ATTR_NAMES = frozenset({
    "debug",
    "info",
    "warning",
    "warn",
    "error",
    "exception",
    "critical",
    "fatal",
    "log",
})
_LOG_OBJECT_NAMES = frozenset({"logger", "logging", "log", "warnings", "sys"})
_IO_CALL_NAMES = frozenset({"open"})
_IO_ATTR_NAMES = frozenset({"read_text", "write_text", "read_bytes", "write_bytes"})
_JSON_ATTR_NAMES = frozenset({"load", "loads"})
_SUBPROCESS_ATTR_NAMES = frozenset({"run", "Popen", "check_output", "check_call", "call"})
_OS_CMD_ATTR_NAMES = frozenset({"system", "popen"})
_HTTP_CLIENT_NAMES = frozenset({"requests", "httpx"})
_HTTP_ATTR_NAMES = frozenset({"get", "post", "put", "delete", "patch", "head", "request"})


@dataclass(frozen=True)
class _SourceFile:
    rel_path: str
    abs_path: Path
    content: str
    tree: ast.Module


def _is_test_rel_path(rel_path: str) -> bool:
    parts = rel_path.split("/")
    if parts and parts[0] in {"tests", "test"}:
        return True
    name = parts[-1]
    return name.startswith("test_") or name.endswith("_test.py")


def _snippet_for_range(lines: list[str], start: int, end: int, max_lines: int = 12) -> str:
    s = max(1, start)
    e = min(len(lines), max(s, min(end, s + max_lines - 1)))
    return "\n".join(lines[s - 1 : e])


def _is_logging_or_raise_stmt(node: ast.AST) -> bool:
    """Return True if node raises or calls a logging/warning/print function."""
    for child in ast.walk(node):
        if isinstance(child, ast.Raise):
            return True
        if isinstance(child, ast.Call):
            func = child.func
            if isinstance(func, ast.Name) and func.id in {"print", "warn"}:
                return True
            if isinstance(func, ast.Attribute):
                if func.attr in _LOG_ATTR_NAMES:
                    if isinstance(func.value, ast.Name) and func.value.id in _LOG_OBJECT_NAMES:
                        return True
                    if isinstance(func.value, ast.Attribute) and func.value.attr in {"logger", "log", "stderr"}:
                        return True
                if func.attr == "write" and isinstance(func.value, ast.Attribute) and func.value.attr == "stderr":
                    return True
    return False


def _handler_swallows_error(handler: ast.ExceptHandler) -> bool:
    """Return True when an except handler neither raises nor logs/reports the error."""
    for stmt in handler.body:
        if _is_logging_or_raise_stmt(stmt):
            return False
    return True


def _risky_call_reason(call: ast.Call, has_existence_guard: bool) -> str | None:
    """Classify a risky I/O, JSON, subprocess, or network call."""
    func = call.func
    if isinstance(func, ast.Name) and func.id in _IO_CALL_NAMES:
        if not has_existence_guard:
            return "Unprotected file I/O call `open()` without try/except or existence check"
        return None

    if isinstance(func, ast.Attribute):
        attr = func.attr
        obj_name = func.value.id if isinstance(func.value, ast.Name) else None

        if attr in _IO_ATTR_NAMES and not has_existence_guard:
            return f"Unprotected file I/O call `.{attr}()` without try/except or existence check"
        if obj_name == "json" and attr in _JSON_ATTR_NAMES:
            return f"Unprotected JSON parsing `json.{attr}()` without try/except for malformed input"
        if obj_name == "subprocess" and attr in _SUBPROCESS_ATTR_NAMES:
            return f"Unprotected `subprocess.{attr}()` call without try/except error handling"
        if obj_name == "os" and attr in _OS_CMD_ATTR_NAMES:
            return f"Unprotected `os.{attr}()` command execution without try/except error handling"
        if obj_name in _HTTP_CLIENT_NAMES and attr in _HTTP_ATTR_NAMES:
            return f"Unprotected network call `{obj_name}.{attr}()` without try/except error handling"
        if attr == "urlopen":
            return "Unprotected network call `urlopen()` without try/except error handling"

    return None


def _extract_target_key(expr: ast.expr) -> str | None:
    """Normalize a path/file target expression (unwrapping Path(x) / pathlib.Path(x))."""
    if isinstance(expr, ast.Call):
        func = expr.func
        is_path_ctor = (isinstance(func, ast.Name) and func.id == "Path") or (
            isinstance(func, ast.Attribute) and func.attr == "Path"
        )
        if is_path_ctor and expr.args:
            return _extract_target_key(expr.args[0])
    if isinstance(expr, ast.Name):
        return expr.id
    if isinstance(expr, ast.Attribute):
        base = _extract_target_key(expr.value)
        if base is not None:
            return f"{base}.{expr.attr}"
    try:
        return ast.unparse(expr)
    except Exception:  # noqa: BLE001
        return None


def _extract_existence_guards(test: ast.expr) -> tuple[set[str], set[str]]:
    """
    Return (positive_targets, negated_targets) verified by an existence-check condition.
    """
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        pos, neg = _extract_existence_guards(test.operand)
        return neg, pos

    if isinstance(test, ast.BoolOp):
        if isinstance(test.op, ast.And):
            pos_all: set[str] = set()
            for val in test.values:
                pos, _neg = _extract_existence_guards(val)
                pos_all.update(pos)
            return pos_all, set()
        if isinstance(test.op, ast.Or):
            neg_all: set[str] = set()
            for val in test.values:
                _pos, neg = _extract_existence_guards(val)
                neg_all.update(neg)
            return set(), neg_all
        return set(), set()

    if isinstance(test, ast.Call) and isinstance(test.func, ast.Attribute):
        func = test.func
        if (
            isinstance(func.value, ast.Attribute)
            and func.value.attr == "path"
            and func.attr in {"exists", "isfile", "isdir"}
            and test.args
        ):
            target = _extract_target_key(test.args[0])
            return ({target}, set()) if target else (set(), set())
        if func.attr in {"exists", "is_file", "is_dir"} and not test.args:
            target = _extract_target_key(func.value)
            return ({target}, set()) if target else (set(), set())

    return set(), set()


def _extract_io_call_target(call: ast.Call) -> str | None:
    """Return the normalized target key for open(...) or obj.{read,write}_{text,bytes}(...)."""
    func = call.func
    if isinstance(func, ast.Name) and func.id in _IO_CALL_NAMES:
        if call.args:
            return _extract_target_key(call.args[0])
        for kw in call.keywords:
            if kw.arg == "file":
                return _extract_target_key(kw.value)
        return None
    if isinstance(func, ast.Attribute) and func.attr in _IO_ATTR_NAMES:
        return _extract_target_key(func.value)
    return None


def _block_always_exits(stmts: list[ast.stmt]) -> bool:
    """Return True if sequential execution of stmts always terminates/jumps out of block."""
    for stmt in stmts:
        if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
            return True
        if (
            isinstance(stmt, ast.If)
            and stmt.orelse
            and _block_always_exits(stmt.body)
            and _block_always_exits(stmt.orelse)
        ):
            return True
    return False


def _is_mutable_default(expr: ast.expr | None) -> bool:
    if expr is None:
        return False
    if isinstance(expr, (ast.List, ast.Dict, ast.Set)):
        return True
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name):
        return expr.func.id in _MUTABLE_CALL_NAMES
    return False


def _is_trivial_stub_body(body: list[ast.stmt]) -> bool:
    """Return True for single-statement trivial bodies like `return 1` or `pass`."""
    if len(body) != 1:
        return False
    stmt = body[0]
    if isinstance(stmt, ast.Pass):
        return True
    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
        return True
    return bool(
        isinstance(stmt, ast.Return)
        and (stmt.value is None or isinstance(stmt.value, ast.Constant))
    )


class _FileHeuristicVisitor(ast.NodeVisitor):
    """AST visitor collecting heuristics 1-3 for a single Python source file."""

    def __init__(self, rel_path: str, lines: list[str], repo_root: Path):
        self.rel_path = rel_path
        self.lines = lines
        self.repo_root = repo_root
        self.suspects: list[SuspectLocation] = []
        self._func_stack: list[str] = []
        self._class_stack: list[str] = []
        self._try_depth = 0
        self._guarded_targets: set[str] = set()

    def _current_func(self) -> str:
        return self._func_stack[-1] if self._func_stack else "<module>"

    def _add(
        self,
        *,
        function_name: str,
        start: int,
        end: int,
        confidence: float,
        bug_type: str,
        reasoning: str,
    ) -> None:
        safe_start = max(1, start)
        safe_end = max(safe_start, end)
        snippet = _snippet_for_range(self.lines, safe_start, safe_end)
        self.suspects.append(
            SuspectLocation(
                file_path=self.rel_path,
                function_name=function_name,
                line_range=(safe_start, safe_end),
                confidence=round(confidence, 2),
                bug_type=bug_type,
                reasoning=scrub_sensitive_data(reasoning, base_dir=self.repo_root),
                code_snippet=scrub_sensitive_data(snippet, base_dir=self.repo_root),
            )
        )

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._class_stack.append(node.name)
        self.generic_visit(node)
        self._class_stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_func(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_func(node)

    def _visit_func(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        end_line = getattr(node, "end_lineno", node.lineno) or node.lineno
        self._check_type_and_contract(node, end_line)

        self._func_stack.append(node.name)
        prev_guarded = self._guarded_targets
        prev_try_depth = self._try_depth
        self._guarded_targets = set()
        self._try_depth = 0
        for stmt in node.body:
            self.visit(stmt)
        self._try_depth = prev_try_depth
        self._guarded_targets = prev_guarded
        self._func_stack.pop()

    def _check_type_and_contract(
        self, node: ast.FunctionDef | ast.AsyncFunctionDef, end_line: int
    ) -> None:
        defaults = [*node.args.defaults, *(d for d in node.args.kw_defaults if d is not None)]
        if any(_is_mutable_default(d) for d in defaults):
            self._add(
                function_name=node.name,
                start=node.lineno,
                end=end_line,
                confidence=0.76,
                bug_type="TypeContractIssue",
                reasoning=f"Function '{node.name}' uses a mutable default argument (list/dict/set).",
            )
            return

        if node.name.startswith("_"):
            return

        params = [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]
        if node.args.vararg is not None:
            params.append(node.args.vararg)
        if node.args.kwarg is not None:
            params.append(node.args.kwarg)

        non_self_params = [
            p
            for idx, p in enumerate(params)
            if not (idx == 0 and self._class_stack and p.arg in {"self", "cls"})
            and p.arg not in {"self", "cls"}
        ]
        missing_params = [p.arg for p in non_self_params if p.annotation is None]
        missing_return = node.returns is None

        # Avoid flagging trivial 0-arg one-line constant/pass stubs
        if not non_self_params and missing_return and _is_trivial_stub_body(node.body):
            return

        if missing_params or missing_return:
            issues: list[str] = []
            if missing_params:
                issues.append(f"unannotated parameter(s): {', '.join(missing_params)}")
            if missing_return:
                issues.append("missing return type annotation")
            self._add(
                function_name=node.name,
                start=node.lineno,
                end=end_line,
                confidence=0.58,
                bug_type="TypeContractIssue",
                reasoning=f"Public function '{node.name}' has {'; '.join(issues)}.",
            )

    def _visit_stmt_block(self, stmts: list[ast.stmt]) -> None:
        saved = set(self._guarded_targets)
        for stmt in stmts:
            self.visit(stmt)
        self._guarded_targets = saved

    def visit_If(self, node: ast.If) -> None:
        self.visit(node.test)
        pos, neg = _extract_existence_guards(node.test)
        base = set(self._guarded_targets)

        self._guarded_targets = base | pos
        for stmt in node.body:
            self.visit(stmt)

        self._guarded_targets = base | neg
        for stmt in node.orelse:
            self.visit(stmt)

        post = set(base)
        body_exits = _block_always_exits(node.body)
        else_exits = _block_always_exits(node.orelse)
        if body_exits and not else_exits:
            post |= neg
        elif else_exits and not body_exits:
            post |= pos
        self._guarded_targets = post

    def visit_IfExp(self, node: ast.IfExp) -> None:
        self.visit(node.test)
        pos, neg = _extract_existence_guards(node.test)
        base = set(self._guarded_targets)
        self._guarded_targets = base | pos
        self.visit(node.body)
        self._guarded_targets = base | neg
        self.visit(node.orelse)
        self._guarded_targets = base

    def visit_Assert(self, node: ast.Assert) -> None:
        self.visit(node.test)
        if node.msg is not None:
            self.visit(node.msg)
        pos, _neg = _extract_existence_guards(node.test)
        self._guarded_targets |= pos

    def visit_For(self, node: ast.For) -> None:
        self.visit(node.iter)
        self.visit(node.target)
        self._visit_stmt_block(node.body)
        self._visit_stmt_block(node.orelse)

    def visit_AsyncFor(self, node: ast.AsyncFor) -> None:
        self.visit(node.iter)
        self.visit(node.target)
        self._visit_stmt_block(node.body)
        self._visit_stmt_block(node.orelse)

    def visit_While(self, node: ast.While) -> None:
        self.visit(node.test)
        pos, _neg = _extract_existence_guards(node.test)
        base = set(self._guarded_targets)
        self._guarded_targets = base | pos
        for stmt in node.body:
            self.visit(stmt)
        self._guarded_targets = base
        self._visit_stmt_block(node.orelse)

    def visit_Try(self, node: ast.Try) -> None:
        base = set(self._guarded_targets)
        self._try_depth += 1
        self._visit_stmt_block(node.body)
        self._try_depth -= 1

        for handler in node.handlers:
            if _handler_swallows_error(handler):
                end_line = getattr(handler, "end_lineno", handler.lineno) or handler.lineno
                if handler.type is None:
                    reason = "Bare `except:` block swallows all exceptions without logging or re-raising."
                    conf = 0.78
                else:
                    reason = "Exception handler swallows error without logging or re-raising."
                    conf = 0.74
                self._add(
                    function_name=self._current_func(),
                    start=handler.lineno,
                    end=end_line,
                    confidence=conf,
                    bug_type="SilentFailure",
                    reasoning=reason,
                )
            self._visit_stmt_block(handler.body)

        self._visit_stmt_block(node.orelse)
        self._visit_stmt_block(node.finalbody)
        self._guarded_targets = base

    def visit_Call(self, node: ast.Call) -> None:
        if self._try_depth == 0:
            io_target = _extract_io_call_target(node)
            has_guard = io_target is not None and io_target in self._guarded_targets
            reason = _risky_call_reason(node, has_guard)
            if reason:
                end_line = getattr(node, "end_lineno", node.lineno) or node.lineno
                self._add(
                    function_name=self._current_func(),
                    start=node.lineno,
                    end=end_line,
                    confidence=0.70,
                    bug_type="ErrorHandlingGap",
                    reasoning=reason,
                )
        self.generic_visit(node)


def _collect_test_coverage_index(test_files: list[_SourceFile]) -> tuple[set[str], set[str]]:
    """Return (test_filenames, test_identifiers) from parsed test files."""
    test_filenames = {Path(tf.rel_path).name for tf in test_files}
    identifiers: set[str] = set()
    for tf in test_files:
        for node in ast.walk(tf.tree):
            if isinstance(node, ast.Name):
                identifiers.add(node.id)
            elif isinstance(node, ast.Attribute):
                identifiers.add(node.attr)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                identifiers.add(node.name)
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    identifiers.update(node.module.split("."))
                for alias in node.names:
                    identifiers.add(alias.name)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    identifiers.update(alias.name.split("."))
    return test_filenames, identifiers


def _detect_test_coverage_gaps(
    src_files: list[_SourceFile],
    test_files: list[_SourceFile],
    repo_root: Path,
) -> list[SuspectLocation]:
    """Flag public modules/functions in src/ with no matching test_* file or symbol in tests/."""
    if not src_files or not test_files:
        return []

    test_filenames, test_identifiers = _collect_test_coverage_index(test_files)
    suspects: list[SuspectLocation] = []

    for sf in src_files:
        mod_path = Path(sf.rel_path)
        if mod_path.name.startswith("_"):
            continue
        mod_stem = mod_path.stem
        has_test_file = any(mod_stem in fname for fname in test_filenames)
        has_mod_import = mod_stem in test_identifiers
        lines = sf.content.splitlines()

        public_funcs = [
            node
            for node in sf.tree.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and not node.name.startswith("_")
        ]

        if not public_funcs:
            if not has_test_file and not has_mod_import:
                suspects.append(
                    SuspectLocation(
                        file_path=sf.rel_path,
                        function_name="<module>",
                        line_range=(1, min(len(lines), 5) if lines else 1),
                        confidence=0.50,
                        bug_type="TestCoverageGap",
                        reasoning=f"Public module '{sf.rel_path}' has no matching test_* file or import in tests/.",
                        code_snippet=scrub_sensitive_data(
                            _snippet_for_range(lines, 1, 5), base_dir=repo_root
                        ),
                    )
                )
            continue

        for fn in public_funcs:
            fn_tested = fn.name in test_identifiers or f"test_{fn.name}" in test_identifiers
            if not fn_tested and not has_test_file:
                end_line = getattr(fn, "end_lineno", fn.lineno) or fn.lineno
                suspects.append(
                    SuspectLocation(
                        file_path=sf.rel_path,
                        function_name=fn.name,
                        line_range=(fn.lineno, max(fn.lineno, end_line)),
                        confidence=0.52,
                        bug_type="TestCoverageGap",
                        reasoning=(
                            f"Public function '{fn.name}' in '{sf.rel_path}' has no matching "
                            "test_* file or symbol in tests/."
                        ),
                        code_snippet=scrub_sensitive_data(
                            _snippet_for_range(lines, fn.lineno, end_line), base_dir=repo_root
                        ),
                    )
                )
    return suspects


def detect_ecc_suspects(
    repo_root: Path | str,
    max_candidates: int = 10,
    excluded_dirs: frozenset[str] = DEFAULT_EXCLUDED_DIRS,
) -> list[SuspectLocation]:
    """Run static ECC bug-detection heuristics across Python source files in repo_root."""
    root = Path(repo_root).resolve()
    if not root.is_dir() or max_candidates <= 0:
        return []

    parsed_non_test: list[_SourceFile] = []
    parsed_src: list[_SourceFile] = []
    parsed_tests: list[_SourceFile] = []

    for rel_posix, abs_path in iter_repo_files(
        root, excluded_dirs=excluded_dirs, suffixes={".py"}, exclude_dotenv=True
    ):
        try:
            content = abs_path.read_text(encoding="utf-8", errors="replace")
            tree = ast.parse(content)
        except (OSError, SyntaxError):
            continue

        sf = _SourceFile(rel_path=rel_posix, abs_path=abs_path, content=content, tree=tree)
        if _is_test_rel_path(rel_posix):
            parsed_tests.append(sf)
        else:
            parsed_non_test.append(sf)
            if rel_posix.startswith("src/"):
                parsed_src.append(sf)

    raw_suspects: list[SuspectLocation] = []
    for sf in parsed_non_test:
        visitor = _FileHeuristicVisitor(sf.rel_path, sf.content.splitlines(), root)
        visitor.visit(sf.tree)
        raw_suspects.extend(visitor.suspects)

    raw_suspects.extend(_detect_test_coverage_gaps(parsed_src, parsed_tests, root))

    # Sort highest confidence first, preserving deterministic file/line order on ties
    raw_suspects.sort(key=lambda s: (-s.confidence, s.file_path, s.line_range[0], s.bug_type))

    deduped: list[SuspectLocation] = []
    seen: set[tuple[str, str, tuple[int, int]]] = set()
    for suspect in raw_suspects:
        key = (suspect.file_path, suspect.function_name, suspect.line_range)
        if key in seen:
            continue
        seen.add(key)
        deduped.append(suspect)
        if len(deduped) >= max_candidates:
            break

    return deduped
