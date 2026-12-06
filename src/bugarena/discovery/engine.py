"""Bug discovery engine tying together log parsing, AST slicing, and fault ranking."""

from __future__ import annotations

import re
import uuid
from pathlib import Path

from bugarena.core.filesystem import DEFAULT_EXCLUDED_DIRS, iter_repo_files
from bugarena.core.redaction import scrub_sensitive_data
from bugarena.discovery.ast_analyzer import locate_faulty_ast_slice
from bugarena.discovery.ecc_heuristics import _is_test_rel_path, detect_ecc_suspects
from bugarena.discovery.log_parser import parse_python_traceback
from bugarena.models.bug import BugSpec, FaultTrace, SuspectLocation

ALLOWED_SOURCE_EXTENSIONS = frozenset({".py", ".pyi"})
EXCLUDED_DIR_PARTS = DEFAULT_EXCLUDED_DIRS

_MISSING_MODULE_RE = re.compile(
    r"(?:ModuleNotFoundError|ImportError):\s*No module named\s+['\"]?([A-Za-z_][\w.]*)['\"]?"
)
_IDENT_TOKEN_RE = re.compile(r"[A-Za-z0-9_]+")
_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")
_HINT_STOPWORDS = frozenset({
    "a",
    "an",
    "and",
    "are",
    "as",
    "at",
    "be",
    "bug",
    "by",
    "error",
    "errors",
    "fail",
    "fails",
    "for",
    "from",
    "in",
    "is",
    "it",
    "of",
    "on",
    "or",
    "the",
    "to",
    "when",
    "with",
    "wrong",
})


def _is_safe_source_path(rel_or_abs: Path, resolved: Path, repo_root: Path) -> bool:
    """Return True only when resolved is a regular source file inside repo_root, excluding .env/secrets."""
    if not resolved.is_file() or not resolved.is_relative_to(repo_root):
        return False
    if resolved.suffix.lower() not in ALLOWED_SOURCE_EXTENSIONS:
        return False
    rel_parts = resolved.relative_to(repo_root).parts
    orig_parts = rel_or_abs.parts
    for part in (*rel_parts, *orig_parts):
        if part.startswith(".env") or part in EXCLUDED_DIR_PARTS:
            return False
    return True


def _build_repo_source_index(repo_root: Path) -> dict[str, list[tuple[str, Path]]]:
    """Walk repo_root once pruning excluded directories and map filename -> [(rel_posix, resolved)]."""
    by_name: dict[str, list[tuple[str, Path]]] = {}
    for rel_posix, resolved in iter_repo_files(
        repo_root,
        excluded_dirs=EXCLUDED_DIR_PARTS,
        suffixes=ALLOWED_SOURCE_EXTENSIONS,
        exclude_dotenv=True,
    ):
        by_name.setdefault(resolved.name, []).append((rel_posix, resolved))
    return by_name


def _split_ident_tokens(text: str) -> set[str]:
    """Split snake_case and CamelCase identifiers into lowercase normalized tokens/stems."""
    out: set[str] = set()
    for raw in _IDENT_TOKEN_RE.findall(text):
        spaced = _CAMEL_BOUNDARY_RE.sub(r"\1_\2", raw)
        for part in spaced.lower().split("_"):
            if len(part) < 3 or part in _HINT_STOPWORDS:
                continue
            out.add(part)
            if len(part) > 4 and part.endswith("s"):
                out.add(part[:-1])
    return out


def _extract_hint_terms(hint: str) -> tuple[set[str], set[str]]:
    """Extract (raw_identifiers, normalized_tokens) from a user/bug hint string."""
    raw_ids = {
        tok.lower()
        for tok in _IDENT_TOKEN_RE.findall(hint)
        if len(tok) >= 2 and tok.lower() not in _HINT_STOPWORDS
    }
    tokens = _split_ident_tokens(hint)
    return raw_ids, tokens


def _score_hint_match(
    suspect: SuspectLocation,
    raw_ids: set[str],
    tokens: set[str],
) -> float:
    """Compute a general identifier/token relevance score between hint terms and a suspect."""
    if not raw_ids and not tokens:
        return 0.0

    score = 0.0
    func_lower = suspect.function_name.lower()
    if func_lower and func_lower != "<module>":
        func_parts = [p for p in func_lower.split(".") if p]
        if func_lower in raw_ids or any(p in raw_ids for p in func_parts):
            score += 1.0
        func_tokens = _split_ident_tokens(func_lower)
        if func_tokens:
            score += 0.35 * len(func_tokens & tokens)

    rel_parts = [
        p
        for p in suspect.file_path.replace("\\", "/").split("/")
        if p and p not in {"src", "tests", "test"}
    ]
    path_tokens: set[str] = set()
    for part in rel_parts:
        stem = Path(part).stem.lower()
        if stem in raw_ids:
            score += 0.5
        path_tokens.update(_split_ident_tokens(stem))
    if path_tokens:
        score += 0.30 * len(path_tokens & tokens)

    if suspect.code_snippet:
        snip_tokens = _split_ident_tokens(suspect.code_snippet)
        score += min(0.45, 0.15 * len(snip_tokens & tokens))

    meta_tokens = _split_ident_tokens(f"{suspect.bug_type} {suspect.reasoning}")
    score += min(0.30, 0.10 * len(meta_tokens & tokens))

    return round(score, 4)


def _suffix_overlap_score(frame_parts: tuple[str, ...], repo_rel_parts: tuple[str, ...]) -> int:
    score = 0
    for f_seg, r_seg in zip(reversed(frame_parts), reversed(repo_rel_parts), strict=False):
        if f_seg.lower() != r_seg.lower():
            break
        score += 1
    return score


class BugDiscoveryEngine:
    """Discovers and localizes bugs in a repository using error logs and AST analysis."""

    def __init__(self, repo_path: Path | str):
        self.repo_path = Path(repo_path).resolve()
        if not self.repo_path.exists():
            raise FileNotFoundError(f"Repository path does not exist: {self.repo_path}")
        self._source_index: dict[str, list[tuple[str, Path]]] | None = None

    def _get_source_index(self) -> dict[str, list[tuple[str, Path]]]:
        if self._source_index is None:
            self._source_index = _build_repo_source_index(self.repo_path)
        return self._source_index

    def _resolve_frame_file(self, raw_frame_path: str) -> tuple[Path | None, float]:
        """Resolve frame path to safe repo file with match-quality weight in (0, 1]."""
        try:
            candidate = Path(raw_frame_path)
            cand_resolved = (
                (self.repo_path / candidate).resolve()
                if not candidate.is_absolute()
                else candidate.resolve()
            )
            if _is_safe_source_path(candidate, cand_resolved, self.repo_path):
                return cand_resolved, 1.0
        except (OSError, ValueError):
            pass

        # Normalized suffix match against indexed repo files (prune excluded dirs)
        norm_parts = tuple(
            p for p in raw_frame_path.replace("\\", "/").split("/") if p and p != "."
        )
        if any(p.startswith(".env") or p in EXCLUDED_DIR_PARTS for p in norm_parts):
            return None, 0.0
        if not norm_parts:
            return None, 0.0

        index = self._get_source_index()
        candidates = index.get(norm_parts[-1], [])
        if not candidates:
            return None, 0.0

        best_overlap = 0
        best_path: Path | None = None
        for rel_posix, resolved in candidates:
            overlap = _suffix_overlap_score(norm_parts, tuple(rel_posix.split("/")))
            if overlap > best_overlap:
                best_overlap = overlap
                best_path = resolved
        if best_path is None:
            return None, 0.0
        quality = 0.9 if best_overlap >= 2 else 0.72
        return best_path, quality

    def _is_external_missing_dependency(self, error_log: str) -> bool:
        """Return True when error_log fails on a missing module absent from repo_path."""
        matches = _MISSING_MODULE_RE.findall(error_log or "")
        if not matches:
            return False
        index = self._get_source_index()
        repo_rels = [
            rel_posix
            for entries in index.values()
            for rel_posix, _resolved in entries
        ]
        for mod_name in matches:
            top_pkg = mod_name.split(".", 1)[0]
            if not top_pkg:
                continue
            in_repo = (
                f"{top_pkg}.py" in index
                or any(top_pkg in rel.split("/") for rel in repo_rels)
                or (self.repo_path / top_pkg).is_dir()
                or (self.repo_path / "src" / top_pkg).is_dir()
            )
            if not in_repo:
                return True
        return False

    def discover_from_trace(
        self,
        error_log: str,
        hint: str | None = None,
        max_candidates: int = 3,
    ) -> BugSpec:
        """
        Analyze an error log/traceback and produce a structured BugSpec with deduplicated suspects.
        """
        hint_clean = (hint or "").strip()
        traces = parse_python_traceback(error_log)
        suspects: list[SuspectLocation] = []
        seen_keys: set[tuple[str, str, tuple[int, int]]] = set()

        # Process frames in reverse order (closest to point of crash first)
        for idx, trace in enumerate(reversed(traces)):
            resolved_file, match_quality = self._resolve_frame_file(trace.file_path)
            if not resolved_file or not resolved_file.is_file():
                continue

            try:
                rel_path = resolved_file.relative_to(self.repo_path).as_posix()
            except ValueError:
                rel_path = resolved_file.name

            content = resolved_file.read_text(encoding="utf-8", errors="replace")
            ast_slice = locate_faulty_ast_slice(
                content, trace.line_number, function_name=trace.function_name
            )

            func_name = ast_slice["function_name"] if ast_slice else trace.function_name
            line_range = (
                ast_slice["line_range"] if ast_slice else (trace.line_number, trace.line_number)
            )
            dedupe_key = (rel_path, func_name, line_range)
            if dedupe_key in seen_keys:
                continue
            seen_keys.add(dedupe_key)

            raw_conf = max(0.5, 0.95 - (idx * 0.15)) * match_quality
            confidence = round(max(0.4, min(1.0, raw_conf)), 2)
            bug_type = trace.error_message.split(":", 1)[0].strip() or "RuntimeError"

            reasoning = scrub_sensitive_data(
                (
                    f"Stack frame {len(traces) - idx} crashed at line {trace.line_number} "
                    f"in function '{trace.function_name}'. {trace.error_message}"
                    + (f" (Hint correlation: {hint})" if hint else "")
                ),
                base_dir=self.repo_path,
            )
            raw_snippet = ast_slice["code_snippet"] if ast_slice else trace.code
            snippet = scrub_sensitive_data(raw_snippet, base_dir=self.repo_path)

            suspects.append(
                SuspectLocation(
                    file_path=rel_path,
                    function_name=func_name,
                    line_range=line_range,
                    confidence=confidence,
                    bug_type=bug_type,
                    reasoning=reasoning,
                    code_snippet=snippet,
                )
            )

            if not hint_clean and len(suspects) >= max_candidates:
                break

        need_ecc = len(suspects) < max_candidates or (
            bool(hint_clean) and all(_is_test_rel_path(s.file_path) for s in suspects)
        )
        if need_ecc and not (not suspects and self._is_external_missing_dependency(error_log)):
            ecc_limit = max(max_candidates * 4, 20) if hint_clean else max_candidates
            ecc_suspects = detect_ecc_suspects(
                self.repo_path,
                max_candidates=ecc_limit,
                excluded_dirs=EXCLUDED_DIR_PARTS,
            )
            for ecc_suspect in ecc_suspects:
                dedupe_key = (
                    ecc_suspect.file_path,
                    ecc_suspect.function_name,
                    ecc_suspect.line_range,
                )
                if dedupe_key in seen_keys:
                    continue
                seen_keys.add(dedupe_key)
                suspects.append(ecc_suspect)
                if not hint_clean and len(suspects) >= max_candidates:
                    break

        if hint_clean and suspects:
            raw_ids, tokens = _extract_hint_terms(hint_clean)
            scored: list[tuple[int, SuspectLocation, float]] = []
            has_non_test_hit = False
            for idx, s in enumerate(suspects):
                h_score = _score_hint_match(s, raw_ids, tokens)
                if h_score > 0:
                    boost = min(0.12, max(0.01, round(h_score * 0.08, 2)))
                    updated = s.model_copy(
                        update={"confidence": round(min(1.0, s.confidence + boost), 2)}
                    )
                    if not _is_test_rel_path(updated.file_path):
                        has_non_test_hit = True
                else:
                    updated = s
                scored.append((idx, updated, h_score))

            if has_non_test_hit:
                scored.sort(
                    key=lambda item: (
                        1 if _is_test_rel_path(item[1].file_path) else 0,
                        -item[1].confidence,
                        -item[2],
                        item[0],
                    )
                )
            suspects = [item[1] for item in scored[:max_candidates]]
        else:
            suspects = suspects[:max_candidates]

        scrubbed_traces = [
            FaultTrace(
                file_path=t.file_path,
                line_number=t.line_number,
                function_name=t.function_name,
                code=scrub_sensitive_data(t.code, base_dir=self.repo_path),
                error_message=scrub_sensitive_data(t.error_message, base_dir=self.repo_path),
            )
            for t in traces
        ]
        bug_id = f"bug_{uuid.uuid4().hex[:8]}"
        return BugSpec(
            bug_id=bug_id,
            repo_path=str(self.repo_path),
            error_log=scrub_sensitive_data(error_log, base_dir=self.repo_path),
            hint=hint,
            suspects=suspects,
            traces=scrubbed_traces,
        )
