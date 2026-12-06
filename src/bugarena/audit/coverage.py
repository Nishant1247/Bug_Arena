"""Per-module and per-area audit coverage tracking."""

from __future__ import annotations

from pathlib import Path

from pydantic import BaseModel, ConfigDict

from bugarena.core.atomic_io import atomic_write_json


class ModuleCoverage(BaseModel):
    """Coverage telemetry for a single repository file or logical area."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    area: str
    files: tuple[str, ...] = ()
    static_read: bool = False
    dynamic_probe: bool = False
    test_exists: bool = False
    findings_ids: tuple[str, ...] = ()
    agents_assigned: tuple[str, ...] = ()


class CoverageMatrix(BaseModel):
    """Immutable coverage snapshot across all discovered repository areas."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    repo_path: str
    areas: tuple[ModuleCoverage, ...] = ()

    @property
    def coverage_pct(self) -> float:
        """Compute percentage of areas inspected statically and dynamically (or tested)."""
        if not self.areas:
            return 0.0
        covered = sum(
            1
            for a in self.areas
            if a.static_read and (a.dynamic_probe or a.test_exists)
        )
        return round((covered / len(self.areas)) * 100.0, 2)

    @property
    def fully_examined_pct(self) -> float:
        """Percentage of areas with static_read == True."""
        if not self.areas:
            return 0.0
        return round((sum(1 for a in self.areas if a.static_read) / len(self.areas)) * 100.0, 2)


AREA_PREFIX_RULES: tuple[tuple[str, str], ...] = (
    ("src/bugarena/models/", "models"),
    ("src/bugarena/discovery/", "discovery"),
    ("src/bugarena/synthesizer/", "synthesizer"),
    ("src/bugarena/sandbox/", "sandbox"),
    ("src/bugarena/tournament/providers/", "providers"),
    ("src/bugarena/tournament/personas/", "personas"),
    ("src/bugarena/tournament/", "tournament"),
    ("src/bugarena/evaluation/", "evaluation"),
    ("src/bugarena/reporting/", "reporting"),
    ("src/bugarena/agents/", "agents"),
    ("src/bugarena/audit/", "audit"),
    ("src/bugarena/watch/", "watch"),
    ("src/bugarena/server.py", "server"),
    ("src/bugarena/config.py", "config"),
    ("src/bugarena/__init__.py", "packaging"),
    ("scripts/", "scripts"),
    (".githooks/", "scripts"),
    ("tests/", "tests"),
    ("pyproject.toml", "packaging"),
    ("LICENSE", "packaging"),
    (".gitignore", "packaging"),
    (".env.example", "packaging"),
    ("README.md", "docs"),
    ("CONTRIBUTING.md", "docs"),
    ("docs/", "docs"),
    ("PROJECT_REPORT.md", "docs"),
    ("AGENTS.md", "docs"),
    (".agents/", "docs"),
)


def classify_area(rel_path: str) -> str:
    """Map a relative repository file path to a logical audit area."""
    norm = rel_path.replace("\\", "/").removeprefix("./")
    for prefix, area in AREA_PREFIX_RULES:
        if prefix.endswith("/") and norm.startswith(prefix):
            return area
        if norm == prefix:
            return area
    if norm.startswith("src/"):
        parts = norm.split("/")
        if len(parts) > 3 and parts[1] == "bugarena":
            return parts[2]
        return parts[1] if len(parts) > 2 else "src_root"
    return "other"


def build_coverage_matrix(
    repo_path: Path | str,
    tracked_files: list[str] | tuple[str, ...],
    findings: tuple = (),
) -> CoverageMatrix:
    """Build initial coverage matrix from repository file list and existing findings."""
    repo = Path(repo_path).resolve()
    area_files: dict[str, list[str]] = {}
    test_files_lower: list[str] = []
    test_file_paths: list[Path] = []

    for f in tracked_files:
        norm = f.replace("\\", "/")
        if (
            norm.startswith((".bugarena/", ".venv/", ".git/"))
            or "/__pycache__/" in norm
        ):
            continue
        if norm.startswith("tests/") and norm.endswith(".py"):
            test_files_lower.append(norm.lower())
            tp = repo / norm
            if tp.is_file():
                test_file_paths.append(tp)
        area = classify_area(norm)
        area_files.setdefault(area, []).append(norm)

    area_findings: dict[str, list[str]] = {}
    area_dynamic: set[str] = set()
    for finding in findings:
        f_area = classify_area(finding.location.file)
        area_findings.setdefault(f_area, []).append(finding.id)
        if getattr(finding, "evidence_type", "") == "DYNAMIC":
            area_dynamic.add(f_area)

    area_names = sorted(area_files)
    area_entries: dict[str, ModuleCoverage] = {}
    unresolved: dict[str, tuple[str, ...]] = {}

    for area_name in area_names:
        files_sorted = tuple(sorted(area_files[area_name]))
        has_test = (
            area_name == "tests"
            or any(
                area_name in tf or any(Path(src_f).stem in tf for src_f in files_sorted)
                for tf in test_files_lower
            )
        )
        if not has_test and test_file_paths:
            module_tokens = [
                *(
                    src_f.removeprefix("src/").removesuffix(".py").replace("/", ".").lower()
                    for src_f in files_sorted
                    if src_f.endswith(".py")
                ),
                *(
                    [f"bugarena.{area_name.lower()}"]
                    if any(f.startswith("src/bugarena/") for f in files_sorted)
                    else []
                ),
            ]
            file_tokens = [
                Path(src_f).name.lower()
                for src_f in files_sorted
                if src_f.endswith((".md", ".toml", ".example")) or Path(src_f).name.startswith(".")
            ]
            tokens = (*module_tokens, *file_tokens)
            if tokens:
                unresolved[area_name] = tokens

        area_entries[area_name] = ModuleCoverage(
            area=area_name,
            files=files_sorted,
            static_read=False,
            dynamic_probe=area_name in area_dynamic,
            test_exists=has_test,
            findings_ids=tuple(sorted(set(area_findings.get(area_name, ())))),
        )

    if unresolved and test_file_paths:
        for tp in test_file_paths:
            if not unresolved:
                break
            body = tp.read_text(encoding="utf-8", errors="ignore").lower()
            matched_areas = [
                area_name
                for area_name, tokens in unresolved.items()
                if any(tok in body for tok in tokens)
            ]
            for area_name in matched_areas:
                area_entries[area_name] = area_entries[area_name].model_copy(
                    update={"test_exists": True}
                )
                del unresolved[area_name]

    areas = [area_entries[area_name] for area_name in area_names]
    return CoverageMatrix(repo_path=str(repo), areas=tuple(areas))


def mark_area_coverage(
    matrix: CoverageMatrix,
    area: str,
    *,
    static_read: bool | None = None,
    dynamic_probe: bool | None = None,
    agent_name: str | None = None,
    finding_id: str | None = None,
) -> CoverageMatrix:
    """Return updated CoverageMatrix with new area telemetry."""
    updated: list[ModuleCoverage] = []
    found = False
    for entry in matrix.areas:
        if entry.area == area:
            found = True
            agents = (
                tuple(sorted(set(entry.agents_assigned) | {agent_name}))
                if agent_name
                else entry.agents_assigned
            )
            fids = (
                tuple(sorted(set(entry.findings_ids) | {finding_id}))
                if finding_id
                else entry.findings_ids
            )
            entry = ModuleCoverage(
                area=entry.area,
                files=entry.files,
                static_read=entry.static_read if static_read is None else static_read,
                dynamic_probe=entry.dynamic_probe if dynamic_probe is None else dynamic_probe,
                test_exists=entry.test_exists,
                findings_ids=fids,
                agents_assigned=agents,
            )
        updated.append(entry)

    if not found:
        updated.append(
            ModuleCoverage(
                area=area,
                files=(),
                static_read=bool(static_read),
                dynamic_probe=bool(dynamic_probe),
                test_exists=False,
                findings_ids=(finding_id,) if finding_id else (),
                agents_assigned=(agent_name,) if agent_name else (),
            )
        )
    return CoverageMatrix(repo_path=matrix.repo_path, areas=tuple(updated))


def save_coverage_matrix(matrix: CoverageMatrix, path: Path | str = ".bugarena/coverage.json") -> Path:
    """Atomically write coverage matrix JSON."""
    return atomic_write_json(path, matrix.model_dump(), indent=2, prefix=".cov_")
