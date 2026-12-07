"""Specialist detector registry mapping every NEW handbook item to its executable check."""

from __future__ import annotations

import importlib
from collections.abc import Callable

from bugarena.audit.handbook_taxonomy import HANDBOOK_CAPABILITY_CATALOG
from bugarena.audit.specialists.common import SpecialistContext, SpecialistFn, SpecialistResult


def _resolve_callable(module_ref: str) -> SpecialistFn:
    mod_path, fn_name = module_ref.split(":", 1)
    dotted = mod_path.removeprefix("src/").removesuffix(".py").replace("/", ".")
    mod = importlib.import_module(dotted)
    fn: Callable[[SpecialistContext], SpecialistResult] = getattr(mod, fn_name)
    return fn


def build_specialist_registry() -> dict[str, SpecialistFn]:
    """Return a dict mapping every NEW handbook test_id to its specialist callable."""
    registry: dict[str, SpecialistFn] = {}
    for mod in HANDBOOK_CAPABILITY_CATALOG:
        if mod.coverage_status == "NEW":
            fn = _resolve_callable(mod.module_ref)

            def _bound(ctx: SpecialistContext, _fn: SpecialistFn = fn, _mod=mod) -> SpecialistResult:
                res = _fn(ctx)
                if res.module.test_id != _mod.test_id:
                    updated_mod = _mod.model_copy(update={"evidence": res.module.evidence, "confidence": res.module.confidence})
                    return SpecialistResult(
                        module=updated_mod,
                        vulnerable=res.vulnerable,
                        severity=res.severity,
                        summary=res.summary,
                        evidence=res.evidence,
                        confidence=res.confidence,
                        asset=res.asset,
                    )
                return res

            registry[mod.test_id] = _bound
    return registry


SPECIALIST_REGISTRY: dict[str, SpecialistFn] = build_specialist_registry()


def run_specialist_suite(
    ctx: SpecialistContext,
    *,
    test_ids: tuple[str, ...] | None = None,
) -> list[SpecialistResult]:
    """Run all (or selected) specialist checks under AccessPolicy scope enforcement."""
    ctx.assert_scope("read_network", ctx.target_url)
    results: list[SpecialistResult] = []
    for tid, fn in SPECIALIST_REGISTRY.items():
        if test_ids is not None and tid not in test_ids:
            continue
        results.append(fn(ctx))
    return results


__all__ = [
    "SPECIALIST_REGISTRY",
    "SpecialistContext",
    "SpecialistResult",
    "build_specialist_registry",
    "run_specialist_suite",
]
