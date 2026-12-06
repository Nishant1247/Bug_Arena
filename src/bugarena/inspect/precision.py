"""Precision QA Auditor contracts: THINK/REASON/CALC packets, dedupe, isolated verifier & quality gate."""

from __future__ import annotations

from bugarena.inspect.precision_brain import PrecisionBrain
from bugarena.inspect.precision_gate import (
    LearnedRulesStore,
    PrecisionQualityGate,
    PrecisionVerifier,
)
from bugarena.inspect.precision_models import (
    CALIBRATION_CHECKS,
    KNOWN_FALSE_POSITIVE_CLASSES,
    PRECISION_QA_AGENT_NAMES,
    SEED_ROUTES,
    VIEWPORTS,
    PrecisionProfile,
    SeverityImpactScorer,
    SubagentPacket,
    contrast_ratio,
    dedupe_by_root_cause_key,
    matches_known_false_positive,
)
from bugarena.inspect.precision_run import PrecisionRun

__all__ = [
    "CALIBRATION_CHECKS",
    "KNOWN_FALSE_POSITIVE_CLASSES",
    "PRECISION_QA_AGENT_NAMES",
    "SEED_ROUTES",
    "VIEWPORTS",
    "LearnedRulesStore",
    "PrecisionBrain",
    "PrecisionProfile",
    "PrecisionQualityGate",
    "PrecisionRun",
    "PrecisionVerifier",
    "SeverityImpactScorer",
    "SubagentPacket",
    "contrast_ratio",
    "dedupe_by_root_cause_key",
    "matches_known_false_positive",
]
