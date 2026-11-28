"""Deterministic path/root keys and transparent hypothesis scoring (docs/data-model.md §5, §6.4)."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence

from .models import (
    ChallengeRecord,
    ChallengeVerdict,
    EvidenceKind,
    EvidenceRecord,
    HypothesisRecord,
    VerificationRecord,
)

# Base score by count of verified relevant code/config key-link evidences.
_EVIDENCE_BASE = {
    0: 0.20,
    1: 0.42,
    2: 0.58,
    3: 0.72,
}


def _skill_base_id(skill_id: str) -> str:
    """Strip optional '@version' so path/root keys remain stable across patch versions."""
    return skill_id.strip().split("@", 1)[0]


def _short_sha256(parts: list[object]) -> str:
    payload = json.dumps(parts, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:16]


def compute_path_key(
    skill_id: str,
    target_symbol: str,
    chain: Sequence[str],
    sink_symbol: str,
) -> str:
    """Stable 16-hex SHA-256 key uniquely identifying an audited path."""
    norm_chain = [s.strip() for s in chain if s and s.strip()]
    return _short_sha256([
        _skill_base_id(skill_id),
        target_symbol.strip(),
        norm_chain,
        sink_symbol.strip(),
    ])


def compute_root_key(skill_id: str, core_symbol: str, defect_kind: str) -> str:
    """Stable 16-hex SHA-256 key for grouping multi-entry hypotheses into one Finding."""
    return _short_sha256([
        _skill_base_id(skill_id),
        core_symbol.strip(),
        defect_kind.strip().lower(),
    ])


def compute_hypothesis_score(
    hyp: HypothesisRecord,
    evidences: Sequence[EvidenceRecord],
    challenge: ChallengeRecord | None = None,
    summary_disputed: bool = False,
    has_gap: bool = False,
    *,
    verification: VerificationRecord | None = None,
    historical_confirm_rate: float | None = None,
    runtime_mismatch: bool = False,
) -> float:
    """Compute deterministic review priority score in [0.0, 1.0].

    Agent self-reported `hyp.agent_confidence` is intentionally ignored.
    """
    _ = hyp  # retained in signature for callers; never read hyp.agent_confidence

    verified_cc = [
        ev for ev in evidences
        if ev.status == "verified"
        and ev.relevant
        and ev.kind in (EvidenceKind.code, EvidenceKind.config)
    ]
    verified_tools = [
        ev for ev in evidences
        if ev.status == "verified" and ev.kind == EvidenceKind.tool
    ]

    n_cc = len(verified_cc)
    if n_cc in _EVIDENCE_BASE:
        score = _EVIDENCE_BASE[n_cc]
    else:
        score = min(0.78, 0.72 + 0.03 * (n_cc - 3))

    if verified_tools:
        score = min(0.80, score + 0.04)

    # Challenge Agent cross-model blind review
    if challenge is not None:
        if challenge.verdict == ChallengeVerdict.not_found:
            score += 0.12
        elif challenge.verdict == ChallengeVerdict.refuted:
            cap = 0.12 if challenge.evidence_ids else 0.15
            factor = 0.15 if challenge.evidence_ids else 0.20
            score = min(score * factor, cap)
        # undetermined is neutral (0.0)

    # Dynamic verification (v1.x optional factor)
    if verification is not None:
        if verification.verdict == "reproduced":
            score += 0.12
        elif verification.verdict == "not_reproduced":
            score -= 0.18

    # Quality deductions
    relocated_count = sum(1 for ev in evidences if ev.status == "verified" and ev.relocated)
    if relocated_count:
        score -= min(0.10, 0.05 * relocated_count)
    if summary_disputed:
        score -= 0.08
    if runtime_mismatch:
        score -= 0.10

    # Project historical confirmation rate prior for this skill (centered at 0.5)
    if historical_confirm_rate is not None:
        clamped_rate = max(0.0, min(1.0, historical_confirm_rate))
        score += (clamped_rate - 0.5) * 0.10

    # Hard ceilings
    if has_gap:
        score = min(score, 0.55)
    if challenge is not None and challenge.verdict == ChallengeVerdict.refuted:
        score = min(score, 0.12 if challenge.evidence_ids else 0.15)

    return round(max(0.0, min(1.0, score)), 4)
