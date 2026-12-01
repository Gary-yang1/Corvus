"""Human review verdicts, the review queue, and the root-cause Finding merge (docs/review-and-report.md §1).

Verdicts live only in the append-only `reviews` table; the newest review of a hypothesis is
its current verdict. A Finding is effective while at least one hypothesis under its
`root_key` is currently confirmed. That state is derived from the reviews and never stored,
so it cannot go stale; the `findings` rows keep only what must survive: the stable id and
`first_seen_run`.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel, Field

from .models import (
    AuditRun,
    AuditUnit,
    ChallengeRecord,
    EvidenceRecord,
    FindingRecord,
    GapRecord,
    HypothesisRecord,
    ReviewRecord,
    ReviewVerdict,
    SkillSpec,
    StepAnswerRecord,
    SummaryUse,
    VerificationRecord,
)
from .skills import parse_skill_file
from .store import BlackboardStore


class ReviewConflict(Exception):
    """`expected_prev_review_id` is not the hypothesis' newest review id."""


class GapBlockedError(Exception):
    """A `confirmed` verdict was refused: the hypothesis or its unit still has an unresolved gap."""


class ReviewItem(BaseModel):
    """Everything a reviewer needs to judge one hypothesis."""

    hyp: HypothesisRecord
    unit: AuditUnit
    skill_version: str
    score: float
    target_symbol: str
    path: list[str]
    evidences: list[EvidenceRecord]
    stances: dict[str, str]
    summaries: list[str]
    steps: list[StepAnswerRecord]
    gaps: list[GapRecord]
    challenge: ChallengeRecord | None
    verification: VerificationRecord | None
    reviews: list[ReviewRecord]
    root_group: list[str] = []       # reviewable hypotheses sharing this root_key, highest score first
    finding_id: str | None = None    # set while this hypothesis is merged into an effective Finding


def symbol_label(symbol_id: str) -> str:
    """Short display name of a corvus symbol id (same format as the workbench)."""
    kind, _, rest = symbol_id.partition(":")
    if kind == "java":
        cls, _, method = rest.partition("#")
        simple = cls.rsplit(".", 1)[-1]
        return f"{simple}#{method.split('(')[0]}()" if method else simple
    if kind == "mybatis":
        return "SQL " + rest.rsplit(".", 1)[-1]
    if kind == "dep":
        parts = rest.split(":")
        return ":".join(parts[1:]) if len(parts) == 3 else rest
    if kind == "gap":
        return rest.rsplit(".", 1)[-1] + " (缺口)"
    if kind == "config":
        return rest.rsplit("/", 1)[-1]
    return rest or symbol_id


def load_skills(store: BlackboardStore, run_id: str) -> dict[str, SkillSpec]:
    """Re-parse the frozen skill snapshots of `runs.skills_lock`, verifying each content hash."""
    skills: dict[str, SkillSpec] = {}
    for skill_id, lock in store.get_run(run_id).skills_lock.items():
        spec = parse_skill_file(Path(lock["skill_path"]))
        if spec.sha256 != lock["sha256"]:
            raise ValueError(f"skill snapshot {skill_id} does not match skills_lock sha256")
        skills[skill_id] = spec
    return skills


def latest_reviews(store: BlackboardStore) -> dict[str, ReviewRecord]:
    """hyp_id -> newest review, whose verdict is the hypothesis' current one."""
    return {r.hyp_id: r for r in store.list_reviews()}


def confirmed_by_root(store: BlackboardStore) -> dict[str, list[HypothesisRecord]]:
    """Currently confirmed hypotheses grouped by `root_key`, highest score first."""
    latest = latest_reviews(store)
    by_root: dict[str, list[HypothesisRecord]] = {}
    for hyp in store.list_hypotheses():
        review = latest.get(hyp.id)
        if review is not None and review.verdict == ReviewVerdict.confirmed:
            by_root.setdefault(hyp.root_key, []).append(hyp)
    return by_root


def open_gaps(store: BlackboardStore, hyp: HypothesisRecord) -> list[GapRecord]:
    """Unresolved gaps of the hypothesis and of its unit (every `gaps` row is unresolved)."""
    gaps = {g.id: g for g in store.list_gaps(unit_id=hyp.unit_id)}
    for g in store.list_gaps(hyp_id=hyp.id):
        gaps.setdefault(g.id, g)
    return list(gaps.values())


def build_review_item(
    store: BlackboardStore, run: AuditRun, hyp: HypothesisRecord, *,
    targets: dict[str, str], uses: list[SummaryUse],
) -> ReviewItem:
    """Assemble one hypothesis with its unit, evidence, gaps, challenge and verdict history."""
    unit = store.get_unit(hyp.unit_id)
    target = targets[unit.target_id]
    links = store.list_hyp_evidence(hyp.id)
    answers = store.list_step_answers(unit.id)
    used = [s for a in answers for s in a.summary_ids]
    used += [u.summary_id for u in uses if u.unit_id == unit.id or u.hyp_id == hyp.id]
    return ReviewItem(
        hyp=hyp, unit=unit, score=hyp.score,
        skill_version=run.skills_lock[unit.skill_id]["version"],
        target_symbol=target, path=unit.prefilter.get("chain") or [target],
        evidences=store.list_evidence([l.evidence_id for l in links]),
        stances={l.evidence_id: l.stance for l in links},
        summaries=list(dict.fromkeys(used)), steps=answers,
        gaps=open_gaps(store, hyp),
        challenge=next(iter(store.list_challenges(target_id=hyp.id)), None),
        verification=next(iter(store.list_verifications(hyp_id=hyp.id)), None),
        reviews=store.list_reviews(hyp_id=hyp.id),
    )


def get_review_queue(
    store: BlackboardStore, run_id: str, include_reviewed: bool = False,
) -> list[ReviewItem]:
    """Hypotheses awaiting review, highest score first.

    Stale hypotheses and hypotheses of `verified_safe` units are never queued. With
    `include_reviewed=True` already-judged hypotheses are listed too (for re-verdict).
    """
    run = store.get_run(run_id)
    targets = {t.id: t.symbol_id for t in store.list_targets()}
    uses = store.list_summary_uses()
    units = {u.id: u for u in store.list_units()}
    reviewed = {r.hyp_id for r in store.list_reviews()}
    finding_of_root = {f.root_key: f.id for f in store.list_findings()}

    reviewable = [
        h for h in store.list_hypotheses()                     # score DESC, id
        if h.status != "stale" and units[h.unit_id].conclusion != "verified_safe"
    ]
    group_of_root: dict[str, list[str]] = {}
    for h in reviewable:
        group_of_root.setdefault(h.root_key, []).append(h.id)

    items = []
    for hyp in reviewable:
        if hyp.id in reviewed and not include_reviewed:
            continue
        item = build_review_item(store, run, hyp, targets=targets, uses=uses)
        confirmed = bool(item.reviews) and item.reviews[-1].verdict == ReviewVerdict.confirmed
        items.append(item.model_copy(update={
            "root_group": group_of_root[hyp.root_key],
            "finding_id": finding_of_root.get(hyp.root_key) if confirmed else None,
        }))
    return items


def sync_findings(store: BlackboardStore, run_id: str) -> list[FindingRecord]:
    """Merge every currently confirmed hypothesis into one Finding per `root_key`.

    Returns the effective findings. What identifies the root cause is fixed when the Finding
    is first confirmed and kept on every later sync or inherited batch row: id, severity,
    title, remediation and `first_seen_run`. So a Finding re-confirmed after a dismissal or
    in a later batch keeps its number and its name; new rows continue after the highest
    existing id. Only `impact` follows the verdicts. Rows are never deleted: a Finding leaves
    the effective list as soon as no hypothesis under its root is confirmed.
    """
    store.get_run(run_id)
    skills = load_skills(store, run_id)
    units = {u.id: u for u in store.list_units()}
    targets = {t.id: t.symbol_id for t in store.list_targets()}
    existing = {f.root_key: f for f in store.list_findings()}
    number = max((int(f.id[2:]) for f in existing.values()), default=0) + 1

    merged = []
    for root_key, hyps in confirmed_by_root(store).items():
        unit = units[hyps[0].unit_id]
        base = existing.get(root_key)
        finding = FindingRecord(
            id=base.id if base else f"F-{number:03d}",
            root_key=root_key,
            skill_id=unit.skill_id,
            severity=base.severity if base else skills[unit.skill_id].severity_default,
            title=base.title if base else hyps[0].claim,
            impact="；".join(
                f"{h.id} {symbol_label(targets[units[h.unit_id].target_id])}" for h in hyps),
            remediation=base.remediation if base else "；".join(
                f"补全缺失的控制：{c}" for c in dict.fromkeys(h.missing_control for h in hyps if h.missing_control)),
            first_seen_run=base.first_seen_run if base else run_id,
        )
        store.upsert_finding(finding)
        merged.append(finding)
        if base is None:
            number += 1
    return sorted(merged, key=lambda f: int(f.id[2:]))


def _block_reason(store: BlackboardStore, hyp: HypothesisRecord) -> str | None:
    unit = store.get_unit(hyp.unit_id)
    problems = [f"{g.id}（{g.type}）：{g.need or '未说明所需材料'}" for g in open_gaps(store, hyp)]
    if unit.status == "partial":
        problems.append(f"所属单元 {unit.id} 为 partial：{unit.reason}")
    if not problems:
        return None
    return (
        f"假设 {hyp.id} 仍缺少关键材料，拒绝确认（{'；'.join(problems)}）。"
        "请改判为 inconclusive 或 dismissed，或补齐材料后重试"
    )


def submit_review(
    store: BlackboardStore,
    run_id: str,
    hyp_id: str,
    verdict: str,
    reason: str,
    reviewer: str,
    expected_prev_review_id: int | None = None,
    severity: str | None = None,
) -> ReviewRecord:
    """Append one human verdict and keep the hypothesis status and the findings in sync.

    Hard rules:
    - optimistic lock: a non-None `expected_prev_review_id` must equal the hypothesis' newest
      review id (`0` = no review yet), otherwise `ReviewConflict`;
    - `confirmed` is refused with `GapBlockedError` while the hypothesis or its unit has an
      unresolved gap or the unit is `partial` (docs/data-model.md §4.3, §6.2).
    `severity` overrides the severity of the merged Finding (defaults to the skill's).
    """
    verdict = ReviewVerdict(verdict)
    if not reason.strip() or not reviewer.strip():
        raise ValueError("复核理由与署名不能为空")
    with store.transaction(immediate=True):
        store.get_run(run_id)
        hyp = store.get_hypothesis(hyp_id)
        history = store.list_reviews(hyp_id=hyp_id)
        prev_id = history[-1].id if history else 0
        if expected_prev_review_id is not None and expected_prev_review_id != prev_id:
            raise ReviewConflict(
                f"{hyp_id} 的最新裁决是 #{prev_id}，与期望的 #{expected_prev_review_id} 不一致，请刷新后重试"
            )
        if verdict == ReviewVerdict.confirmed:
            blocked = _block_reason(store, hyp)
            if blocked:
                raise GapBlockedError(blocked)

        store.insert_review(ReviewRecord(
            hyp_id=hyp_id, reviewer=reviewer.strip(), verdict=verdict,
            reason=reason.strip(), prev_review_id=prev_id or None,
        ))
        store.update_hypothesis(hyp_id, status=verdict)
        findings = sync_findings(store, run_id)
        if severity and verdict == ReviewVerdict.confirmed:
            finding = next(f for f in findings if f.root_key == hyp.root_key)
            store.upsert_finding(finding.model_copy(update={"severity": severity}))
        return store.list_reviews(hyp_id=hyp_id)[-1]


def batch_review_by_root(
    store: BlackboardStore, run_id: str, root_key: str, verdict: str, reason: str, reviewer: str,
) -> list[ReviewRecord]:
    """Judge every reviewable hypothesis under one root cause; all-or-nothing."""
    verdict = ReviewVerdict(verdict)
    hyps = [i.hyp for i in get_review_queue(store, run_id, include_reviewed=True)
            if i.hyp.root_key == root_key]
    if not hyps:
        raise KeyError(f"no reviewable hypothesis under root_key {root_key}")
    with store.transaction(immediate=True):
        if verdict == ReviewVerdict.confirmed:
            blocked = [b for b in (_block_reason(store, h) for h in hyps) if b]
            if blocked:
                raise GapBlockedError("整批裁决未写入：" + " ".join(blocked))
        return [submit_review(store, run_id, h.id, verdict, reason, reviewer) for h in hyps]


class GapResolutionReport(BaseModel):
    resolved_gap_ids: list[str] = Field(default_factory=list)
    updated_units: dict[str, str] = Field(default_factory=dict)
    updated_hypotheses: list[tuple[str, float, float]] = Field(default_factory=list)
    reviewer: str = ""
    reason: str = ""


def resolve_gaps(
    store: BlackboardStore,
    run_id: str,
    gap_ids: list[str] | None = None,
    *,
    unit_id: str | None = None,
    hyp_id: str | None = None,
    resolve_all: bool = False,
    reviewer: str = "cli",
    reason: str = "",
) -> GapResolutionReport:
    """Explicitly resolve/waive open gaps with an audit trail, re-deriving affected units and scores."""
    from .scoring import compute_hypothesis_score
    from .validator import derive_unit_status

    if not reason.strip() or not reviewer.strip():
        raise ValueError("消解 Gap 的理由与署名不能为空")

    store.get_run(run_id)
    open_all = store.list_gaps()
    open_by_id = {g.id: g for g in open_all}

    selected: list[GapRecord] = []
    seen: set[str] = set()

    def _add(g: GapRecord) -> None:
        if g.id not in seen:
            seen.add(g.id)
            selected.append(g)

    if gap_ids:
        missing = [gid for gid in gap_ids if gid not in open_by_id]
        if missing:
            raise KeyError(f"open gap(s) not found: {', '.join(missing)}")
        for gid in gap_ids:
            _add(open_by_id[gid])
    elif hyp_id:
        hyp = store.get_hypothesis(hyp_id)
        for g in open_gaps(store, hyp):
            _add(g)
    elif unit_id:
        for g in store.list_gaps(unit_id=unit_id):
            _add(g)
    elif resolve_all:
        for g in open_all:
            _add(g)
    else:
        raise ValueError("specify gap_ids, unit_id, hyp_id, or resolve_all=True")

    now_iso = datetime.now(UTC).isoformat()
    affected_unit_ids: set[str] = set()
    for g in selected:
        store.resolve_gap(g.id, resolved_by=reviewer.strip(), reason=reason.strip(), resolved_at=now_iso)
        if g.unit_id:
            affected_unit_ids.add(g.unit_id)
        if g.hyp_id:
            try:
                affected_unit_ids.add(store.get_hypothesis(g.hyp_id).unit_id)
            except KeyError:
                pass

    skills = load_skills(store, run_id)
    updated_units: dict[str, str] = {}
    for uid in sorted(affected_unit_ids):
        unit = store.get_unit(uid)
        spec = skills.get(unit.skill_id)
        if spec is None:
            continue
        res = derive_unit_status(store, run_id, uid, spec, persist=True)
        updated_units[uid] = f"{res.status}/{res.conclusion}"

    # Recompute scores for all hypotheses under affected units so unlocked scores rise above the 0.55 gap cap
    summaries_by_id = {s.id: s for s in store.list_summaries()}
    challenges_by_hyp: dict[str, ChallengeRecord] = {}
    for ch in store.list_challenges():
        if ch.target_type == "hypothesis":
            challenges_by_hyp[ch.target_id] = ch

    updated_hyps: list[tuple[str, float, float]] = []
    for uid in sorted(affected_unit_ids):
        uses = store.list_summary_uses(unit_id=uid)
        for hyp in store.list_hypotheses(unit_id=uid):
            links = store.list_hyp_evidence(hyp.id)
            evs = [e for e in store.list_evidence([lnk.evidence_id for lnk in links]) if e.status == "verified"]
            used_sum_ids = {u.summary_id for u in uses if u.hyp_id in (None, hyp.id)}
            summary_disputed = any(
                summaries_by_id[sid].status in ("disputed", "superseded")
                for sid in used_sum_ids
                if sid in summaries_by_id
            )
            has_gap = bool(open_gaps(store, hyp))
            new_score = compute_hypothesis_score(
                hyp,
                evs,
                challenge=challenges_by_hyp.get(hyp.id),
                summary_disputed=summary_disputed,
                has_gap=has_gap,
            )
            old_score = hyp.score
            if new_score != old_score:
                store.update_hypothesis(hyp.id, score=new_score)
            updated_hyps.append((hyp.id, old_score, new_score))

    return GapResolutionReport(
        resolved_gap_ids=[g.id for g in selected],
        updated_units=updated_units,
        updated_hypotheses=updated_hyps,
        reviewer=reviewer.strip(),
        reason=reason.strip(),
    )
