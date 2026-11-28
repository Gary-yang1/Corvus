"""Append-only exploration graph event recorder feeding the Neo4j-style live workbench (T05)."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

from .models import ExploreEvent
from .store import BlackboardStore


def _now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


class ExploreEventRecorder:
    """Thin append-only recorder for `explore_events`, safe across worker SQLite connections."""

    def __init__(self, store: BlackboardStore, run_id: str):
        self.store = store
        self.run_id = run_id

    def _append(
        self,
        *,
        stage: str,
        event_type: str,
        agent_role: str,
        state: str | None,
        badge: str | None = None,
        task_id: str | None = None,
        attempt_no: int | None = None,
        skill_id: str | None = None,
        src_symbol: str | None = None,
        dst_symbol: str | None = None,
        detail: dict[str, Any] | None = None,
        store: BlackboardStore | None = None,
    ) -> int:
        target = store or self.store
        payload = dict(detail or {})
        with target.transaction(immediate=True):
            row = target.conn.execute(
                "SELECT COALESCE(MAX(seq), 0) FROM explore_events WHERE run_id = ?",
                (self.run_id,),
            ).fetchone()
            next_seq = int(row[0]) + 1
            return target.insert_explore_event(ExploreEvent(
                run_id=self.run_id,
                seq=next_seq,
                stage=stage,
                event_type=event_type,
                agent_role=agent_role,
                task_id=task_id,
                attempt_no=attempt_no,
                skill_id=skill_id,
                src_symbol=src_symbol,
                dst_symbol=dst_symbol,
                state=state,
                badge=badge,
                detail=payload,
                created_at=_now_iso(),
            ))

    def record_attempt_start(
        self,
        *,
        stage: str,
        agent_role: str,
        task_id: str | None = None,
        attempt_no: int = 1,
        skill_id: str | None = None,
        src_symbol: str | None = None,
        dst_symbol: str | None = None,
        badge: str = "探索中",
        detail: dict[str, Any] | None = None,
        store: BlackboardStore | None = None,
    ) -> int:
        info = {"detail": f"Attempt #{attempt_no} started", **(detail or {})}
        return self._append(
            stage=stage,
            event_type="node_born",
            agent_role=agent_role,
            state="exploring",
            badge=badge,
            task_id=task_id,
            attempt_no=attempt_no,
            skill_id=skill_id,
            src_symbol=src_symbol,
            dst_symbol=dst_symbol,
            detail=info,
            store=store,
        )

    def record_attempt_rejected(
        self,
        *,
        stage: str,
        agent_role: str,
        reason: str,
        task_id: str | None = None,
        attempt_no: int = 1,
        skill_id: str | None = None,
        src_symbol: str | None = None,
        dst_symbol: str | None = None,
        badge: str | None = None,
        detail: dict[str, Any] | None = None,
        store: BlackboardStore | None = None,
    ) -> int:
        info = {"detail": reason, "reason": reason, **(detail or {})}
        return self._append(
            stage=stage,
            event_type="attempt_rejected",
            agent_role=agent_role,
            state="retry_relocated",
            badge=badge or f"✕ #{attempt_no} 拒收",
            task_id=task_id,
            attempt_no=attempt_no,
            skill_id=skill_id,
            src_symbol=src_symbol,
            dst_symbol=dst_symbol,
            detail=info,
            store=store,
        )

    def record_attempt_verified(
        self,
        *,
        stage: str,
        agent_role: str,
        task_id: str | None = None,
        attempt_no: int = 1,
        skill_id: str | None = None,
        src_symbol: str | None = None,
        dst_symbol: str | None = None,
        retried: bool = False,
        relocated: bool = False,
        summary_id: str | None = None,
        badge: str | None = None,
        detail: dict[str, Any] | None = None,
        store: BlackboardStore | None = None,
    ) -> int:
        info = dict(detail or {})
        if summary_id:
            event_type = "summary_hit"
            state = "summary_hit"
            eff_badge = badge or f"⚡ 复用 {summary_id}"
            info.setdefault("summary_id", summary_id)
            info.setdefault("detail", f"reused summary {summary_id}")
        elif retried or relocated:
            event_type = "attempt_verified"
            state = "retry_relocated"
            eff_badge = badge or f"↻ #{attempt_no} 修正"
            info.setdefault("detail", f"Attempt #{attempt_no} verified after correction/relocation")
        else:
            event_type = "attempt_verified"
            state = "exploring"
            eff_badge = badge or "✓ 校验通过"
            info.setdefault("detail", f"Attempt #{attempt_no} verified")
        return self._append(
            stage=stage,
            event_type=event_type,
            agent_role=agent_role,
            state=state,
            badge=eff_badge,
            task_id=task_id,
            attempt_no=attempt_no,
            skill_id=skill_id,
            src_symbol=src_symbol,
            dst_symbol=dst_symbol,
            detail=info,
            store=store,
        )

    def record_pruned(
        self,
        *,
        stage: str,
        agent_role: str,
        reason: str = "",
        task_id: str | None = None,
        attempt_no: int | None = None,
        skill_id: str | None = None,
        src_symbol: str | None = None,
        dst_symbol: str | None = None,
        badge: str = "✕ 已剪枝",
        detail: dict[str, Any] | None = None,
        store: BlackboardStore | None = None,
    ) -> int:
        info = {"detail": reason or "pruned", **(detail or {})}
        return self._append(
            stage=stage,
            event_type="pruned",
            agent_role=agent_role,
            state="pruned",
            badge=badge,
            task_id=task_id,
            attempt_no=attempt_no,
            skill_id=skill_id,
            src_symbol=src_symbol,
            dst_symbol=dst_symbol,
            detail=info,
            store=store,
        )

    def record_gap_blocked(
        self,
        *,
        gap_id: str,
        need: str = "",
        stage: str = "followup",
        agent_role: str = "followup",
        task_id: str | None = None,
        attempt_no: int | None = None,
        skill_id: str | None = None,
        src_symbol: str | None = None,
        dst_symbol: str | None = None,
        badge: str = "! 缺口截断",
        detail: dict[str, Any] | None = None,
        store: BlackboardStore | None = None,
    ) -> int:
        info = {"gap_id": gap_id, "detail": need or f"blocked by gap {gap_id}", **(detail or {})}
        return self._append(
            stage=stage,
            event_type="gap_blocked",
            agent_role=agent_role,
            state="blocked_gap",
            badge=badge,
            task_id=task_id,
            attempt_no=attempt_no,
            skill_id=skill_id,
            src_symbol=src_symbol,
            dst_symbol=dst_symbol or f"gap:{gap_id}",
            detail=info,
            store=store,
        )

    def record_challenge_scan(
        self,
        *,
        verdict: str,
        counter_claim: str = "",
        task_id: str | None = None,
        attempt_no: int = 1,
        skill_id: str | None = None,
        src_symbol: str | None = None,
        dst_symbol: str | None = None,
        hyp_id: str | None = None,
        tool_call_id: str | None = None,
        badge: str | None = None,
        detail: dict[str, Any] | None = None,
        store: BlackboardStore | None = None,
    ) -> int:
        state = "pruned" if verdict == "refuted" else "challenge_scan"
        info: dict[str, Any] = {
            "verdict": verdict,
            "detail": counter_claim or f"challenge verdict: {verdict}",
            **(detail or {}),
        }
        if hyp_id:
            info["hyp_id"] = hyp_id
        if tool_call_id:
            info["tool_call_id"] = tool_call_id
        return self._append(
            stage="challenge",
            event_type="challenge_scan",
            agent_role="challenge",
            state=state,
            badge=badge or ("✕ 盲审反驳" if verdict == "refuted" else "🔍 盲审"),
            task_id=task_id,
            attempt_no=attempt_no,
            skill_id=skill_id,
            src_symbol=src_symbol,
            dst_symbol=dst_symbol,
            detail=info,
            store=store,
        )

    def record_vuln_locked(
        self,
        *,
        hyp_id: str,
        stage: str = "analyze",
        agent_role: str = "analyze",
        task_id: str | None = None,
        attempt_no: int | None = None,
        skill_id: str | None = None,
        src_symbol: str | None = None,
        dst_symbol: str | None = None,
        badge: str = "⚑ 风险锁定",
        detail: dict[str, Any] | None = None,
        store: BlackboardStore | None = None,
    ) -> int:
        info = {"hyp_id": hyp_id, "detail": f"hypothesis {hyp_id} locked", **(detail or {})}
        return self._append(
            stage=stage,
            event_type="attempt_verified",
            agent_role=agent_role,
            state="vuln_locked",
            badge=badge,
            task_id=task_id,
            attempt_no=attempt_no,
            skill_id=skill_id,
            src_symbol=src_symbol,
            dst_symbol=dst_symbol,
            detail=info,
            store=store,
        )

    def record_summary_superseded(
        self,
        *,
        summary_id: str,
        reason: str = "",
        actor: str = "human",
        skill_id: str | None = None,
        src_symbol: str | None = None,
        dst_symbol: str | None = None,
        affected_units: Iterable[str] = (),
        badge: str = "⚠ 摘要失效",
        detail: dict[str, Any] | None = None,
        store: BlackboardStore | None = None,
    ) -> int:
        affected = list(affected_units)
        info = {
            "summary_id": summary_id,
            "affected_units": affected,
            "detail": reason or f"summary {summary_id} superseded",
            **(detail or {}),
        }
        return self._append(
            stage="invalidation",
            event_type="summary_superseded",
            agent_role=actor,
            state="blocked_gap",
            badge=badge,
            skill_id=skill_id,
            src_symbol=src_symbol,
            dst_symbol=dst_symbol,
            detail=info,
            store=store,
        )
