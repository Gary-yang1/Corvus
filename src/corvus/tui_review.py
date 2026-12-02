"""Keyboard-driven terminal review loop (docs/review-and-report.md §1.2), rendered with rich only.

Keys: [c] confirm  [d] dismiss  [i] inconclusive  [s] summaries  [!] summary is wrong (cascade
invalidation after showing the impact)  [k] SKILL.md  [n] next  [q] quit.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Callable

from rich.console import Console
from rich.markdown import Markdown
from rich.markup import escape
from rich.panel import Panel
from rich.rule import Rule
from rich.syntax import Syntax

from .review import GapBlockedError, ReviewConflict, ReviewItem, build_review_item, get_review_queue, load_skills, \
    submit_review, symbol_label
from .store import BlackboardStore
from .summaries import invalidate_summary
from .validator import resolve_evidence_file

KEYS_HELP = "[c]确认 [d]排除 [i]证据不足 [s]查看摘要 [!]标记摘要有误 [k]查看SKILL.md [n]下一条 [q]退出"
CHALLENGE_TEXT = {"refuted": "已找到反证", "not_found": "未找到反证", "undetermined": "无法判定"}
LEXER = {".java": "java", ".xml": "xml", ".yml": "yaml", ".yaml": "yaml", ".properties": "properties"}


def _lexer(path: str | None) -> str:
    return LEXER.get(Path(path or "").suffix, "text")


def _snippet(
    src_root: Path,
    path: str | None,
    start: int | None,
    end: int | None,
    quote: str,
    *,
    run_dir: Path | None = None,
) -> tuple[str, int]:
    """Evidence lines re-read from the read-only snapshot or decompiled root (falls back to recorded quote)."""
    if path and start and end:
        try:
            _, file_path = resolve_evidence_file(
                src_root,
                path,
                run_dir=run_dir,
                require_registered_decompiled=False,
            )
            if file_path.is_file():
                lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()[start - 1:end]
                return "\n".join(lines), start
        except (PermissionError, ValueError, OSError):
            pass
    return quote, start or 1


def render_item(
    console: Console,
    store: BlackboardStore,
    item: ReviewItem,
    src_root: Path,
    *,
    run_dir: Path | None = None,
) -> None:
    eff_run_dir = run_dir or (store.db_path.parent if getattr(store, "db_path", None) else None)
    hyp, unit = item.hyp, item.unit
    challenge = (f"挑战({item.challenge.model or 'agent'}): {CHALLENGE_TEXT.get(item.challenge.verdict, item.challenge.verdict)}"
                 if item.challenge else "挑战: 未执行")
    latest = item.reviews[-1].verdict if item.reviews else "未复核"
    console.print(Rule())
    console.print(f"[bold]{hyp.id}[/bold]  {unit.skill_id}@{item.skill_version}  "
                  + escape(f"[得分 {item.score:.2f} · {challenge} · 状态 {hyp.status} · 最新裁决 {latest}]"))
    group = f"影响 {len(item.root_group)} 个假设（同根因）" if len(item.root_group) > 1 else "独立根因"
    console.print(f"       {group}" + (f" · 已归入 {item.finding_id}" if item.finding_id else "")
                  + f" · 单元 {unit.id} ({unit.unit_mode}, {unit.status}/{unit.conclusion or '-'})")
    console.print(escape(f"路径  {' → '.join(symbol_label(s) for s in item.path)}"))
    console.print(escape(f"陈述  {hyp.claim}"))
    if hyp.missing_control:
        console.print(escape(f"缺失控制  {hyp.missing_control}"))
    console.print(Rule())
    for ev in item.evidences:
        stance = item.stances.get(ev.id, "context")
        where = f"{ev.path}:{ev.start_line}-{ev.end_line}" if ev.path else f"tool_call {ev.tool_call_id}"
        code, first = _snippet(src_root, ev.path, ev.start_line, ev.end_line, ev.quote, run_dir=eff_run_dir)
        title = escape(f"[{stance} {ev.id}] {where} · {ev.kind}" + (" · 已重定位" if ev.relocated else ""))
        console.print(Panel(Syntax(code, _lexer(ev.path), line_numbers=True, start_line=first, word_wrap=True),
                            title=title, title_align="left"))
    summaries = {s.id: s for s in store.list_summaries()}
    for sid in item.summaries:
        s = summaries.get(sid)
        if s is not None:
            uses = len(store.list_summary_uses(summary_id=sid))
            console.print(escape(f"[摘要 {sid}] {symbol_label(s.symbol_id)}  {s.status}  (被 {uses} 处复用)"))
    if item.challenge:
        searched = ", ".join(item.challenge.searched_tool_calls) or "-"
        console.print(escape(f"[挑战 {item.challenge.id}] {item.challenge.counter_claim} · 检索: {searched}"))
    for gap in item.gaps:
        console.print(escape(f"[缺口 {gap.id}] {gap.type}: {gap.need}（存在缺口时不能确认）"), style="yellow")
    for rev in item.reviews:
        console.print(escape(f"[裁决 r{rev.id:04d}] {rev.verdict} · {rev.reviewer} · {rev.reason}"))
    console.print(Rule())


def _current_item(store: BlackboardStore, run_id: str, hyp_id: str) -> ReviewItem:
    run = store.get_run(run_id)
    targets = {t.id: t.symbol_id for t in store.list_targets()}
    return build_review_item(store, run, store.get_hypothesis(hyp_id), targets=targets,
                             uses=store.list_summary_uses())


def read_key(console: Console) -> str:
    """One key press on a TTY; a line of input otherwise (pipes, tests)."""
    if sys.stdin.isatty():
        import termios
        import tty
        fd = sys.stdin.fileno()
        old = termios.tcgetattr(fd)
        try:
            tty.setcbreak(fd)
            key = sys.stdin.read(1)
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, old)
        console.print(key)
        return key
    return (console.input("> ") or "").strip()[:1]


def review_loop(console: Console, store: BlackboardStore, run_id: str, src_root: Path, *, reviewer: str,
                confirm_over: int = 20, start: str | None = None,
                run_dir: Path | None = None,
                key_reader: Callable[[Console], str] = read_key,
                ask: Callable[[str], str] | None = None) -> dict[str, int]:
    """Walk the review queue (highest score first). Returns verdict counts."""
    ask = ask or (lambda prompt: console.input(escape(prompt)).strip())
    queue = [i.hyp.id for i in get_review_queue(store, run_id)]
    if start:
        queue = [start] + [h for h in queue if h != start]
    counts = {"confirmed": 0, "dismissed": 0, "inconclusive": 0, "invalidated": 0}
    if not queue:
        console.print("复核队列为空。")
        return counts
    idx = 0
    while idx < len(queue):
        item = _current_item(store, run_id, queue[idx])
        console.print(f"[dim]({idx + 1}/{len(queue)})[/dim]")
        render_item(console, store, item, src_root, run_dir=run_dir)
        console.print(escape(KEYS_HELP))
        key = key_reader(console).lower()
        if key == "q":
            break
        if key == "n" or key == "":
            idx += 1
        elif key in ("c", "d", "i"):
            verdict = {"c": "confirmed", "d": "dismissed", "i": "inconclusive"}[key]
            text = ask("缺少什么证据: " if key == "i" else "理由: ")
            if not text:
                console.print("[red]理由不能为空（裁决只追加）[/red]")
                continue
            prev = item.reviews[-1].id if item.reviews else 0
            try:
                rec = submit_review(store, run_id, item.hyp.id, verdict,
                                    f"need: {text}" if key == "i" else text, reviewer, expected_prev_review_id=prev)
            except GapBlockedError as exc:
                console.print(f"[red]✗ 不能确认：{exc}[/red]")
                continue
            except ReviewConflict as exc:
                console.print(f"[red]✗ 裁决冲突（已被他人更新）：{exc}[/red]")
                continue
            counts[verdict] += 1
            console.print(f"[green]✓ {item.hyp.id} → {verdict} (r{rec.id:04d})[/green]")
            idx += 1
        elif key == "s":
            _show_summaries(console, store, item)
        elif key == "!":
            if _flag_summary(console, store, run_id, item, reviewer, confirm_over, ask):
                counts["invalidated"] += 1
                idx += 1                          # the hypothesis is stale now
        elif key == "k":
            skill = load_skills(store, run_id)[item.unit.skill_id]
            console.print(Panel(Markdown(skill.raw_markdown), title=f"{skill.id}@{skill.version} SKILL.md"))
        else:
            console.print(escape(f"未知按键 {key!r}。{KEYS_HELP}"))
    return counts


def _show_summaries(console: Console, store: BlackboardStore, item: ReviewItem) -> None:
    summaries = {s.id: s for s in store.list_summaries()}
    if not item.summaries:
        console.print("该假设没有引用方法摘要。")
    for sid in item.summaries:
        s = summaries[sid]
        console.print(Panel(f"facts: {s.facts}\ntaint_flows: {s.taint_flows}\nevidence: {', '.join(s.evidence_ids)}",
                            title=f"{sid} · {symbol_label(s.symbol_id)} · {s.status}", title_align="left"))


def _flag_summary(console: Console, store: BlackboardStore, run_id: str, item: ReviewItem, reviewer: str,
                  confirm_over: int, ask: Callable[[str], str]) -> bool:
    status = {s.id: s.status for s in store.list_summaries()}
    valid = [sid for sid in item.summaries if status.get(sid) == "valid"]
    if not valid:
        console.print("该假设没有可标记的有效摘要。")
        return False
    sid = valid[0] if len(valid) == 1 else ask(f"标记哪条摘要 ({', '.join(valid)}): ")
    if sid not in valid:
        console.print(f"[red]未知摘要 {sid}[/red]")
        return False
    reason = ask("摘要哪里有误: ")
    if not reason:
        console.print("[red]理由不能为空[/red]")
        return False
    preview = invalidate_summary(store, run_id, sid, reason, reviewer, force=False, confirm_over=0)
    if not preview.needs_confirm and preview.executed:
        console.print(f"[green]✓ {sid} 已失效（无受影响单元）[/green]")
        return True
    note = " · 超过人工确认阈值" if len(preview.affected_units) > confirm_over else ""
    answer = ask(f"将使 {len(preview.affected_units)} 个单元、{len(preview.affected_hypotheses)} 条假设失效并重新分析"
                 f"{note}，确认? [y/N] ")
    if answer.lower() != "y":
        console.print("已取消。")
        return False
    rep = invalidate_summary(store, run_id, sid, reason, reviewer, force=True)
    console.print(f"[green]✓ {sid} 已失效：{len(rep.affected_units)} 个单元重新入队，"
                  f"{len(rep.affected_hypotheses)} 条假设置为 stale[/green]")
    return True
