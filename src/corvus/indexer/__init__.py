"""Read-only source analysis and SQLite-backed index queries."""

from dataclasses import dataclass, field
from typing import Any

from pydantic import ConfigDict, Field

from ..models import EdgeRecord, SymbolRecord, TargetSymbol


class IndexedSymbol(SymbolRecord):
    annotations: list[str] = Field(default_factory=list)
    details: dict[str, Any] = Field(default_factory=dict)


class MapperStatement(SymbolRecord):
    namespace: str
    statement_id: str
    operation: str
    raw_sql: str
    sql: str
    tables: list[str]
    where_columns: list[str]
    dynamic_parameters: list[str]
    bound_parameters: list[str]
    dynamic_lines: list[int]


class SinkSite(TargetSymbol):
    model_config = ConfigDict(use_enum_values=True, extra="allow")
    caller_symbol: str = ""
    context_symbol: str | None = None
    origin_id: str | None = None
    path: str | None = None
    line: int | None = None
    end_line: int | None = None
    all_args_constant: bool = False
    skill_id: str | None = None
    weak_match: bool = False
    reason: str = ""


@dataclass(frozen=True)
class IndexSummary:
    run_id: str
    files: int
    symbols: int
    edges: int
    targets: int
    unresolved_edges: int


@dataclass
class _Index:
    symbols: dict[str, SymbolRecord] = field(default_factory=dict)
    edges: dict[tuple[str, str, str], EdgeRecord] = field(default_factory=dict)
    targets: dict[str, TargetSymbol] = field(default_factory=dict)
    details: dict[str, dict[str, Any]] = field(default_factory=dict)

    def add_symbol(self, symbol: SymbolRecord, **details: Any) -> None:
        self.symbols[symbol.id] = symbol
        if details:
            self.details[symbol.id] = details

    def add_edge(self, src: str, dst: str, kind: str, *, resolved: bool = True) -> None:
        key = (src, dst, kind)
        previous = self.edges.get(key)
        self.edges[key] = EdgeRecord(
            src=src, dst=dst, kind=kind, resolved=resolved and (previous is None or previous.resolved),
        )

    def add_target(
        self, symbol_id: str, kind: str, category: str, pattern: str, *,
        site_key: str = "", source: str = "index", **details: Any,
    ) -> str:
        target_id = f"{kind}:{symbol_id}@{site_key or category}"
        self.targets[target_id] = TargetSymbol(
            id=target_id, symbol_id=symbol_id, target_kind=kind,
            protocol_or_category=category, path_or_pattern=pattern, source=source,
        )
        if details:
            self.details[target_id] = details
        return target_id
