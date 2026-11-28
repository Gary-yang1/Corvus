"""Contracts for local tool adapters and their serialized results."""

from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any, Protocol

from pydantic import BaseModel

from ..store import BlackboardStore


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


@dataclass(frozen=True)
class RunContext:
    store: BlackboardStore
    run_id: str
    src_root: Path
    run_dir: Path

    @property
    def toolcalls_dir(self) -> Path:
        return self.run_dir / "toolcalls"


@dataclass(frozen=True)
class ToolHealth:
    available: bool
    detail: str = ""


@dataclass(frozen=True)
class PrepareResult:
    files: int
    detail: str = ""


@dataclass(frozen=True)
class OperationSpec:
    name: str
    description: str
    parameters: type[BaseModel]
    read_only: bool = True
    cacheable: bool = True

    @property
    def input_schema(self) -> dict[str, Any]:
        return self.parameters.model_json_schema()


@dataclass(frozen=True)
class ToolOutput:
    text: str
    truncated: bool = False
    output_path: Path | None = None
    next_cursor: int | None = None

    @classmethod
    def from_json(cls, value: Any) -> "ToolOutput":
        return cls(text=canonical_json(value))


class ToolAdapter(Protocol):
    name: str
    version: str

    def doctor(self) -> ToolHealth: ...
    def prepare(self, run: RunContext) -> PrepareResult: ...
    def operations(self) -> list[OperationSpec]: ...
    def call(self, run: RunContext, op: str, args: dict[str, Any]) -> ToolOutput: ...


def truncate_and_persist(
    output_text: str, toolcalls_dir: Path, max_chars: int = 20_000, *, cursor: int = 0,
) -> ToolOutput:
    """Split by character offset and persist the exact UTF-8 bytes of long results."""
    if max_chars < 1 or cursor < 0 or (cursor and cursor >= len(output_text)):
        raise ValueError("invalid result page")
    if len(output_text) <= max_chars:
        return ToolOutput(text=output_text[cursor:])

    payload = output_text.encode("utf-8")
    path = toolcalls_dir / f"{sha256(payload).hexdigest()}.json"
    toolcalls_dir.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        with NamedTemporaryFile(dir=toolcalls_dir, delete=False) as staged:
            temporary = Path(staged.name)
            try:
                staged.write(payload)
                staged.close()
                temporary.replace(path)
            finally:
                temporary.unlink(missing_ok=True)
    end = cursor + max_chars
    return ToolOutput(
        text=output_text[cursor:end], truncated=True, output_path=path,
        next_cursor=end if end < len(output_text) else None,
    )
