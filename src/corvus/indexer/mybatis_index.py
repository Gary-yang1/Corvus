"""MyBatis statements, expandable SQL fragments and table links."""

from dataclasses import dataclass, field
from pathlib import Path
import re
from xml.parsers import expat

from lxml import etree

from . import _Index
from .java_index import JavaIndex, _annotations, _text, annotation_values, java_string
from ..models import SymbolRecord, mybatis_symbol_id, table_symbol_id


_OPERATIONS = {"select", "insert", "update", "delete"}
_STATEMENT_TAGS = _OPERATIONS | {"sql"}
_TAG = re.compile(rb"""<(?:[^>"']|"[^"]*"|'[^']*')*>""")
_PARAMETER = re.compile(r"([$#])\{([^}]+)\}")
# Backticks and brackets are SQL identifier delimiters, along with double quotes.
_IDENTIFIER = r'(?:[A-Za-z_][\w$]*|"[^"]+"|\x60[^\x60]+\x60|\[[^\]]+\])'
_QUALIFIED = rf"{_IDENTIFIER}(?:\s*\.\s*{_IDENTIFIER})*"
_TABLE = re.compile(rf"\b(FROM|JOIN|INTO|UPDATE)\s+({_QUALIFIED})", re.I)
_WHERE = re.compile(
    r"\bWHERE\b(.*?)(?=\b(?:GROUP\s+BY|ORDER\s+BY|HAVING|LIMIT|OFFSET|UNION|RETURNING)\b|;|$)", re.I | re.S,
)
_COLUMN = re.compile(rf"(?<![\w$])({_QUALIFIED})(?![\w$])")
_SQL_WORDS = set(
    "all and any as between case else end exists false in is like not null or then true when where "
    "select from join on inner outer left right cross having union distinct escape regexp ilike".split()
)


def xml_parser() -> etree.XMLParser:
    return etree.XMLParser(resolve_entities=False, load_dtd=False, no_network=True)


@dataclass
class _Text:
    text: str
    path: str
    line: int


@dataclass
class _Span:
    start_line: int
    body_start: int
    self_closing: bool
    body_end: int = 0
    end_line: int = 0
    parts: list["_Span | _Text"] = field(default_factory=list)
    element: etree._Element | None = None

    @property
    def tag(self) -> str:
        return etree.QName(self.element).localname


def _xml_spans(payload: bytes, element: etree._Element, path: str, source_lines: list[int] | None = None) -> _Span:
    """Attach exact byte/line ranges and text locations to lxml elements."""
    parser = expat.ParserCreate()
    stack: list[_Span] = []
    spans: list[_Span] = []

    def source_line() -> int:
        line = parser.CurrentLineNumber
        return source_lines[line - 1] if source_lines is not None else line

    def start(name: str, attributes: dict) -> None:
        tag = _TAG.match(payload, parser.CurrentByteIndex)
        span = _Span(source_line(), tag.end(), tag[0].endswith(b"/>"))
        if stack:
            stack[-1].parts.append(span)
        stack.append(span)
        spans.append(span)

    def end(name: str) -> None:
        span = stack.pop()
        span.body_end = span.body_start if span.self_closing else parser.CurrentByteIndex
        span.end_line = source_line()

    def characters(text: str) -> None:
        if stack:
            line = source_line()
            parts = stack[-1].parts
            if parts and isinstance(parts[-1], _Text) and parts[-1].line == line:
                parts[-1].text += text
            else:
                parts.append(_Text(text, path, line))

    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = characters
    parser.DefaultHandler = lambda _: None
    parser.ExternalEntityRefHandler = lambda *_: 1
    parser.Parse(payload, True)
    for node, span in zip(element.iter("*"), spans, strict=True):
        span.element = node
    return spans[0]


def _substitute(text: str, properties: dict[str, str]) -> str:
    return _PARAMETER.sub(lambda m: properties.get(m[2], m[0]) if m[1] == "$" else m[0], text)


def _render(
    span: _Span, namespace: str, fragments: dict[str, _Span], properties: dict[str, str],
    chain: frozenset[str] = frozenset(),
) -> list[_Text]:
    result: list[_Text] = []
    for part in span.parts:
        if isinstance(part, _Text):
            result.append(_Text(_substitute(part.text, properties), part.path, part.line))
            continue
        if part.tag == "include":
            ref = _substitute(part.element.get("refid", ""), properties)
            if not ref:
                continue
            ref = ref if "." in ref else f"{namespace}.{ref}"
            if ref in fragments and ref not in chain:
                values = {
                    child.get("name"): _substitute(child.get("value", ""), properties)
                    for child in part.element if isinstance(child.tag, str) and etree.QName(child).localname == "property"
                }
                result.extend(_render(
                    fragments[ref], ref.rsplit(".", 1)[0], fragments, properties | values, chain | {ref},
                ))
        else:
            rendered = _render(part, namespace, fragments, properties, chain)
            prefix = {"where": "WHERE", "set": "SET"}.get(part.tag, "")
            if part.tag == "trim":
                prefix = part.element.get("prefix", "")
            if prefix and rendered:
                result.append(_Text(f" {prefix} ", rendered[0].path, part.start_line))
            result.extend(rendered)
    return result


def _identifier(name: str) -> str:
    return ".".join(part.strip('\x60"[] ') for part in re.split(r"\s*\.\s*", name))


def _sql_facts(sql: str) -> tuple[list[tuple[str, str]], list[str]]:
    cleaned = re.sub(r"--[^\n]*|/\*.*?\*/|'(?:''|[^'])*'|[$#]\{[^}]*\}", " ", sql, flags=re.S)
    tables = [(match[1].upper(), _identifier(match[2])) for match in _TABLE.finditer(cleaned)]
    columns = set()
    for where in _WHERE.finditer(cleaned):
        for token in _COLUMN.finditer(where[1]):
            column = _identifier(token[1]).rsplit(".", 1)[-1]
            if column.lower() not in _SQL_WORDS and not where[1][token.end():].lstrip().startswith("("):
                columns.add(column)
    return tables, sorted(columns)


def _add_statement(
    index: _Index, namespace: str, stmt_id: str, operation: str, path: str, start: int, end: int,
    raw_sql: str, parts: list[_Text], methods: list[str],
) -> None:
    symbol = mybatis_symbol_id(namespace, stmt_id)
    sql = "".join(part.text for part in parts).strip()
    table_refs, columns = _sql_facts(sql)
    dynamic = sorted({match[2].strip() for match in _PARAMETER.finditer(sql) if match[1] == "$"})
    parameters = sorted({match[2].strip() for match in _PARAMETER.finditer(sql) if match[1] == "#"})
    locations = sorted({
        (part.path, part.line) for part in parts if any(match[1] == "$" for match in _PARAMETER.finditer(part.text))
    })
    index.add_symbol(
        SymbolRecord(id=symbol, kind="sql", path=path, start_line=start, end_line=end, signature=f"{namespace}.{stmt_id}"),
        namespace=namespace, statement_id=stmt_id, operation=operation, raw_sql=raw_sql, sql=sql,
        tables=sorted({table for _, table in table_refs}), where_columns=columns,
        dynamic_parameters=dynamic, bound_parameters=parameters,
        dynamic_lines=sorted({line for _, line in locations}),
    )
    for method in methods:
        index.add_edge(method, symbol, "mapper")
    for i, (keyword, table) in enumerate(table_refs):
        target = table_symbol_id(table)
        index.add_symbol(SymbolRecord(id=target, kind="table", signature=table))
        writes = keyword in {"INTO", "UPDATE"} or operation == "delete" and i == 0 and keyword == "FROM"
        index.add_edge(symbol, target, "writes_table" if writes else "reads_table")
    for source, line in locations:
        index.add_target(
            symbol, "sink", "sqli_dynamic_concat", "sqli_dynamic_concat", site_key=f"{source}:{line}",
            caller_symbol=symbol, path=source, line=line, end_line=line, all_args_constant=False,
        )


def index_mybatis(
    index: _Index,
    java: JavaIndex,
    root: Path,
    paths: list[Path],
    *,
    rel_paths: dict[Path, str] | None = None,
) -> set[Path]:
    fragments: dict[str, _Span] = {}
    documents: dict[Path, tuple[bytes, str, str, list[_Span]]] = {}
    for path in paths:
        relative = rel_paths[path] if (rel_paths and path in rel_paths) else path.relative_to(root).as_posix()
        payload = path.read_bytes()
        try:
            document = etree.fromstring(payload, parser=xml_parser())
        except etree.XMLSyntaxError as error:
            if path.name.endswith("Mapper.xml") and not relative.startswith("decompiled/"):
                raise ValueError(f"{path}: invalid MyBatis XML") from error
            continue
        if etree.QName(document).localname != "mapper" or not document.get("namespace"):
            continue
        namespace = document.get("namespace")
        encoding = document.getroottree().docinfo.encoding
        if encoding.lower() not in {"utf-8", "ascii", "us-ascii"}:
            xml = payload.decode(encoding).removeprefix("\ufeff")
            xml = re.sub(r"""(<\?xml[^?]*?\bencoding\s*=\s*)(['"])[^'"]+\2""", r"\1\2UTF-8\2", xml, count=1)
            payload = xml.encode("utf-8")
        xml_root = _xml_spans(payload, document, relative)
        statements = [
            span for span in xml_root.parts if isinstance(span, _Span)
            and span.tag in _STATEMENT_TAGS and span.element.get("id")
        ]
        documents[path] = payload, relative, namespace, statements
        for span in statements:
            if span.tag == "sql":
                fragments[f'{namespace}.{span.element.get("id")}'] = span

    for payload, relative, namespace, statements in documents.values():
        mapper = java.classes.get(namespace)
        for span in statements:
            stmt_id = span.element.get("id")
            symbol = mybatis_symbol_id(namespace, stmt_id)
            original = payload[span.body_start:span.body_end].decode("utf-8")
            if span.tag == "sql":
                index.add_symbol(
                    SymbolRecord(id=symbol, kind="sql_fragment", path=relative, start_line=span.start_line,
                                 end_line=span.end_line, signature=f"{namespace}.{stmt_id}"),
                    raw_sql=original,
                )
            else:
                methods = [m.id for m in mapper.methods.get(stmt_id, [])] if mapper else []
                _add_statement(index, namespace, stmt_id, span.tag, relative, span.start_line, span.end_line,
                               original, _render(span, namespace, fragments, {}), methods)
            for include in span.element.iterdescendants():
                if isinstance(include.tag, str) and etree.QName(include).localname == "include" and include.get("refid"):
                    ref = include.get("refid")
                    ref = ref if "." in ref else f"{namespace}.{ref}"
                    index.add_edge(symbol, f"mybatis:{ref}", "include", resolved=ref in fragments)

    for method in java.methods.values():
        if method.name == "<init>":
            continue
        for annotation in _annotations(method.node):
            name = _text(annotation.child_by_field_name("name"))
            operation = name.rsplit(".", 1)[-1].lower()
            if operation not in _OPERATIONS or java.resolve_type(method.owner, name) != (
                f"org.apache.ibatis.annotations.{operation.title()}"
            ):
                continue
            values = [value for value in annotation_values(annotation, "value") if value.type == "string_literal"]
            if not values:
                continue
            path = method.owner.source.path
            parts = [
                _Text(java_string(value), path, value.start_point.row + 1 + _text(value).startswith('"""'))
                for value in values
            ]
            raw_sql = " ".join(part.text for part in parts)
            if raw_sql.strip().startswith("<script>"):
                script_lines = []
                source_lines = []
                for part, value in zip(parts, values, strict=True):
                    for offset, line in enumerate(part.text.split("\n")):
                        script_lines.append(line)
                        source_lines.append(min(part.line + offset, value.end_point.row + 1))
                script = "\n".join(script_lines).encode()
                element = etree.fromstring(script, parser=xml_parser())
                parts = _render(_xml_spans(script, element, path, source_lines), method.owner.name, fragments, {})
            else:
                parts = [_Text(part.text + " ", part.path, part.line) for part in parts]
            _add_statement(index, method.owner.name, method.name, operation, path, annotation.start_point.row + 1,
                           annotation.end_point.row + 1, raw_sql, parts, [method.id])
    return set(documents)
