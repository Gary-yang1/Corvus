"""Build coordinates, application settings, and Java security controls."""

from pathlib import Path
import re

from lxml import etree
import yaml

from . import _Index
from .java_index import JavaIndex, _annotation_name, _annotations
from .mybatis_index import xml_parser
from ..models import SymbolRecord, config_symbol_id, dep_symbol_id


_PROPERTY_REF = re.compile(r"\$\{([^}]+)\}")
_GRADLE_DEP = re.compile(
    r"""(?m)^\s*(?:api|implementation|compile|compileOnly|compileOnlyApi|runtime|runtimeOnly|"""
    r"""testImplementation|testCompile|testRuntimeOnly|annotationProcessor|classpath|kapt)\s*"""
    r"""(?:\(\s*)?(?:platform\s*\(\s*|enforcedPlatform\s*\(\s*)?"""
    r"""(?P<quote>['"])(?P<group>[\w.-]+):(?P<artifact>[\w.-]+):(?P<version>[^:'"\r\n]+)(?P=quote)""",
)
_CONTROLS = {
    "org.apache.ibatis.plugin.Interceptor": "mybatis_interceptor",
    "com.baomidou.mybatisplus.extension.plugins.inner.TenantLineInnerInterceptor": "tenant_interceptor",
    "javax.servlet.Filter": "filter",
    "jakarta.servlet.Filter": "filter",
    "org.springframework.web.servlet.HandlerInterceptor": "interceptor",
    "org.springframework.security.web.SecurityFilterChain": "spring_security",
    "org.springframework.security.config.annotation.web.configuration.WebSecurityConfigurerAdapter": "spring_security",
    "org.apache.shiro.spring.web.ShiroFilterFactoryBean": "shiro",
    "org.apache.shiro.mgt.SecurityManager": "shiro",
    "org.springframework.web.servlet.config.annotation.WebMvcConfigurer": "web_mvc_config",
    "org.springframework.web.cors.CorsConfigurationSource": "cors",
    "java.io.ObjectInputFilter": "object_input_filter",
    "com.fasterxml.jackson.databind.jsontype.PolymorphicTypeValidator": "polymorphic_type_validator",
    "com.fasterxml.jackson.databind.jsontype.BasicPolymorphicTypeValidator": "polymorphic_type_validator",
    "javax.net.ssl.X509TrustManager": "tls_trust_manager",
    "javax.net.ssl.HostnameVerifier": "tls_hostname_verifier",
}

_SECRET_KEY_RE = re.compile(
    r"(?:^|[._-])(?:password|passwd|pwd|secret|secret[-_]?key|access[-_]?key(?:[-_]?secret)?|"
    r"api[-_]?key|private[-_]?key|cipher[-_]?key|aes[-_]?key|signing[-_]?key|jwt[-_]?secret|master[-_]?key)$",
    re.I,
)
_SECRET_PLACEHOLDER_RE = re.compile(
    r"^(?:\$\{[^}]+\}|@[^@]+@|ENC\([^)]*\)|true|false|null|~|\s*)$",
    re.I,
)


def _dependency(index: _Index, path: str, line: int, group: str, artifact: str, version: str) -> None:
    symbol = dep_symbol_id(group, artifact, version)
    occurrence = {"path": path, "line": line}
    if symbol in index.details:
        index.details[symbol]["occurrences"].append(occurrence)
        return
    index.add_symbol(
        SymbolRecord(id=symbol, kind="dep", path=path, start_line=line, end_line=line, signature=f"{group}:{artifact}:{version}"),
        group_id=group, artifact_id=artifact, version=version, occurrences=[occurrence],
    )


def _maven(index: _Index, path: Path, relative: str) -> None:
    try:
        root = etree.parse(str(path), parser=xml_parser()).getroot()
    except etree.XMLSyntaxError:
        return
    if root is None:
        return
    namespace = etree.QName(root).namespace
    ns = {"": namespace} if namespace else {}

    def value(node: etree._Element, key: str) -> str:
        return node.findtext(key, default="", namespaces=ns).strip()

    properties = {
        etree.QName(node).localname: (node.text or "").strip()
        for node in root.findall("properties/*", namespaces=ns) if isinstance(node.tag, str)
    }
    for key in ("groupId", "artifactId", "version"):
        coordinate = value(root, key) or value(root, f"parent/{key}")
        properties[f"project.{key}"] = properties[f"pom.{key}"] = coordinate
        parent = value(root, f"parent/{key}")
        properties[f"project.parent.{key}"] = properties[f"parent.{key}"] = parent

    def expand(text: str, seen: frozenset[str] = frozenset()) -> str:
        return _PROPERTY_REF.sub(
            lambda match: expand(properties[match[1]], seen | {match[1]})
            if match[1] in properties and match[1] not in seen else match[0],
            text,
        )

    managed = {}
    for node in root.findall("dependencyManagement/dependencies/dependency", namespaces=ns):
        group, artifact, version = (expand(value(node, key)) for key in ("groupId", "artifactId", "version"))
        if version:
            managed[group, artifact] = version
    dependencies = root.findall("dependencies/dependency", namespaces=ns)
    dependencies.extend(root.findall("dependencyManagement/dependencies/dependency", namespaces=ns))
    dependencies.extend(root.findall("profiles/profile/dependencies/dependency", namespaces=ns))
    for node in dependencies:
        group, artifact, version = (expand(value(node, key)) for key in ("groupId", "artifactId", "version"))
        if group and artifact:
            version = version or managed.get((group, artifact), "")
            _dependency(index, relative, node.sourceline, group, artifact, version)


def _gradle(index: _Index, path: Path, relative: str) -> None:
    source = path.read_text(encoding="utf-8", errors="replace")
    source = re.sub(r"/\*.*?\*/", lambda match: re.sub(r"[^\n]", " ", match[0]), source, flags=re.S)
    for match in _GRADLE_DEP.finditer(source):
        line = source.count("\n", 0, match.start("group")) + 1
        _dependency(index, relative, line, match["group"], match["artifact"], match["version"])


def _config(index: _Index, path: str, key: str, value: str, start: int, end: int) -> None:
    symbol = config_symbol_id(path, key)
    occurrence = {"line": start, "end_line": end, "value": value}
    if symbol in index.details:
        index.details[symbol]["occurrences"].append(occurrence)
    else:
        index.add_symbol(
            SymbolRecord(id=symbol, kind="config", path=path, start_line=start, end_line=end, signature=key),
            key=key, value=value, occurrences=[occurrence],
        )
    if _SECRET_KEY_RE.search(key) and value and not _SECRET_PLACEHOLDER_RE.match(value.strip()):
        index.add_target(
            symbol, "sink", "hardcoded_secret", "config:hardcoded_secret",
            site_key=f"{path}:{start}:{key}",
            caller_symbol=symbol, path=path, line=start, end_line=end, all_args_constant=False,
        )


def _yaml_settings(index: _Index, path: Path, relative: str) -> None:
    def flatten(node: yaml.Node, prefix: str, start: int, ancestors: frozenset[int]) -> None:
        if id(node) in ancestors:
            return
        ancestors = ancestors | {id(node)}
        if isinstance(node, yaml.MappingNode):
            for key, value in node.value:
                if isinstance(key, yaml.ScalarNode):
                    flatten(value, f"{prefix}.{key.value}" if prefix else key.value, key.start_mark.line + 1, ancestors)
        elif isinstance(node, yaml.SequenceNode):
            for n, value in enumerate(node.value):
                flatten(value, f"{prefix}[{n}]", value.start_mark.line + 1, ancestors)
        elif prefix:
            end = node.end_mark.line + bool(node.end_mark.column)
            _config(index, relative, prefix, node.value, start, max(start, end))

    try:
        documents = yaml.compose_all(path.read_text(encoding="utf-8", errors="replace"), Loader=yaml.SafeLoader)
        for document in documents:
            if document is not None:
                flatten(document, "", 1, frozenset())
    except yaml.YAMLError:
        return


def _unescape_property(text: str) -> str:
    escapes = {"t": "\t", "r": "\r", "n": "\n", "f": "\f"}

    def unescape(match: re.Match[str]) -> str:
        return chr(int(match[1][1:], 16)) if match[1].startswith("u") and len(match[1]) == 5 else escapes.get(match[1], match[1])

    return re.sub(r"\\(u[0-9a-fA-F]{4}|.)", unescape, text)


def _properties(index: _Index, path: Path, relative: str) -> None:
    key_value = re.compile(r"((?:\\.|[^\s:=\\])+)(?:\s*[:=]\s*|\s+)?(.*)")
    pending = ""
    start = 0
    for line, physical in enumerate(path.read_text(encoding="utf-8-sig", errors="replace").splitlines(), 1):
        physical = physical.lstrip()
        if not pending:
            if not physical or physical.startswith(("#", "!")):
                continue
            start = line
        pending += physical
        if (len(pending) - len(pending.rstrip("\\"))) % 2:
            pending = pending[:-1]
            continue
        match = key_value.fullmatch(pending)
        if match:
            _config(index, relative, _unescape_property(match[1]), _unescape_property(match[2]), start, line)
        pending = ""


def _manifest(index: _Index, path: Path, relative: str) -> None:
    headers = []
    for line, text in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        if text.startswith(" ") and headers:
            key, value, start, _ = headers[-1]
            headers[-1] = key, value + text[1:], start, line
        elif ": " in text:
            key, value = text.split(": ", 1)
            headers.append((key, value, line, line))
    for key, value, start, end in headers:
        _config(index, relative, key, value, start, end)


def _web_xml(index: _Index, path: Path, relative: str) -> None:
    """Index servlet, filter, mapping, and context-param declarations in a Java EE web.xml."""
    try:
        root = etree.parse(str(path), parser=xml_parser()).getroot()
    except etree.XMLSyntaxError:
        return
    if root is None or etree.QName(root).localname != "web-app":
        return
    namespace = etree.QName(root).namespace
    ns = {"": namespace} if namespace else {}

    def text(node: etree._Element, child: str) -> str:
        return node.findtext(child, default="", namespaces=ns).strip()

    for node in root.findall("servlet", namespaces=ns):
        name, cls = text(node, "servlet-name"), text(node, "servlet-class")
        if name and cls:
            line = node.sourceline or 1
            _config(index, relative, f"servlet.{name}", cls, line, line)
    for node in root.findall("servlet-mapping", namespaces=ns):
        name = text(node, "servlet-name")
        patterns = [p.text.strip() for p in node.findall("url-pattern", namespaces=ns) if p.text and p.text.strip()]
        if name and patterns:
            line = node.sourceline or 1
            _config(index, relative, f"servlet-mapping.{name}", ", ".join(patterns), line, line)
    for node in root.findall("filter", namespaces=ns):
        name, cls = text(node, "filter-name"), text(node, "filter-class")
        if name and cls:
            line = node.sourceline or 1
            _config(index, relative, f"filter.{name}", cls, line, line)
    for node in root.findall("filter-mapping", namespaces=ns):
        name = text(node, "filter-name")
        patterns = [p.text.strip() for p in node.findall("url-pattern", namespaces=ns) if p.text and p.text.strip()]
        if name and patterns:
            line = node.sourceline or 1
            _config(index, relative, f"filter-mapping.{name}", ", ".join(patterns), line, line)
    for node in root.findall("context-param", namespaces=ns):
        name, val = text(node, "param-name"), text(node, "param-value")
        if name:
            line = node.sourceline or 1
            _config(index, relative, f"context-param.{name}", val, line, line)


def index_config_dependencies(index: _Index, root: Path, paths: list[Path]) -> set[Path]:
    indexed = set()
    for path in paths:
        relative = path.relative_to(root).as_posix()
        if path.name == "pom.xml":
            _maven(index, path, relative)
        elif path.name in {"build.gradle", "build.gradle.kts"}:
            _gradle(index, path, relative)
        elif path.name.startswith(("application", "bootstrap")) and path.suffix in {".yml", ".yaml"}:
            _yaml_settings(index, path, relative)
        elif path.name.startswith(("application", "bootstrap")) and path.suffix == ".properties":
            _properties(index, path, relative)
        elif path.name == "MANIFEST.MF":
            _manifest(index, path, relative)
        elif path.name == "web.xml":
            _web_xml(index, path, relative)
        else:
            continue
        indexed.add(path)
    return indexed


def index_java_controls(index: _Index, java: JavaIndex, *, extra_rules=None) -> None:
    effective_controls = dict(_CONTROLS)
    extra_control_types: set[str] = set()
    if extra_rules is not None:
        for rule in getattr(extra_rules, "extra_controls", ()):
            tname = str(rule.type_name).removeprefix("java:").lstrip("@").strip()
            if tname:
                effective_controls[tname] = str(rule.category or "custom_control").strip()
                extra_control_types.add(tname)

    def add(symbol_id: str, category: str, control: str, *, source: str = "index") -> None:
        index.add_target(symbol_id, "config", category, control, source=source)

    for cls in java.classes.values():
        ann_names = {_annotation_name(ann) for ann in _annotations(cls.node)}
        if "Aspect" in ann_names:
            add(cls.id, "aspect", "Aspect")
        control_types = set(java.lineage(cls.name))
        control_types.update(binding.type for binding in cls.fields.values())
        control_types.update(method.return_type for methods in cls.methods.values() for method in methods)
        for control in sorted(control_types.intersection(effective_controls)):
            src = "recon_rule" if control in extra_control_types else "index"
            add(cls.id, effective_controls[control], control, source=src)
        # Also match extra_controls by simple class name or class annotation
        if extra_control_types:
            simple_types = {t.rsplit(".", 1)[-1] for t in control_types} | ann_names
            for extra_t in sorted(extra_control_types):
                if extra_t in control_types:
                    continue
                if extra_t.rsplit(".", 1)[-1] in simple_types:
                    add(cls.id, effective_controls[extra_t], extra_t, source="recon_rule")

    for call in java.calls:
        control = call.owner.split(".Config", 1)[0]
        if call.owner == "java.io.ObjectInputStream" and call.name == "setObjectInputFilter":
            control = "java.io.ObjectInputFilter"
        if control in effective_controls:
            src = "recon_rule" if control in extra_control_types else "index"
            add(call.method.owner.id, effective_controls[control], control, source=src)
