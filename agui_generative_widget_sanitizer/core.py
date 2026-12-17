"""Core AST sanitizer for AG-UI streamed component trees, prop schemas, and XSS vectors."""
import html
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse


FORBIDDEN_KEYS = {"__proto__", "constructor", "prototype"}
EVENT_PROP_RE = re.compile(r"^on[A-Z_].*|^dangerouslySetInnerHTML$", re.I)
SCRIPT_TAG_RE = re.compile(r"<\s*/?\s*script\b[^>]*>|<\s*iframe\b[^>]*>|javascript\s*:|vbscript\s*:", re.I)
ALLOWED_URL_SCHEMES = {"https", "http", "mailto"}


class WidgetSanitizerError(ValueError):
    """Raised when an AG-UI tree structure exceeds limits or is unparseable."""


@dataclass(frozen=True)
class PropSpec:
    """Schema constraint for a single widget prop."""

    prop_type: str  # string | number | integer | boolean | url
    required: bool = False
    enum: Tuple[str, ...] = ()
    max_length: int = 500


@dataclass(frozen=True)
class WidgetSpec:
    """Allowlisted widget definition with permitted props and child policy."""

    widget_type: str
    props: Dict[str, PropSpec] = field(default_factory=dict)
    allow_children: bool = True


@dataclass(frozen=True)
class WidgetCatalog:
    """Catalog of allowed AG-UI widget specifications."""

    widgets: Dict[str, WidgetSpec]

    def get(self, widget_type: str) -> Optional[WidgetSpec]:
        return self.widgets.get(widget_type)


@dataclass(frozen=True)
class SanitizationPolicy:
    """Depth, node-count, and strict/strip mode policy."""

    max_depth: int = 12
    max_nodes: int = 250
    strict_unknown_widgets: bool = False
    escape_html_in_strings: bool = True


@dataclass(frozen=True)
class SanitizationFinding:
    """Security or schema violation detected while sanitizing an AG-UI tree."""

    code: str
    severity: str
    path: str
    action: str  # stripped | escaped | rejected
    message: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "code": self.code,
            "severity": self.severity,
            "path": self.path,
            "action": self.action,
            "message": self.message,
        }


@dataclass(frozen=True)
class SanitizationReport:
    """Result of sanitizing an AG-UI generative component tree."""

    safe: bool
    node_count: int
    dropped_count: int
    sanitized_tree: Optional[Dict[str, Any]]
    findings: Tuple[SanitizationFinding, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "safe": self.safe,
            "node_count": self.node_count,
            "dropped_count": self.dropped_count,
            "sanitized_tree": self.sanitized_tree,
            "findings": [f.to_dict() for f in self.findings],
        }


DEFAULT_WIDGET_CATALOG = WidgetCatalog(
    widgets={
        "Card": WidgetSpec(
            widget_type="Card",
            props={
                "title": PropSpec("string", required=True, max_length=160),
                "subtitle": PropSpec("string", max_length=240),
                "href": PropSpec("url", max_length=512),
                "variant": PropSpec("string", enum=("default", "outlined", "elevated")),
            },
            allow_children=True,
        ),
        "Text": WidgetSpec(
            widget_type="Text",
            props={
                "text": PropSpec("string", required=True, max_length=2000),
                "tone": PropSpec("string", enum=("neutral", "info", "warning", "danger")),
            },
            allow_children=False,
        ),
        "Button": WidgetSpec(
            widget_type="Button",
            props={
                "label": PropSpec("string", required=True, max_length=80),
                "actionId": PropSpec("string", max_length=80),
                "url": PropSpec("url", max_length=512),
                "disabled": PropSpec("boolean"),
            },
            allow_children=False,
        ),
        "Metric": WidgetSpec(
            widget_type="Metric",
            props={
                "label": PropSpec("string", required=True, max_length=80),
                "value": PropSpec("number", required=True),
                "unit": PropSpec("string", max_length=20),
            },
            allow_children=False,
        ),
    }
)


def _is_safe_url(raw: str) -> bool:
    cleaned = "".join(ch for ch in raw.strip() if ord(ch) >= 32)
    parsed = urlparse(cleaned)
    if not parsed.scheme:
        return cleaned.startswith("/") and not cleaned.startswith("//")
    return parsed.scheme.lower() in ALLOWED_URL_SCHEMES


def _matches_type(val: Any, prop_type: str) -> bool:
    if prop_type in ("string", "url"):
        return isinstance(val, str)
    if prop_type == "boolean":
        return isinstance(val, bool)
    if prop_type == "integer":
        return isinstance(val, int) and not isinstance(val, bool)
    if prop_type == "number":
        return isinstance(val, (int, float)) and not isinstance(val, bool)
    return False


def sanitize_agui_tree(
    tree: Dict[str, Any],
    catalog: Optional[WidgetCatalog] = None,
    policy: Optional[SanitizationPolicy] = None,
) -> SanitizationReport:
    """Recursively sanitize an AG-UI component tree against an allowlisted WidgetCatalog."""
    if not isinstance(tree, dict):
        raise WidgetSanitizerError("AG-UI tree root must be a JSON object")

    cat = catalog or DEFAULT_WIDGET_CATALOG
    cfg = policy or SanitizationPolicy()
    findings: List[SanitizationFinding] = []
    state = {"nodes": 0, "dropped": 0}

    def walk(node: Any, path: str, depth: int) -> Optional[Dict[str, Any]]:
        if depth > cfg.max_depth:
            raise WidgetSanitizerError(f"AG-UI tree exceeds max_depth={cfg.max_depth} at {path}")
        if not isinstance(node, dict):
            state["dropped"] += 1
            findings.append(SanitizationFinding("INVALID_NODE_TYPE", "high", path, "stripped", "Widget node must be an object"))
            return None

        state["nodes"] += 1
        if state["nodes"] > cfg.max_nodes:
            raise WidgetSanitizerError(f"AG-UI tree exceeds max_nodes={cfg.max_nodes}")

        for bad_key in FORBIDDEN_KEYS:
            if bad_key in node:
                state["dropped"] += 1
                findings.append(SanitizationFinding("PROTOTYPE_POLLUTION_KEY", "critical", f"{path}.{bad_key}", "stripped", f"Forbidden key '{bad_key}' on node"))

        w_type = node.get("type")
        if not isinstance(w_type, str) or not w_type:
            state["dropped"] += 1
            findings.append(SanitizationFinding("MISSING_WIDGET_TYPE", "high", path, "stripped", "Widget missing string 'type'"))
            return None

        spec = cat.get(w_type)
        if spec is None:
            state["dropped"] += 1
            findings.append(
                SanitizationFinding(
                    "DISALLOWED_WIDGET_TYPE",
                    "critical" if cfg.strict_unknown_widgets else "high",
                    path,
                    "rejected" if cfg.strict_unknown_widgets else "stripped",
                    f"Widget type '{w_type}' is not in WidgetCatalog",
                )
            )
            return None

        raw_props = node.get("props") or {}
        if not isinstance(raw_props, dict):
            raw_props = {}
            findings.append(SanitizationFinding("INVALID_PROPS_MAP", "high", f"{path}.props", "stripped", "props must be an object"))

        clean_props: Dict[str, Any] = {}
        for k, v in raw_props.items():
            if k in FORBIDDEN_KEYS:
                state["dropped"] += 1
                findings.append(SanitizationFinding("PROTOTYPE_POLLUTION_KEY", "critical", f"{path}.props.{k}", "stripped", f"Blocked prototype pollution prop '{k}'"))
                continue
            if EVENT_PROP_RE.match(k):
                state["dropped"] += 1
                findings.append(SanitizationFinding("EVENT_HANDLER_PROP_BLOCKED", "critical", f"{path}.props.{k}", "stripped", f"Blocked DOM event/HTML prop '{k}'"))
                continue

            pspec = spec.props.get(k)
            if pspec is None:
                state["dropped"] += 1
                findings.append(SanitizationFinding("UNKNOWN_WIDGET_PROP", "medium", f"{path}.props.{k}", "stripped", f"Prop '{k}' not allowed on '{w_type}'"))
                continue

            if not _matches_type(v, pspec.prop_type):
                state["dropped"] += 1
                findings.append(SanitizationFinding("PROP_TYPE_MISMATCH", "high", f"{path}.props.{k}", "stripped", f"Prop '{k}' expected {pspec.prop_type}"))
                continue

            if isinstance(v, str):
                if len(v) > pspec.max_length:
                    v = v[: pspec.max_length]
                    findings.append(SanitizationFinding("PROP_TRUNCATED", "low", f"{path}.props.{k}", "stripped", f"Prop '{k}' truncated to {pspec.max_length} chars"))
                if pspec.prop_type == "url":
                    if not _is_safe_url(v):
                        state["dropped"] += 1
                        findings.append(SanitizationFinding("UNSAFE_URL_SCHEME", "critical", f"{path}.props.{k}", "stripped", f"Blocked unsafe URL '{v}'"))
                        continue
                elif SCRIPT_TAG_RE.search(v):
                    findings.append(SanitizationFinding("XSS_PAYLOAD_DETECTED", "critical", f"{path}.props.{k}", "escaped", f"Escaped script/XSS payload in '{k}'"))
                    v = html.escape(v, quote=True)
                elif cfg.escape_html_in_strings and ("<" in v or ">" in v):
                    v = html.escape(v, quote=True)

                if pspec.enum and v not in pspec.enum:
                    state["dropped"] += 1
                    findings.append(SanitizationFinding("PROP_ENUM_VIOLATION", "medium", f"{path}.props.{k}", "stripped", f"Value '{v}' not in enum {pspec.enum}"))
                    continue

            clean_props[k] = v

        for req_k, req_spec in spec.props.items():
            if req_spec.required and req_k not in clean_props:
                state["dropped"] += 1
                findings.append(SanitizationFinding("MISSING_REQUIRED_PROP", "high", f"{path}.props.{req_k}", "rejected", f"Missing required prop '{req_k}' on '{w_type}'"))
                return None

        clean_children: List[Dict[str, Any]] = []
        raw_children = node.get("children") or []
        if raw_children:
            if not spec.allow_children:
                state["dropped"] += len(raw_children) if isinstance(raw_children, list) else 1
                findings.append(SanitizationFinding("CHILDREN_FORBIDDEN", "medium", f"{path}.children", "stripped", f"Widget '{w_type}' does not allow children"))
            elif isinstance(raw_children, list):
                for idx, child in enumerate(raw_children):
                    sanitized_child = walk(child, f"{path}.children[{idx}]", depth + 1)
                    if sanitized_child is not None:
                        clean_children.append(sanitized_child)

        out: Dict[str, Any] = {"type": w_type, "props": clean_props}
        if clean_children:
            out["children"] = clean_children
        return out

    sanitized = walk(tree, "$", 0)
    has_blocking = any(f.severity == "critical" and f.action == "rejected" for f in findings)
    return SanitizationReport(
        safe=(sanitized is not None and not has_blocking and state["dropped"] == 0 and not any(f.severity == "critical" for f in findings)),
        node_count=state["nodes"],
        dropped_count=state["dropped"],
        sanitized_tree=sanitized,
        findings=tuple(findings),
    )
