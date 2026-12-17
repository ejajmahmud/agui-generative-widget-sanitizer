"""AG-UI Generative Widget Sanitizer: validates streamed component trees against catalogs and XSS."""
from .core import (
    DEFAULT_WIDGET_CATALOG,
    PropSpec,
    SanitizationFinding,
    SanitizationPolicy,
    SanitizationReport,
    WidgetCatalog,
    WidgetSanitizerError,
    WidgetSpec,
    sanitize_agui_tree,
)

__version__ = "0.1.0"
__all__ = [
    "DEFAULT_WIDGET_CATALOG",
    "PropSpec",
    "SanitizationFinding",
    "SanitizationPolicy",
    "SanitizationReport",
    "WidgetCatalog",
    "WidgetSanitizerError",
    "WidgetSpec",
    "sanitize_agui_tree",
]
