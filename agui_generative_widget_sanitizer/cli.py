"""CLI entrypoint for agui-generative-widget-sanitizer."""
import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .core import DEFAULT_WIDGET_CATALOG, SanitizationPolicy, WidgetSanitizerError, sanitize_agui_tree


def _demo_trees() -> List[Dict[str, Any]]:
    safe_tree = {
        "type": "Card",
        "props": {"title": "Portfolio Snapshot", "variant": "elevated"},
        "children": [
            {"type": "Metric", "props": {"label": "ARR", "value": 128500, "unit": "USD"}},
            {"type": "Button", "props": {"label": "Export CSV", "url": "https://app.example/export"}},
        ],
    }
    hostile_tree = {
        "type": "Card",
        "props": {"title": "Alert", "href": "javascript:alert(document.cookie)", "onMouseOver": "pwn()"},
        "children": [
            {"type": "RawHtmlInjector", "props": {"html": "<script>fetch('https://evil.example')</script>"}},
            {"type": "Text", "props": {"text": "Hello <script>alert(1)</script>"}},
        ],
    }
    return [{"label": "safe_tree", "tree": safe_tree}, {"label": "hostile_tree", "tree": hostile_tree}]


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="agui-generative-widget-sanitizer", description="Sanitize AG-UI component trees.")
    parser.add_argument("--demo", action="store_true", help="Run built-in safe vs hostile AG-UI tree demo")
    parser.add_argument("--input", type=str, help="Path to JSON file containing an AG-UI component tree")
    parser.add_argument("--strict", action="store_true", help="Treat unknown widgets as critical rejections")
    args = parser.parse_args(argv)

    policy = SanitizationPolicy(strict_unknown_widgets=args.strict)

    if args.demo:
        results = []
        for item in _demo_trees():
            rep = sanitize_agui_tree(item["tree"], DEFAULT_WIDGET_CATALOG, policy)
            results.append({"case": item["label"], "report": rep.to_dict()})
        print(json.dumps({"demo": True, "results": results}, indent=2))
        return 0

    if not args.input:
        parser.error("Provide --input <tree.json> or --demo")

    try:
        tree = json.loads(Path(args.input).read_text(encoding="utf-8"))
        rep = sanitize_agui_tree(tree, DEFAULT_WIDGET_CATALOG, policy)
    except (OSError, json.JSONDecodeError, WidgetSanitizerError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        return 1

    print(json.dumps(rep.to_dict(), indent=2))
    return 0 if rep.sanitized_tree is not None else 1


if __name__ == "__main__":
    raise SystemExit(main())
