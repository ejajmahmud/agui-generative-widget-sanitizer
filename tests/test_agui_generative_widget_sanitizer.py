"""Unit tests for agui-generative-widget-sanitizer."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from agui_generative_widget_sanitizer import (
    DEFAULT_WIDGET_CATALOG,
    SanitizationPolicy,
    WidgetSanitizerError,
    sanitize_agui_tree,
)
from agui_generative_widget_sanitizer.cli import main as cli_main


class TestAguiGenerativeWidgetSanitizer(unittest.TestCase):
    def test_clean_tree_passes_unchanged(self) -> None:
        tree = {
            "type": "Card",
            "props": {"title": "Status", "href": "https://docs.example.com/status"},
            "children": [{"type": "Metric", "props": {"label": "Uptime", "value": 99.9}}],
        }
        rep = sanitize_agui_tree(tree, DEFAULT_WIDGET_CATALOG)
        self.assertTrue(rep.safe)
        self.assertEqual(rep.dropped_count, 0)
        self.assertEqual(rep.node_count, 2)

    def test_strips_event_handlers_javascript_urls_and_escapes_script(self) -> None:
        tree = {
            "type": "Card",
            "props": {"title": "Hi", "onClick": "alert(1)", "href": "javascript:alert(2)"},
            "children": [{"type": "Text", "props": {"text": "Hello <script>evil()</script>"}}],
        }
        rep = sanitize_agui_tree(tree, DEFAULT_WIDGET_CATALOG)
        self.assertFalse(rep.safe)
        codes = {f.code for f in rep.findings}
        self.assertIn("EVENT_HANDLER_PROP_BLOCKED", codes)
        self.assertIn("UNSAFE_URL_SCHEME", codes)
        self.assertIn("XSS_PAYLOAD_DETECTED", codes)
        self.assertNotIn("onClick", rep.sanitized_tree["props"])
        self.assertNotIn("href", rep.sanitized_tree["props"])
        self.assertIn("&lt;script&gt;", rep.sanitized_tree["children"][0]["props"]["text"])

    def test_strips_disallowed_widgets_and_prototype_keys(self) -> None:
        tree = {
            "type": "Card",
            "props": {"title": "Root", "__proto__": {"admin": True}},
            "children": [{"type": "ScriptEmbed", "props": {"code": "x"}}],
        }
        rep = sanitize_agui_tree(tree, DEFAULT_WIDGET_CATALOG)
        codes = {f.code for f in rep.findings}
        self.assertIn("PROTOTYPE_POLLUTION_KEY", codes)
        self.assertIn("DISALLOWED_WIDGET_TYPE", codes)
        self.assertNotIn("children", rep.sanitized_tree)

    def test_missing_required_prop_drops_node(self) -> None:
        tree = {"type": "Card", "props": {"subtitle": "No title"}}
        rep = sanitize_agui_tree(tree, DEFAULT_WIDGET_CATALOG)
        self.assertIsNone(rep.sanitized_tree)
        self.assertEqual(rep.findings[0].code, "MISSING_REQUIRED_PROP")

    def test_depth_limit_raises(self) -> None:
        deep = {"type": "Card", "props": {"title": "0"}, "children": [{"type": "Card", "props": {"title": "1"}, "children": [{"type": "Text", "props": {"text": "2"}}]}]}
        with self.assertRaises(WidgetSanitizerError):
            sanitize_agui_tree(deep, DEFAULT_WIDGET_CATALOG, SanitizationPolicy(max_depth=1))

    def test_cli_demo_and_input(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["--demo"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertTrue(data["results"][0]["report"]["safe"])
        self.assertFalse(data["results"][1]["report"]["safe"])

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "tree.json"
            p.write_text(json.dumps({"type": "Text", "props": {"text": "Clean"}}), encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                rc2 = cli_main(["--input", str(p)])
            self.assertEqual(rc2, 0)
            self.assertTrue(json.loads(out.getvalue())["safe"])
