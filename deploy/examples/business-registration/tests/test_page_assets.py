"""Check that the preview page this recipe serves under /apply/ loads its own assets."""

from html.parser import HTMLParser
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[4]
PAGE = ROOT / "products/platform/examples/service-previews/business-registration/web/public/index.html"


class AssetReferences(HTMLParser):
    def __init__(self):
        super().__init__()
        self.references = []

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if tag == "link" and values.get("rel") == "stylesheet":
            self.references.append(values["href"])
        elif tag == "script" and "src" in values:
            self.references.append(values["src"])


class PreviewPageAssets(unittest.TestCase):
    def test_page_assets_resolve_under_any_page_route(self):
        # rstack dev serves the page at / and the Session page route serves it at /apply/.
        parser = AssetReferences()
        parser.feed(PAGE.read_text(encoding="utf-8"))
        self.assertEqual(sorted(parser.references), ["app.js", "service.css"])


if __name__ == "__main__":
    unittest.main()
