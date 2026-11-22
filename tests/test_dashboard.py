"""Dashboard XSS / CSP testleri (README §5.3).

SSID'ler saldırgan kontrollüdür: dashboard JS'i HTML string'ini DOM'a yazan
hiçbir API kullanmamalı, inline script/handler olmamalı.
"""

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP_JS = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
INDEX = (ROOT / "static" / "index.html").read_text(encoding="utf-8")

DANGEROUS_JS = [
    r"\.innerHTML\b", r"\.outerHTML\b", r"insertAdjacentHTML", r"document\.write",
    r"\beval\s*\(", r"new\s+Function\s*\(", r"setTimeout\s*\(\s*['\"`]",
    r"setInterval\s*\(\s*['\"`]", r"createContextualFragment", r"DOMParser",
]


def _code_only(js: str) -> str:
    # Yorum satırlarını çıkar (dosya başındaki uyarı "innerHTML" kelimesini içerebilir).
    return "\n".join(line for line in js.splitlines() if not line.strip().startswith("//"))


def test_app_js_has_no_html_sinks():
    code = _code_only(APP_JS)
    for pat in DANGEROUS_JS:
        assert not re.search(pat, code), f"tehlikeli API: {pat}"


def test_index_has_no_inline_script_or_handlers():
    assert re.search(r"<script(?![^>]*\bsrc=)[^>]*>", INDEX) is None
    assert re.search(r"\son[a-z]+\s*=", INDEX, re.I) is None
    assert "style=" not in INDEX


def test_xss_fixture_present():
    data = json.loads((ROOT / "tests" / "fixtures" / "sample_scan.json").read_text(encoding="utf-8"))
    ssids = {o["ssid"] for rnd in data["rounds"] for o in rnd}
    assert "<img src=x onerror=alert(1)>" in ssids
    assert "" in ssids  # gizli SSID
