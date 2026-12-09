"""Source-assisted recon units.  Local temp trees only, no network."""

import sys
from pathlib import Path

HERE = Path(__file__).parent.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from modules.source_recon import SourceReconConfig, harvest_source

BASE = ["https://app.test"]


def _make_repo(tmp_path):
    (tmp_path / "app.py").write_text(
        "from flask import Flask\n"
        "app = Flask(__name__)\n"
        "@app.route('/api/users/<id>')\n"
        "def user(id):\n"
        "    return id\n"
        "@app.route('/static/app.css')\n"
        "def style():\n"
        "    return ''\n"
        "# @app.route('/commented/out')\n"
        "def run():\n"
        "    eval(request.args['x'])\n"
        "    os.system(request.args['cmd'])\n",
        encoding="utf-8",
    )
    (tmp_path / "frontend.js").write_text(
        "const API = 'https://app.test/api/orders';\n"
        "fetch('https://evil.test/api/steal');\n"
        "router.post('/api/login', handler);\n"
        "el.innerHTML = data;\n"
        "const local = '/api/config';\n",
        encoding="utf-8",
    )
    api_dir = tmp_path / "pages" / "api"
    api_dir.mkdir(parents=True)
    (api_dir / "health.ts").write_text(
        "export default function handler() {}\n", encoding="utf-8")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "ignored.js").write_text(
        "app.get('/dependency/route', x);\n", encoding="utf-8")
    return tmp_path


def test_harvests_routes_urls_and_sinks(tmp_path):
    result = harvest_source(str(_make_repo(tmp_path)), BASE)
    assert result["status"] == "completed"
    assert result["files_scanned"] == 3

    paths = {r["path"] for r in result["routes"]}
    assert "/api/users/<id>" in paths
    assert "/api/login" in paths
    assert "/api/config" in paths
    assert "/api/health" in paths

    candidates = {r["candidate"] for r in result["routes"]}
    assert "/api/users/1" in candidates

    # Absolute same-origin URL is kept, external origin and static asset drop.
    kinds = {r["path"]: r["kind"] for r in result["routes"]}
    assert kinds["/api/orders"] == "absolute_url"
    assert kinds["/api/health"] == "file_route"
    assert "/api/steal" not in paths
    assert "/static/app.css" not in paths
    assert "/commented/out" not in paths
    assert "/dependency/route" not in paths

    sink_kinds = {s["kind"] for s in result["sinks"]}
    assert {"code_execution", "command_execution", "xss_sink"} <= sink_kinds
    assert any(s["file"] == "app.py" for s in result["sinks"])
    # Sink records never carry source text.
    assert all(set(s) == {"kind", "file", "line"} for s in result["sinks"])

    assert result["urls"]
    assert all(url.startswith("https://app.test/") for url in result["urls"])
    assert "https://app.test/api/users/1" in result["urls"]


def test_output_is_deterministic(tmp_path):
    repo = _make_repo(tmp_path)
    first = harvest_source(str(repo), BASE)
    second = harvest_source(str(repo), BASE)
    assert first["routes"] == second["routes"]
    assert first["sinks"] == second["sinks"]
    assert first["urls"] == second["urls"]


def test_missing_repo_skips_without_raising(tmp_path):
    result = harvest_source(str(tmp_path / "nope"), BASE)
    assert result["status"] == "skipped"
    assert "not found" in result["detail"]


def test_no_same_origin_target_skips(tmp_path):
    result = harvest_source(str(_make_repo(tmp_path)), [])
    assert result["status"] == "skipped"
    assert "same-origin" in result["detail"]


def test_route_budget_marks_truncated(tmp_path):
    result = harvest_source(
        str(_make_repo(tmp_path)), BASE, SourceReconConfig(max_routes=1))
    assert result["truncated"] is True
    assert len(result["routes"]) == 1
