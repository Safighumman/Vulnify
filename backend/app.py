"""Flask API for Vulnify."""
from __future__ import annotations

import io
from pathlib import Path

import pandas as pd
from flask import Flask, abort, jsonify, request, send_file, send_from_directory
from flask_cors import CORS

from pipeline.loader import data_status
from pipeline.service import (
    generate_brief,
    get_dashboard_analytics,
    get_nexus_analytics,
    get_nexus_filter_options,
    get_nexus_live_stream,
    run_analysis,
)

NEXUS_FILTER_KEYS = (
    "industry",
    "org_type",
    "vendor",
    "country",
    "severity",
    "status",
    "threat_type",
    "date_from",
    "date_to",
    "search",
)


def _nexus_filters_from_request():
    return {k: v for k in NEXUS_FILTER_KEYS if (v := request.args.get(k))}

app = Flask(__name__)
CORS(app)

ROOT = Path(__file__).resolve().parents[1]
SAMPLE_ASSETS = ROOT / "data" / "sample_asset_list.txt"
FRONTEND_DIST = ROOT / "frontend" / "dist"  # present only after `npm run build`


def _landing_page() -> str:
    """Helpful page shown at / when the frontend hasn't been built."""
    s = data_status()

    def pill(ok: bool, label: str) -> str:
        color = "#06d6a0" if ok else "#ff4d6d"
        mark = "online" if ok else "missing"
        return (
            f'<span style="display:inline-block;margin:4px 6px;padding:6px 12px;'
            f'border-radius:999px;border:1px solid {color}55;color:{color};'
            f'font-size:13px">{label}: {mark}</span>'
        )

    cves = ", ".join(s.get("cve_files") or []) or "none"
    return f"""<!doctype html><html><head><meta charset="utf-8">
<title>Vulnify API</title><style>
body{{font:15px/1.6 system-ui,Segoe UI,Roboto,sans-serif;background:#06060f;color:#f0f2ff;
margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center}}
.card{{max-width:680px;padding:40px;background:#12122a;border:1px solid #7c5cff33;border-radius:16px;
box-shadow:0 20px 60px #0008}}
h1{{margin:0 0 4px;font-size:28px;background:linear-gradient(135deg,#7c5cff,#00f5d4);
-webkit-background-clip:text;background-clip:text;-webkit-text-fill-color:transparent}}
code{{background:#0008;padding:2px 7px;border-radius:6px;color:#00f5d4;font-size:13px}}
a{{color:#a78bff}} .muted{{color:#9498b8}} ol{{line-height:2}}
</style></head><body><div class="card">
<h1>Vulnify API is running</h1>
<p class="muted">This is the backend (JSON API). The dashboard UI runs separately.</p>
<p>{pill(s.get('kev_loaded'), 'CISA KEV')}{pill(s.get('epss_loaded'), 'EPSS')}
{pill(bool(s.get('cve_files')), f'NVD CVE ({cves})')}</p>
<h3>Open the dashboard</h3>
<ol>
<li>In a new terminal: <code>cd frontend</code> then <code>npm install</code> then <code>npm run dev</code></li>
<li>Open <a href="http://localhost:5173">http://localhost:5173</a></li>
</ol>
<p class="muted">No data above? Generate a synthetic offline set first:
<code>python scripts/make_demo_data.py</code> (use <code>python</code> on Windows),
or run <code>scripts/download_data.sh</code> for real feeds. Then restart this server.</p>
<p class="muted">Single-port option: run <code>npm run build</code> in <code>frontend/</code>,
restart this server, and the full UI will be served right here on
<a href="/">http://127.0.0.1:5001</a>.</p>
<p class="muted">Health check: <a href="/api/health">/api/health</a></p>
</div></body></html>"""


@app.route("/api/health")
def health():
    status = data_status()
    return jsonify({"status": "ok", "data": status})


@app.route("/api/analyze", methods=["POST"])
def analyze():
    body = request.get_json(silent=True) or {}
    asset_text = body.get("assets", "")
    year = body.get("year")
    if not asset_text.strip():
        return jsonify({"success": False, "error": "No asset list provided"}), 400
    try:
        result = run_analysis(asset_text, year=year)
        return jsonify(result)
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/api/analyze/sample")
def analyze_sample():
    if not SAMPLE_ASSETS.exists():
        return jsonify({"success": False, "error": "Sample file missing"}), 404
    text = SAMPLE_ASSETS.read_text(encoding="utf-8")
    try:
        return jsonify(run_analysis(text))
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/api/analyze/export", methods=["POST"])
def export_csv():
    body = request.get_json(silent=True) or {}
    asset_text = body.get("assets", "")
    try:
        result = run_analysis(asset_text)
        if not result.get("success"):
            return jsonify(result), 400
        rows = result["results"]
        if not rows:
            return jsonify({"error": "No results to export"}), 400
        df = pd.DataFrame(rows)
        cols = [
            "rank",
            "cve_id",
            "affected_asset",
            "asset_version",
            "status",
            "severity",
            "cvss",
            "trust_score",
            "epss",
            "epss_percentile",
            "kev_flag",
            "version_status",
            "affected_range",
            "weakness",
            "risk_summary",
            "mitigation",
            "cve_url",
        ]
        df = df[[c for c in cols if c in df.columns]]
        buf = io.StringIO()
        df.to_csv(buf, index=False)
        buf.seek(0)
        return send_file(
            io.BytesIO(buf.getvalue().encode()),
            mimetype="text/csv",
            as_attachment=True,
            download_name="cve_priority_report.csv",
        )
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/api/analyze/brief", methods=["POST"])
def analyze_brief():
    body = request.get_json(silent=True) or {}
    asset_text = body.get("assets", "")
    year = body.get("year")
    if not asset_text.strip():
        return jsonify({"success": False, "error": "No asset list provided"}), 400
    try:
        out = generate_brief(asset_text, year=year)
        fmt = request.args.get("format")
        if fmt == "md":
            return send_file(
                io.BytesIO(out["brief"].encode()),
                mimetype="text/markdown",
                as_attachment=True,
                download_name="vulnify_priority_brief.md",
            )
        return jsonify(out)
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/api/dashboard")
def dashboard():
    year = request.args.get("year", type=int)
    try:
        return jsonify(get_dashboard_analytics(year=year))
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/nexus")
def nexus_dashboard():
    try:
        return jsonify(get_nexus_analytics(_nexus_filters_from_request()))
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/nexus/filters")
def nexus_filters():
    try:
        return jsonify(get_nexus_filter_options())
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/nexus/stream")
def nexus_stream():
    batch = request.args.get("batch", default=8, type=int)
    try:
        return jsonify(get_nexus_live_stream(batch_size=batch))
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/sample-assets")
def sample_assets():
    if SAMPLE_ASSETS.exists():
        return jsonify({"content": SAMPLE_ASSETS.read_text(encoding="utf-8")})
    return jsonify({"content": ""})


@app.route("/")
def index():
    """Serve the built frontend if present, else a helpful landing page."""
    if (FRONTEND_DIST / "index.html").exists():
        return send_from_directory(FRONTEND_DIST, "index.html")
    return _landing_page()


@app.route("/<path:path>")
def static_or_spa(path: str):
    """Serve frontend static assets (or SPA fallback) for non-API paths."""
    if path.startswith("api/"):
        abort(404)
    if FRONTEND_DIST.exists():
        target = (FRONTEND_DIST / path).resolve()
        # Guard against path traversal, then serve the file if it exists.
        if str(target).startswith(str(FRONTEND_DIST.resolve())) and target.is_file():
            return send_from_directory(FRONTEND_DIST, path)
        if (FRONTEND_DIST / "index.html").exists():
            return send_from_directory(FRONTEND_DIST, "index.html")
    abort(404)


def _ensure_demo_data() -> None:
    """On first run, create a synthetic dataset if no CVE feed is present."""
    from pipeline.config import DATA_DIR

    if list(DATA_DIR.glob("CVE-*.json")):
        return
    print("No CVE data found. Generating a synthetic offline dataset...")
    import importlib.util

    gen = ROOT / "scripts" / "make_demo_data.py"
    spec = importlib.util.spec_from_file_location("make_demo_data", gen)
    if spec and spec.loader:
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        mod.main(600)


if __name__ == "__main__":
    import os

    # Only generate in the main process (avoid doing it twice under the reloader).
    if os.environ.get("WERKZEUG_RUN_MAIN") != "true":
        _ensure_demo_data()
        if (FRONTEND_DIST / "index.html").exists():
            print("Vulnify is ready. Open  http://127.0.0.1:5001")
        else:
            print("Backend ready on http://127.0.0.1:5001 (frontend not built)")
    app.run(host="0.0.0.0", port=5001, debug=True)
