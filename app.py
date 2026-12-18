from __future__ import annotations

import os
from pathlib import Path
from flask import Flask, jsonify, render_template, request, send_file
from werkzeug.exceptions import RequestEntityTooLarge

from phishguard.analysis import analyze_email, analyze_url, normalize_url
from phishguard.reports import build_report
from phishguard.storage import delete_scan, get_scan, init_db, list_scans, save_scan, stats
from phishguard.threat import check_virustotal

ROOT = Path(__file__).resolve().parent
app = Flask(__name__)
app.config.update(
    MAX_CONTENT_LENGTH=64 * 1024,
    JSON_SORT_KEYS=False,
    DATABASE_PATH=os.environ.get("PHISHGUARD_DB", str(ROOT / "instance" / "phishguard.sqlite3")),
)
Path(app.config["DATABASE_PATH"]).parent.mkdir(parents=True, exist_ok=True)
init_db(app.config["DATABASE_PATH"])


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/manus-routes.json")
def route_manifest():
    return send_file(ROOT / "public" / "manus-routes.json", mimetype="application/json")


@app.get("/api/health")
@app.get("/_app/health")
def health():
    return jsonify({"ok": True, "service": "PhishGuard"})


def payload():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return None
    return data


@app.post("/api/scan/url")
def scan_url():
    data = payload()
    if data is None:
        return jsonify({"error": "Send a JSON object containing a URL."}), 400
    text = data.get("url", "")
    if not isinstance(text, str) or not text.strip():
        return jsonify({"error": "Enter a URL to analyze."}), 400
    if len(text) > 4096:
        return jsonify({"error": "URL is too long. Use 4,096 characters or fewer."}), 400
    try:
        result = analyze_url(text.strip(), domain_lookup=True)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    scan_id = save_scan(app.config["DATABASE_PATH"], "url", result["input"], result)
    return jsonify({"id": scan_id, "result": result})


@app.post("/api/scan/email")
def scan_email():
    data = payload()
    if data is None:
        return jsonify({"error": "Send a JSON object containing email content."}), 400
    text = data.get("email", "")
    if not isinstance(text, str) or not text.strip():
        return jsonify({"error": "Paste an email subject and/or message body to analyze."}), 400
    if len(text) > 30000:
        return jsonify({"error": "Email content is too long. Use 30,000 characters or fewer."}), 400
    result = analyze_email(text.strip())
    scan_id = save_scan(app.config["DATABASE_PATH"], "email", result["input"], result)
    return jsonify({"id": scan_id, "result": result})


@app.get("/api/history")
def history():
    return jsonify({"items": list_scans(app.config["DATABASE_PATH"], limit=100)})


@app.get("/api/history/<int:scan_id>")
def history_item(scan_id: int):
    item = get_scan(app.config["DATABASE_PATH"], scan_id)
    if not item:
        return jsonify({"error": "Scan not found."}), 404
    return jsonify(item)


@app.delete("/api/history/<int:scan_id>")
def history_delete(scan_id: int):
    if not delete_scan(app.config["DATABASE_PATH"], scan_id):
        return jsonify({"error": "Scan not found."}), 404
    return jsonify({"deleted": True})


@app.get("/api/stats")
def dashboard_stats():
    return jsonify(stats(app.config["DATABASE_PATH"]))


@app.get("/api/reports/<int:scan_id>.pdf")
def report(scan_id: int):
    item = get_scan(app.config["DATABASE_PATH"], scan_id)
    if not item:
        return jsonify({"error": "Scan not found."}), 404
    pdf = build_report(item)
    return send_file(pdf, mimetype="application/pdf", as_attachment=True,
                     download_name=f"phishguard-report-{scan_id}.pdf")


@app.post("/api/virustotal")
def virustotal():
    data = payload()
    if data is None:
        return jsonify({"error": "Send a JSON object containing a URL."}), 400
    text = data.get("url", "")
    key = request.headers.get("X-VirusTotal-API-Key", "").strip()
    if not isinstance(text, str) or not text.strip():
        return jsonify({"error": "Enter a URL to check."}), 400
    if not key or len(key) > 300:
        return jsonify({"error": "Enter a valid VirusTotal API key for this lookup."}), 400
    try:
        safe_url, _, _ = normalize_url(text.strip())
        result = check_virustotal(safe_url, key)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception:
        # Do not echo request headers or user-supplied API keys in errors.
        return jsonify({"error": "VirusTotal could not be reached. Check your connection and try again."}), 502
    return jsonify(result)


@app.errorhandler(RequestEntityTooLarge)
def too_large(_error):
    return jsonify({"error": "Request is too large."}), 413


@app.errorhandler(500)
def internal_error(_error):
    return jsonify({"error": "An unexpected server error occurred. Your API key is not stored."}), 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "3000")), debug=False)
