# Read-only Flask app that serves the pipeline results. Run from week2/:
#   .venv/bin/python webapp/app.py
import os
import sys
import ipaddress
from pathlib import Path

from dotenv import load_dotenv
from flask import Flask, jsonify, render_template, request, send_file

sys.path.insert(0, str(Path(__file__).resolve().parent))
import results
import monitor
import runbooks

load_dotenv(Path(__file__).resolve().parents[1] / ".env")

app = Flask(__name__)
# Not used yet (no sessions), so only set it when given. Never printed.
if os.environ.get("FLASK_SECRET_KEY"):
    app.secret_key = os.environ["FLASK_SECRET_KEY"]


def error(message, status):
    return jsonify({"error": message}), status


@app.errorhandler(results.NoResultsError)
def no_results(exc):
    return error("No pipeline results yet: run the pipeline first", 503)


@app.get("/")
def dashboard():
    return render_template("dashboard.html")


@app.get("/api/summary")
def api_summary():
    return jsonify(results.summary(results.load_results()))


@app.get("/api/assets")
def api_assets():
    data = results.load_results()
    return jsonify({"generated_at": data.get("generated_at"),
                    "assets": results.get_assets(data)})


@app.get("/api/findings")
def api_findings():
    data = results.load_results()
    severity = request.args.get("severity")
    confidence = request.args.get("confidence")
    protocol = request.args.get("protocol")
    port_text = request.args.get("port")

    if severity is not None and severity not in results.SEVERITIES:
        return error("Invalid severity", 400)
    if confidence is not None and confidence not in results.CONFIDENCES:
        return error("Invalid confidence", 400)
    if protocol is not None and protocol not in ("tcp", "udp"):
        return error("Invalid protocol", 400)
    port = None
    if port_text is not None:
        try:
            port = int(port_text)
        except ValueError:
            return error("Invalid port: must be an integer", 400)

    found = results.filter_findings(results.get_findings(data), severity, confidence, protocol, port)
    found = results.sort_findings(found)
    index = runbooks.load_index()
    found = [{**f, "runbook": runbooks.runbook_link(f.get("rule"), index)} for f in found]

    return jsonify({"count": len(found), "findings": found})


@app.get("/api/score")
def api_score():
    return jsonify(results.score(results.load_results()))

@app.errorhandler(results.NoEnrichedResultsError)
def no_enriched(exc):
    return error("No enriched results yet: run week 3's enrich.py first", 503)

@app.get("/api/enriched-findings")
def api_enrich():
    ip = request.args.get("ip")
    if ip is not None:
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return error("Invalid Ip", 400)
    view = results.enriched_view(results.load_enriched(), ip)
    if ip and not view["hosts"]:
        return error("No enriched results for that host", 404)
    return jsonify(view)

@app.errorhandler(monitor.NoHistoryError)
def no_history(exc):
    return error("No collector results yet: run the collector first", 503)

@app.get("/api/scores")
def api_scores():
    ip = request.args.get("ip")
    if ip is not None:
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return error("Invalid Ip", 400)
    view = monitor.score_series(monitor.load_history(), ip)
    if view is None:
        return error("No scores results", 404)
    return jsonify(view)

@app.get("/api/changes")
def api_changes():
    return jsonify(monitor.changes(monitor.load_history()))

@app.get("/api/alerts")
def api_alerts():
    status = request.args.get("status")
    if status is not None and status not in monitor.STATUSES:
        return error("Invalid status", 400)

    try:
        limit = int(request.args.get("limit", 20))
    except ValueError:
        return error("Invalid limit: must be an integer", 400)
    if not 1 <= limit <= 200:
        return error("Invalid limit: must be 1-200", 400)

    monitor.load_history()
    return jsonify(monitor.alerts_view(status, limit))


@app.get("/runbooks/<rule>")
def api_runbook(rule):
    path = runbooks.runbook_file(rule, runbooks.load_index())
    if path is None:
        return error("No runbook for that rule", 404)
    resp = send_file(path, mimetype="text/plain")
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


if __name__ == "__main__":
    host = os.environ.get("WEBAPP_HOST") or "127.0.0.1"
    port = int(os.environ.get("WEBAPP_PORT") or 5000)
    app.run(host=host, port=port, debug=False)
