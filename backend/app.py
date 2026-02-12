"""
Flask REST API for SIEM dashboard backend.
- Ingests log entries (POST /ingest) and appends to logs.txt.
- Serves log data for the dashboard (GET /logs).
"""

import json
from flask import Flask, request, jsonify

app = Flask(__name__)

REQUIRED_FIELDS = ("source", "message", "level", "timestamp")
LOGS_FILE = "logs.txt"


@app.after_request
def cors_headers(response):
    """Allow the React frontend (different port) to call this API."""
    response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type"
    return response


def validate_log_data(data):
    """
    Validate that data is a dict with required string fields.
    Returns (is_valid, error_message).
    """
    if not isinstance(data, dict):
        return False, "Request body must be a JSON object"

    for field in REQUIRED_FIELDS:
        if field not in data:
            return False, f"Missing required field: '{field}'"
        if not isinstance(data[field], str):
            return False, f"Field '{field}' must be a string"

    return True, None


def append_log(log_data):
    """Append a single log entry as a JSON string to logs.txt."""
    with open(LOGS_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(log_data, ensure_ascii=False) + "\n")


@app.route("/ingest", methods=["POST"])
def ingest():
    """
    Ingest a log entry. Expects JSON with: source, message, level, timestamp (all strings).
    """
    if not request.is_json:
        return jsonify({"error": "Content-Type must be application/json"}), 400

    data = request.get_json(silent=True)
    if data is None:
        return jsonify({"error": "Invalid or empty JSON body"}), 400

    valid, error = validate_log_data(data)
    if not valid:
        return jsonify({"error": error}), 400

    try:
        append_log(data)
    except OSError as e:
        return jsonify({"error": f"Failed to write log: {e}"}), 500

    return jsonify({"status": "received", "message": "Log ingested successfully"}), 201


@app.route("/logs", methods=["GET"])
def get_logs():
    """
    Return recent log entries for the dashboard.
    Reads from logs.txt (one JSON object per line). Returns newest last.
    """
    try:
        with open(LOGS_FILE, "r", encoding="utf-8") as f:
            lines = f.readlines()
    except FileNotFoundError:
        return jsonify({"logs": []}), 200
    logs = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            logs.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return jsonify({"logs": logs}), 200


@app.route("/health", methods=["GET"])
def health():
    """Simple health check."""
    return jsonify({"status": "ok"}), 200


if __name__ == "__main__":
    # Sample curl to test /ingest:
    # curl -X POST http://127.0.0.1:5000/ingest -H "Content-Type: application/json" -d "{\"source\": \"api\", \"message\": \"User login\", \"level\": \"info\", \"timestamp\": \"2025-02-08T12:00:00Z\"}"
    app.run(debug=True)
