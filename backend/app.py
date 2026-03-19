"""
Flask REST API for SIEM dashboard backend.
- Ingests log entries (POST /ingest) and appends to logs.txt.
- Serves log data for the dashboard (GET /logs).
"""

import json
import os
from datetime import datetime, timedelta

from flask import Flask, request, jsonify
from bson import ObjectId
from pymongo import MongoClient, ReturnDocument

app = Flask(__name__)

REQUIRED_FIELDS = ("source", "message", "level", "timestamp")
LOGS_FILE = "logs.txt"

_mongo_client = None
_db = None


def _serialize_mongo_value(value):
    """Convert MongoDB values to JSON-serializable types."""
    if isinstance(value, ObjectId):
        return str(value)
    if isinstance(value, dict):
        return {k: _serialize_mongo_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_serialize_mongo_value(v) for v in value]
    return value


def _serialize_mongo_doc(doc):
    """Serialize a MongoDB document (including ObjectId)."""
    if doc is None:
        return None
    return _serialize_mongo_value(doc)


def _get_db():
    """Lazily connect to MongoDB using env vars."""
    global _mongo_client, _db

    if _db is not None:
        return _db

    mongo_uri = os.environ.get("MONGO_URI") or os.environ.get("MONGODB_URI")
    if not mongo_uri:
        raise RuntimeError("Missing MONGO_URI (or MONGODB_URI) env var for MongoDB")

    db_name = os.environ.get("DB_NAME")
    if not db_name:
        raise RuntimeError("Missing DB_NAME env var for MongoDB")

    # One client per process is enough; the PyMongo client is thread-safe.
    _mongo_client = MongoClient(mongo_uri)
    _db = _mongo_client[db_name]
    return _db


@app.after_request
def cors_headers(response):
    """Allow the React frontend (different port) to call this API."""
    response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, OPTIONS"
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


@app.route("/api/incidents", methods=["GET"])
def list_incidents():
    """GET /api/incidents - list with optional filters"""
    try:
        db = _get_db()

        status = request.args.get("status")
        severity = request.args.get("severity")
        page = request.args.get("page", default="1")
        limit = request.args.get("limit", default="20")

        try:
            page_i = max(1, int(page))
            limit_i = max(1, int(limit))
        except ValueError:
            return jsonify({"success": False, "error": "Invalid page/limit"}), 400

        query = {}
        if status:
            query["status"] = status
        if severity:
            query["severity"] = severity

        collection = db["incidents"]
        incidents = list(
            collection.find(query).skip((page_i - 1) * limit_i).limit(limit_i)
        )
        total = collection.count_documents(query)

        return (
            jsonify(
                {
                    "success": True,
                    "data": {
                        "incidents": _serialize_mongo_value(incidents),
                        "pagination": {
                            "total": total,
                            "page": page_i,
                            "limit": limit_i,
                            "pages": (total + limit_i - 1) // limit_i,
                        },
                    },
                }
            ),
            200,
        )
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/api/incidents/<id>", methods=["GET"])
def get_incident(id):
    """GET /api/incidents/:id - get single incident by ObjectId"""
    try:
        db = _get_db()
        try:
            object_id = ObjectId(id)
        except Exception:
            return jsonify({"success": False, "message": "Invalid incident id"}), 400

        incident = db["incidents"].find_one({"_id": object_id})
        if not incident:
            return jsonify({"success": False, "message": "Incident not found"}), 404

        return jsonify({"success": True, "data": _serialize_mongo_doc(incident)}), 200
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/api/incidents/<id>/status", methods=["PUT"])
def update_incident_status(id):
    """PUT /api/incidents/:id/status - update status"""
    try:
        db = _get_db()
        try:
            object_id = ObjectId(id)
        except Exception:
            return jsonify({"success": False, "message": "Invalid incident id"}), 400

        body = request.get_json(silent=True) or {}
        status = body.get("status")
        assigned_to = body.get("assigned_to")

        update = {"status": status, "updated_at": datetime.utcnow()}
        if assigned_to is not None:
            update["assigned_to"] = assigned_to

        result = db["incidents"].find_one_and_update(
            {"_id": object_id},
            {"$set": update},
            return_document=ReturnDocument.AFTER,
        )

        # Match your Express behavior: even if not found, return success with `data: null`.
        return (
            jsonify(
                {
                    "success": True,
                    "message": "Incident status updated",
                    "data": _serialize_mongo_doc(result),
                }
            ),
            200,
        )
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/api/incidents/<id>/close", methods=["PUT"])
def close_incident(id):
    """PUT /api/incidents/:id/close - close incident"""
    try:
        db = _get_db()
        try:
            object_id = ObjectId(id)
        except Exception:
            return jsonify({"success": False, "message": "Invalid incident id"}), 400

        body = request.get_json(silent=True) or {}
        status = body.get("status")
        resolution = body.get("resolution")
        resolution_reason = body.get("resolution_reason")
        blocked_ip = body.get("blocked_ip")
        resolved_by = body.get("resolved_by")

        update = {
            "status": status,
            "resolution": resolution,
            "resolution_reason": resolution_reason,
            "blocked_ip": blocked_ip or None,
            "resolved_by": resolved_by,
            "resolved_at": datetime.utcnow(),
            "updated_at": datetime.utcnow(),
        }

        result = db["incidents"].find_one_and_update(
            {"_id": object_id},
            {"$set": update},
            return_document=ReturnDocument.AFTER,
        )

        return (
            jsonify(
                {
                    "success": True,
                    "message": "Incident closed",
                    "data": _serialize_mongo_doc(result),
                }
            ),
            200,
        )
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/api/threat/<ip>", methods=["GET"])
def get_threat(ip):
    """GET /api/threat/:ip - lookup IP"""
    try:
        db = _get_db()
        threat = db["threat_intel"].find_one({"_id": ip})
        if not threat:
            return jsonify({"success": False, "message": "IP not found"}), 404

        return jsonify({"success": True, "data": _serialize_mongo_doc(threat)}), 200
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/api/threat/<ip>/block", methods=["PUT"])
def block_threat(ip):
    """PUT /api/threat/:ip/block - block IP"""
    try:
        db = _get_db()

        body = request.get_json(silent=True) or {}
        blocked_by = body.get("blocked_by")
        blocked_reason = body.get("blocked_reason")

        update = {
            "status": "Blocked",
            "blocked_at": datetime.utcnow(),
            "blocked_by": blocked_by,
            "blocked_reason": blocked_reason,
        }

        result = db["threat_intel"].find_one_and_update(
            {"_id": ip},
            {"$set": update},
            return_document=ReturnDocument.AFTER,
        )

        if not result:
            return jsonify({"success": False, "message": "IP not found"}), 404

        return (
            jsonify(
                {
                    "success": True,
                    "message": "IP blocked successfully",
                    "data": _serialize_mongo_doc(result),
                }
            ),
            200,
        )
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route("/api/stats/dashboard", methods=["GET"])
def dashboard_stats():
    """GET /api/stats/dashboard - summary stats"""
    try:
        db = _get_db()
        incidents = db["incidents"]
        threat_intel = db["threat_intel"]

        total_incidents = incidents.count_documents({})

        by_severity = list(
            incidents.aggregate(
                [{"$group": {"_id": "$severity", "count": {"$sum": 1}}}]
            )
        )
        by_status = list(
            incidents.aggregate([{"$group": {"_id": "$status", "count": {"$sum": 1}}}])
        )
        by_attack_type = list(
            incidents.aggregate([{"$group": {"_id": "$label", "count": {"$sum": 1}}}])
        )

        blocked_ips_count = threat_intel.count_documents({"status": "Blocked"})
        cutoff = datetime.utcnow() - timedelta(hours=24)
        recent_24h = incidents.count_documents({"timestamp": {"$gte": cutoff}})

        return (
            jsonify(
                {
                    "success": True,
                    "data": {
                        "total_incidents": total_incidents,
                        "by_severity": {d["_id"]: d["count"] for d in by_severity},
                        "by_status": {d["_id"]: d["count"] for d in by_status},
                        "by_attack_type": {
                            d["_id"]: d["count"] for d in by_attack_type
                        },
                        "blocked_ips_count": blocked_ips_count,
                        "recent_24h": recent_24h,
                    },
                }
            ),
            200,
        )
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


if __name__ == "__main__":
    # Sample curl to test /ingest:
    # curl -X POST http://127.0.0.1:5000/ingest -H "Content-Type: application/json" -d "{\"source\": \"api\", \"message\": \"User login\", \"level\": \"info\", \"timestamp\": \"2025-02-08T12:00:00Z\"}"
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="0.0.0.0", port=port, debug=True)
