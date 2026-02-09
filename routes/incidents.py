from flask import Blueprint, jsonify
from services.elastic_service import search_logs

incidents_bp = Blueprint("incidents", __name__)

@incidents_bp.route("/", methods=["GET"])
def get_incidents():
    body = {
        "query": {
            "term": {"is_anomaly": True}
        }
    }
    result = search_logs(body)
    return jsonify(result)
