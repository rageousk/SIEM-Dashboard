from flask import Blueprint, request, jsonify
from services.elastic_service import index_log
from services.ml_service import score_event

ingest_bp = Blueprint("ingest", __name__)

@ingest_bp.route("/", methods=["POST"])
def ingest_log():
    log = request.json

    # Fake feature vector for now
    vector = [log.get("bytes", 0), log.get("status", 200)]
    score, prediction = score_event(vector)

    log["anomaly_score"] = score
    log["is_anomaly"] = prediction == -1

    index_log(log)
    return jsonify({"status": "indexed", "score": score})
