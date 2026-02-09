from flask import Blueprint, request, jsonify
from services.elastic_service import search_logs

query_bp = Blueprint("query", __name__)

@query_bp.route("/", methods=["POST"])
def query_logs():
    body = request.json
    result = search_logs(body)
    return jsonify(result)
