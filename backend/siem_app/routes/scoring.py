from flask import request, jsonify
from flask.views import MethodView
from flask_smorest import Blueprint
from ..scorer import score_log, score_batch
from ..schemas import ApiErrorSchema

# Define the Blueprint
blp = Blueprint("scoring", __name__, url_prefix="/api", description="ML Scoring APIs")


@blp.route("/score")
class ScoringResource(MethodView):
    def post(self):
        """Score a single log entry using ML model."""
        try:
            data = request.json
            result = score_log(data)
            return jsonify(result)
        except Exception as e:
            return jsonify({"error": str(e)}), 400


@blp.route("/score/batch")
class BatchScoringResource(MethodView):
    def post(self):
        """Score multiple log entries at once."""
        try:
            logs = request.json.get('logs', [])
            results = score_batch(logs)
            return jsonify({"results": results})
        except Exception as e:
            return jsonify({"error": str(e)}), 400
