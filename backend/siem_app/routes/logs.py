import json

from flask.views import MethodView
from flask_smorest import Blueprint

from ..schemas import (
    HealthSchema,
    IngestRequestSchema,
    IngestSuccessSchema,
    LogsResponseSchema,
)


LOGS_FILE = "logs.txt"

blp = Blueprint("logs", __name__, description="Health checks and file-based logs")


def append_log(log_data):
    """Append a single log entry as a JSON string to logs.txt."""
    with open(LOGS_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(log_data, ensure_ascii=False) + "\n")


@blp.route("/health")
class HealthResource(MethodView):
    @blp.response(200, HealthSchema)
    def get(self):
        """Liveness / health check."""
        return {"status": "ok"}


@blp.route("/logs")
class LogsResource(MethodView):
    @blp.response(200, LogsResponseSchema)
    def get(self):
        """Return log lines from logs.txt (JSON per line), newest last."""
        try:
            with open(LOGS_FILE, "r", encoding="utf-8") as f:
                lines = f.readlines()
        except FileNotFoundError:
            return {"logs": []}

        logs = []
        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                logs.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return {"logs": logs}


@blp.route("/ingest")
class IngestResource(MethodView):
    @blp.arguments(IngestRequestSchema)
    @blp.response(201, IngestSuccessSchema)
    @blp.doc(
        description=(
            "Append one JSON log line to logs.txt. "
            "On write failure, responds with 500 and body `{\\\"error\\\": \\\"...\\\"}`."
        )
    )
    def post(self, body):
        """Ingest a single log entry (append to logs.txt)."""
        try:
            append_log(body)
        except OSError as e:
            return {"error": f"Failed to write log: {e}"}, 500
        return {"status": "received", "message": "Log ingested successfully"}

