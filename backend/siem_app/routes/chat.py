from datetime import datetime, timedelta
from flask import jsonify, request
from flask.views import MethodView
from flask_smorest import Blueprint
from flask_jwt_extended import jwt_required

from ..db import get_db
from ..ai_utils import get_ai_response
from ..schemas import ApiErrorSchema, ChatRequestSchema, ChatResponseSchema
from ..serialize import serialize_mongo_value

blp = Blueprint("chat", __name__, url_prefix="/api", description="AI Chat APIs")

KEYWORD_MAP = {
    "anomalies": ["anomal", "unusual", "abnormal", "detection"],
    "attacks": ["attack", "threat", "malicious", "exploit", "pattern", "brute", "scan", "exfil"],
    "severity": ["sever", "critical", "high risk", "priority", "alert"],
    "threat_intel": ["ip", "block", "reputation", "blacklist", "intel", "isp"],
    "users_and_ips": ["user", "source", "who", "actor", "login", "account"],
    "time_period": ["time", "period", "when", "range", "hour", "today", "week"],
    "dashboard": ["summar", "overview", "total", "dashboard", "recent"],
}

DEFAULT_SECTIONS = {"dashboard", "severity", "attacks"}


def detect_relevant_sections(message: str) -> set:
    message_lower = message.lower()
    relevant = {
        section
        for section, keywords in KEYWORD_MAP.items()
        if any(kw in message_lower for kw in keywords)
    }
    return relevant or DEFAULT_SECTIONS


def query_relevant_data(message: str, db):
    message_lower = message.lower()
    sections = detect_relevant_sections(message)
    data = {}
    incidents = db["incidents"]
    threat_intel = db["threat_intel"]

    if "24" in message_lower or "day" in message_lower or "hour" in message_lower:
        cutoff = datetime.utcnow() - timedelta(hours=24)
    elif "week" in message_lower:
        cutoff = datetime.utcnow() - timedelta(days=7)
    elif "month" in message_lower:
        cutoff = datetime.utcnow() - timedelta(days=30)
    else:
        cutoff = datetime.utcnow() - timedelta(hours=24)

    if "anomalies" in sections:
        high_anomaly = list(
            incidents.find({"anomaly_score": {"$gte": 0.7}})
            .sort("anomaly_score", -1)
            .limit(10)
        )
        data["anomalies"] = {
            "count": incidents.count_documents({"anomaly_score": {"$gte": 0.7}}),
            "high_risk": serialize_mongo_value(high_anomaly),
        }

    if "attacks" in sections:
        attack_breakdown = list(
            incidents.aggregate([
                {"$group": {
                    "_id": "$label",
                    "count": {"$sum": 1},
                    "avg_priority": {"$avg": "$priority_score"},
                    "avg_risk": {"$avg": "$risk_score"}
                }},
                {"$sort": {"count": -1}},
                {"$limit": 10}
            ])
        )
        flags_list = list(incidents.aggregate([
            {"$group": {
                "_id": None,
                "brute_force_count": {"$sum": "$flag_brute_force"},
                "port_scan_count": {"$sum": "$flag_port_scan"},
                "exfiltration_count": {"$sum": "$flag_data_exfiltration"},
                "impossible_travel_count": {"$sum": "$flag_impossible_travel"},
                "after_hours_count": {"$sum": "$flag_after_hours"}
            }}
        ]))
        data["attacks"] = {
            "by_type": serialize_mongo_value(attack_breakdown),
            "threat_flags": flags_list[0] if flags_list else {},
        }

    if "severity" in sections:
        severity_breakdown = list(
            incidents.aggregate([
                {"$group": {"_id": "$severity", "count": {"$sum": 1}}}
            ])
        )
        critical_incidents = list(
            incidents.find({"severity": {"$in": ["Critical", "High"]}})
            .sort("priority_score", -1)
            .limit(10)
        )
        data["severity"] = {
            "breakdown": {d["_id"]: d["count"] for d in severity_breakdown},
            "critical_incidents": serialize_mongo_value(critical_incidents),
        }

    if "users_and_ips" in sections:
        top_users = list(
            incidents.aggregate([
                {"$group": {
                    "_id": "$user",
                    "incident_count": {"$sum": 1},
                    "avg_anomaly_score": {"$avg": "$anomaly_score"},
                    "failed_logins": {"$sum": "$failed_login_count_1min"}
                }},
                {"$sort": {"incident_count": -1}},
                {"$limit": 10}
            ])
        )
        top_source_ips = list(
            incidents.aggregate([
                {"$group": {
                    "_id": "$source_ip",
                    "incident_count": {"$sum": 1},
                    "destinations": {"$addToSet": "$dest_ip"},
                    "avg_priority_score": {"$avg": "$priority_score"}
                }},
                {"$sort": {"incident_count": -1}},
                {"$limit": 10}
            ])
        )
        data["users_and_ips"] = {
            "top_users": serialize_mongo_value(top_users),
            "top_source_ips": serialize_mongo_value(top_source_ips),
        }

    if "threat_intel" in sections:
        high_risk_ips = list(
            threat_intel.find({"risk_score": {"$gte": 70}})
            .sort("risk_score", -1)
            .limit(10)
        )
        threat_type_breakdown = list(
            threat_intel.aggregate([
                {"$group": {"_id": "$threat_type", "count": {"$sum": 1}}}
            ])
        )
        data["threat_intel"] = {
            "blocked_count": threat_intel.count_documents({"status": "Blocked"}),
            "high_risk_ips": serialize_mongo_value(high_risk_ips),
            "threat_types": {d["_id"]: d["count"] for d in threat_type_breakdown},
        }

    if "time_period" in sections:
        data["time_period"] = {
            "period": "last_24h",
            "incident_count": incidents.count_documents({"timestamp": {"$gte": cutoff}}),
            "by_hour": serialize_mongo_value(list(
                incidents.aggregate([
                    {"$group": {"_id": "$hour_of_day", "count": {"$sum": 1}}},
                    {"$sort": {"_id": 1}},
                    {"$limit": 24}
                ])
            )),
        }

    if "dashboard" in sections:
        by_severity = list(incidents.aggregate([{"$group": {"_id": "$severity", "count": {"$sum": 1}}}]))
        by_label = list(incidents.aggregate([{"$group": {"_id": "$label", "count": {"$sum": 1}}}]))
        data["dashboard"] = {
            "total_incidents": incidents.count_documents({}),
            "by_severity": {d["_id"]: d["count"] for d in by_severity},
            "by_attack_type": {d["_id"]: d["count"] for d in by_label},
            "blocked_ips": threat_intel.count_documents({"status": "Blocked"}),
        }

    return data


@blp.route("/chat")
class ChatResource(MethodView):
    @jwt_required()
    @blp.arguments(ChatRequestSchema)
    @blp.response(200, ChatResponseSchema)
    def post(self, body):
        try:
            message = body.get("message", "").strip()
            incident_context = body.get("incident_context")

            if not message:
                return {"success": False, "error": "Message cannot be empty"}, 400

            forwarded_for = request.headers.get("X-Forwarded-For")
            client_ip = forwarded_for.split(",")[0].strip() if forwarded_for else (request.remote_addr or "unknown")

            db = get_db()
            context_data = query_relevant_data(message, db)
            if incident_context:
                context_data["incident"] = incident_context
            ai_response = get_ai_response(message, context_data, client_ip)

            return {"success": True, "message": ai_response}

        except ValueError as e:
            error_msg = str(e)
            if "QUOTA_EXHAUSTED" in error_msg:
                return {"success": False, "error": "Service is temporarily unavailable. Please try again later."}, 429
            if "RATE_LIMITED" in error_msg:
                return {"success": False, "error": "Too many requests. Please wait before sending more messages."}, 429
            if "TIMEOUT" in error_msg:
                return {"success": False, "error": "Request timed out. Please try again."}, 504
            return {"success": False, "error": "An error occurred. Please try again."}, 500
        except Exception:
            return {"success": False, "error": "An unexpected error occurred."}, 500