from datetime import datetime, timedelta
from flask import jsonify
from flask.views import MethodView
from flask_smorest import Blueprint

from ..db import get_db
from ..ai_utils import get_ai_response
from ..schemas import ApiErrorSchema, ChatRequestSchema, ChatResponseSchema
from ..serialize import serialize_mongo_value

blp = Blueprint("chat", __name__, url_prefix="/api", description="AI Chat APIs")


def query_relevant_data(message: str, db):
    """
    Parse the message and query relevant MongoDB collections based on the schema.
    Returns contextual data to assist with generating responses.
    """
    message_lower = message.lower()
    data = {}
    incidents = db["incidents"]
    threat_intel = db["threat_intel"]

    # Determine time period
    if "24" in message_lower or "day" in message_lower or "hour" in message_lower:
        cutoff = datetime.utcnow() - timedelta(hours=24)
    elif "week" in message_lower:
        cutoff = datetime.utcnow() - timedelta(days=7)
    elif "month" in message_lower:
        cutoff = datetime.utcnow() - timedelta(days=30)
    else:
        cutoff = datetime.utcnow() - timedelta(hours=24)

    # Query for anomalies
    if any(keyword in message_lower for keyword in ["anomal", "anomaly score", "unusual", "detection"]):
        high_anomaly = list(
            incidents.find({"anomaly_score": {"$gte": 0.7}})
            .sort("anomaly_score", -1)
            .limit(10)
        )
        data["anomalies"] = {
            "count": incidents.count_documents({"anomaly_score": {"$gte": 0.7}}),
            "high_risk": serialize_mongo_value(high_anomaly),
        }

    # Query for attack types and threat patterns
    if any(keyword in message_lower for keyword in ["attack", "threat", "pattern", "brute force", "port scan", "exfiltration", "impossible travel", "after hours"]):
        attack_breakdown = list(
            incidents.aggregate([
                {"$group": {
                    "_id": "$label",
                    "count": {"$sum": 1},
                    "avg_priority": {"$avg": "$priority_score"},
                    "avg_risk": {"$avg": "$risk_score"}
                }},
                {"$sort": {"count": -1}}
            ])
        )
        
        # Get specific flags
        flags_data = incidents.aggregate([
            {"$group": {
                "_id": None,
                "brute_force_count": {"$sum": "$flag_brute_force"},
                "port_scan_count": {"$sum": "$flag_port_scan"},
                "exfiltration_count": {"$sum": "$flag_data_exfiltration"},
                "impossible_travel_count": {"$sum": "$flag_impossible_travel"},
                "after_hours_count": {"$sum": "$flag_after_hours"}
            }}
        ])
        flags_list = list(flags_data)
        flags_summary = flags_list[0] if flags_list else {}
        
        data["attacks"] = {
            "by_type": serialize_mongo_value(attack_breakdown),
            "threat_flags": flags_summary,
        }

    # Query for critical/high severity incidents
    if any(keyword in message_lower for keyword in ["critical", "severity", "alert", "high risk"]):
        severity_breakdown = list(
            incidents.aggregate([
                {"$group": {
                    "_id": "$severity",
                    "count": {"$sum": 1}
                }}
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

    # Query for user/source IP based threats
    if any(keyword in message_lower for keyword in ["user", "source ip", "login", "failed login", "account"]):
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

    # Query for blocked/threat IPs
    if any(keyword in message_lower for keyword in ["block", "blocked", "threat intel", "reputation", "ip", "isp"]):
        blocked_count = threat_intel.count_documents({"status": "Blocked"})
        high_risk_ips = list(
            threat_intel.find({"risk_score": {"$gte": 70}})
            .sort("risk_score", -1)
            .limit(10)
        )
        
        threat_type_breakdown = list(
            threat_intel.aggregate([
                {"$group": {
                    "_id": "$threat_type",
                    "count": {"$sum": 1}
                }}
            ])
        )
        
        data["threat_intel"] = {
            "blocked_count": blocked_count,
            "high_risk_ips": serialize_mongo_value(high_risk_ips),
            "threat_types": {d["_id"]: d["count"] for d in threat_type_breakdown},
        }

    # Query for time-based anomalies
    if any(keyword in message_lower for keyword in ["24 hour", "today", "week", "recent", "summary"]):
        recent_incidents = incidents.count_documents({"timestamp": {"$gte": cutoff}})
        incidents_by_hour = list(
            incidents.aggregate([
                {"$group": {
                    "_id": "$hour_of_day",
                    "count": {"$sum": 1}
                }},
                {"$sort": {"_id": 1}}
            ])
        )
        
        data["time_period"] = {
            "period": "last_24h",
            "incident_count": recent_incidents,
            "by_hour": serialize_mongo_value(incidents_by_hour),
        }

    # Query for geographic distribution
    if any(keyword in message_lower for keyword in ["location", "geographic", "country", "city", "region"]):
        geo_distribution = list(
            threat_intel.aggregate([
                {"$group": {
                    "_id": "$location.country",
                    "count": {"$sum": 1},
                    "avg_risk": {"$avg": "$risk_score"}
                }},
                {"$sort": {"count": -1}},
                {"$limit": 10}
            ])
        )
        
        data["geography"] = {
            "top_countries": serialize_mongo_value(geo_distribution),
        }

    # If no specific queries matched, get general dashboard stats
    if not data:
        total_incidents = incidents.count_documents({})
        by_severity = list(
            incidents.aggregate(
                [{"$group": {"_id": "$severity", "count": {"$sum": 1}}}]
            )
        )
        by_label = list(
            incidents.aggregate(
                [{"$group": {"_id": "$label", "count": {"$sum": 1}}}]
            )
        )
        
        data["dashboard"] = {
            "total_incidents": total_incidents,
            "by_severity": {d["_id"]: d["count"] for d in by_severity},
            "by_attack_type": {d["_id"]: d["count"] for d in by_label},
            "blocked_ips": threat_intel.count_documents({"status": "Blocked"}),
        }

    return data


@blp.route("/chat")
class ChatResource(MethodView):
    # WARNING: Do NOT document this with blp! It breaks for whatever reason
    @blp.arguments(ChatRequestSchema)
    @blp.response(200, ChatResponseSchema)
    def post(self, body):
        try:
            message = body.get("message", "").strip()
            incident_context = body.get("incident_context")

            if not message:
                return {"success": False, "error": "Message cannot be empty"}, 400

            db = get_db()
            context_data = query_relevant_data(message, db)
            if incident_context:
                context_data["incident"] = incident_context
            ai_response = get_ai_response(message, context_data)

            return {"success": True, "message": ai_response}

        except ValueError as e:
            error_msg = str(e)
            if "QUOTA_EXHAUSTED" in error_msg:
                return {"success": False, "error": "API quota exhausted."}, 429
            return {"success": False, "error": error_msg}, 500
        except Exception as e:
            error_msg = str(e)
            if "getaddrinfo failed" in error_msg or "Timeout" in error_msg:
                return {"success": False, "error": "Unable to connect to database. Please try again later."}, 500
            return {"success": False, "error": "An error occurred while processing your request."}, 500