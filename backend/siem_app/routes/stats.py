from datetime import datetime, timedelta

from flask.views import MethodView
from flask_smorest import Blueprint
<<<<<<< HEAD
=======
from flask_jwt_extended import jwt_required
>>>>>>> 0129c40 (Added login page with google sign in functionality)

from ..db import get_db
from ..schemas import ApiErrorSchema, DashboardStatsResponseSchema

blp = Blueprint("stats", __name__, url_prefix="/api", description="Dashboard stats APIs")


@blp.route("/stats/dashboard")
class DashboardStatsResource(MethodView):
<<<<<<< HEAD
=======
    @jwt_required()
>>>>>>> 0129c40 (Added login page with google sign in functionality)
    @blp.response(200, DashboardStatsResponseSchema)
    @blp.response(500, ApiErrorSchema)
    def get(self):
        """Aggregated dashboard metrics from incidents and threat_intel."""
        try:
            db = get_db()
            incidents = db["incidents"]
            threat_intel = db["threat_intel"]

            total_incidents = incidents.count_documents({})

            by_severity = list(
                incidents.aggregate(
                    [{"$group": {"_id": "$severity", "count": {"$sum": 1}}}]
                )
            )
            by_status = list(
                incidents.aggregate(
                    [{"$group": {"_id": "$status", "count": {"$sum": 1}}}]
                )
            )
            by_attack_type = list(
                incidents.aggregate(
                    [{"$group": {"_id": "$label", "count": {"$sum": 1}}}]
                )
            )

            blocked_ips_count = threat_intel.count_documents({"status": "Blocked"})
            cutoff = datetime.utcnow() - timedelta(hours=24)
            recent_24h = incidents.count_documents({"timestamp": {"$gte": cutoff}})

            return {
                "success": True,
                "data": {
                    "total_incidents": total_incidents,
                    "by_severity": {d["_id"]: d["count"] for d in by_severity},
                    "by_status": {d["_id"]: d["count"] for d in by_status},
                    "by_attack_type": {d["_id"]: d["count"] for d in by_attack_type},
                    "blocked_ips_count": blocked_ips_count,
                    "recent_24h": recent_24h,
                },
            }
        except Exception as e:
            return {"success": False, "error": str(e)}, 500

