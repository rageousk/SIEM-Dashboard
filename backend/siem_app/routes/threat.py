from datetime import datetime
import os
import json

from flask.views import MethodView
from flask_smorest import Blueprint
from flask_jwt_extended import jwt_required
from pymongo import ReturnDocument

from ..db import get_db
from ..schemas import (
    ApiErrorSchema,
    ApiMessageErrorSchema,
    BlockThreatBodySchema,
    BlockThreatSuccessSchema,
    ThreatDocResponseSchema,
    UnblockIPSuccessSchema,
)

# Fallback: load ip_reputation_db.json for when MongoDB doesn't have the IP
_JSON_PATH = os.path.join(
    os.path.dirname(os.path.dirname(__file__)), "..", "ai-model", "data", "ip_reputation_db.json"
)
try:
    with open(_JSON_PATH, "r") as _f:
        _IP_REPUTATION_DB = json.load(_f)
except Exception:
    _IP_REPUTATION_DB = {}
from ..serialize import serialize_mongo_doc

blp = Blueprint(
    "threat", __name__, url_prefix="/api", description="Threat intel APIs"
)


@blp.route("/threat-intel")
class ThreatIntelListResource(MethodView):
    @jwt_required()
    def get(self):
        """Get all threat intel entries from MongoDB."""
        try:
            db = get_db()
            threat_intel = db["threat_intel"].find({})
            return serialize_mongo_doc(list(threat_intel))
        except Exception as e:
            return {"success": False, "error": str(e)}, 500


@blp.route("/ip-info/<string:ip>")
class IPInfoResource(MethodView):
    # No auth required — IP reputation is non-sensitive, public threat intelligence
    def get(self, ip):
        """Get full IP info from threat_intel collection, with JSON file fallback."""
        try:
            db = get_db()
            threat = db["threat_intel"].find_one({"_id": ip})

            if threat:
                from ..serialize import serialize_mongo_doc
                return serialize_mongo_doc(threat)

            # Fallback: try ip_reputation_db.json directly
            if ip in _IP_REPUTATION_DB:
                entry = dict(_IP_REPUTATION_DB[ip])
                entry["ip"] = ip
                return entry

            return {"success": False, "message": "IP not found"}, 404

        except Exception as e:
            return {"success": False, "error": str(e)}, 500


@blp.route("/threat/<string:ip>")
class ThreatDetailResource(MethodView):
    @jwt_required()
    @blp.response(200, ThreatDocResponseSchema)
    @blp.response(404, ApiMessageErrorSchema)
    @blp.response(500, ApiErrorSchema)
    def get(self, ip):
        """Look up threat intel for an IP (_id in threat_intel collection)."""
        try:
            db = get_db()
            threat = db["threat_intel"].find_one({"_id": ip})

            if not threat:
                return {"success": False, "message": "IP not found"}, 404

            return {
                "success": True,
                "data": serialize_mongo_doc(threat),
            }

        except Exception as e:
            return {"success": False, "error": str(e)}, 500


@blp.route("/threat/<string:ip>/block")
class ThreatBlockResource(MethodView):
    @jwt_required()
    @blp.arguments(BlockThreatBodySchema)
    @blp.response(200, BlockThreatSuccessSchema)
    @blp.response(404, ApiMessageErrorSchema)
    @blp.response(500, ApiErrorSchema)
    def put(self, body, ip):
        """Mark an IP as blocked in threat_intel."""
        try:
            db = get_db()

            update = {
                "status": "Blocked",
                "blocked_at": datetime.utcnow(),
                "blocked_by": body.get("blocked_by"),
                "blocked_reason": body.get("blocked_reason"),
            }

            result = db["threat_intel"].find_one_and_update(
                {"_id": ip},
                {"$set": update},
                return_document=ReturnDocument.AFTER,
            )

            if not result:
                return {"success": False, "message": "IP not found"}, 404

            return {
                "success": True,
                "message": "IP blocked successfully",
                "data": serialize_mongo_doc(result),
            }

        except Exception as e:
            return {"success": False, "error": str(e)}, 500


@blp.route("/threat/<string:ip>/unblock")
class ThreatUnblockResource(MethodView):
    @jwt_required()
    @blp.response(200, UnblockIPSuccessSchema)
    @blp.response(404, ApiMessageErrorSchema)
    @blp.response(500, ApiErrorSchema)
    def put(self, ip):
        """Remove blocked status from an IP in threat_intel."""
        try:
            db = get_db()

            result = db["threat_intel"].find_one_and_update(
                {"_id": ip},
                {
                    "$set": {"status": "Active"},
                    "$unset": {"blocked_at": "", "blocked_by": "", "blocked_reason": ""},
                },
                return_document=ReturnDocument.AFTER,
            )

            if not result:
                return {"success": False, "message": "IP not found"}, 404

            return {
                "success": True,
                "message": "IP unblocked successfully",
                "data": serialize_mongo_doc(result),
            }

        except Exception as e:
            return {"success": False, "error": str(e)}, 500