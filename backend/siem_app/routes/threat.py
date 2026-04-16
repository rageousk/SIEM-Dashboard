from datetime import datetime

from flask.views import MethodView
from flask_smorest import Blueprint
<<<<<<< HEAD
=======
from flask_jwt_extended import jwt_required
>>>>>>> 0129c40 (Added login page with google sign in functionality)
from pymongo import ReturnDocument

from ..db import get_db
from ..schemas import (
    ApiErrorSchema,
    ApiMessageErrorSchema,
    BlockThreatBodySchema,
    BlockThreatSuccessSchema,
    ThreatDocResponseSchema,
)
from ..serialize import serialize_mongo_doc

blp = Blueprint(
    "threat", __name__, url_prefix="/api", description="Threat intel APIs"
)


@blp.route("/threat-intel")
class ThreatIntelListResource(MethodView):
<<<<<<< HEAD
=======
    @jwt_required()
>>>>>>> 0129c40 (Added login page with google sign in functionality)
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
<<<<<<< HEAD
=======
    @jwt_required()
>>>>>>> 0129c40 (Added login page with google sign in functionality)
    @blp.response(200)
    @blp.response(404, ApiMessageErrorSchema)
    @blp.response(500, ApiErrorSchema)
    def get(self, ip):
        """Get full IP info from threat_intel collection."""
        try:
            db = get_db()
            threat = db["threat_intel"].find_one({"_id": ip})
            if not threat:
                return {"success": False, "message": "IP not found"}, 404
            
            return serialize_mongo_doc(threat)
        except Exception as e:
            return {"success": False, "error": str(e)}, 500


@blp.route("/threat/<string:ip>")
class ThreatDetailResource(MethodView):
<<<<<<< HEAD
=======
    @jwt_required()
>>>>>>> 0129c40 (Added login page with google sign in functionality)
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

            return {"success": True, "data": serialize_mongo_doc(threat)}
        except Exception as e:
            return {"success": False, "error": str(e)}, 500


@blp.route("/threat/<string:ip>/block")
class ThreatBlockResource(MethodView):
<<<<<<< HEAD
=======
    @jwt_required()
>>>>>>> 0129c40 (Added login page with google sign in functionality)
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

