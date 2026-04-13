from datetime import datetime

from bson import ObjectId
from flask.views import MethodView
from flask_smorest import Blueprint
from pymongo import ReturnDocument

from ..db import get_db
from ..schemas import (
    ApiErrorSchema,
    ApiMessageErrorSchema,
    CloseIncidentBodySchema,
    IncidentCloseResponseSchema,
    IncidentDocResponseSchema,
    IncidentStatusUpdateResponseSchema,
    IncidentsListResponseSchema,
    IncidentsCountSchema,
    ListIncidentsQuerySchema,
    UpdateIncidentStatusSchema,
)
from ..serialize import serialize_mongo_doc, serialize_mongo_value

blp = Blueprint("incidents", __name__, url_prefix="/api", description="Incidents APIs")


@blp.route("/incidents")
class IncidentsListResource(MethodView):
    @blp.arguments(ListIncidentsQuerySchema, location="query")
    def get(self, query):
        """List incidents with optional filters and pagination."""
        try:
            db = get_db()
            status = query.get("status")
            severity = query.get("severity")
            page = query.get("page", "1")
            limit = query.get("limit", "20")

            try:
                page_i = max(1, int(page))
                limit_i = max(1, int(limit))
            except (TypeError, ValueError):
                return {"success": False, "error": "Invalid page/limit"}, 400

            q = {}
            if status:
                q["status"] = status
            if severity:
                q["severity"] = severity

            collection = db["incidents"]
            incidents = list(
                collection.find(q).skip((page_i - 1) * limit_i).limit(limit_i)
            )
            total = collection.count_documents(q)

            return {
                "success": True,
                "data": {
                    "incidents": serialize_mongo_value(incidents),
                    "pagination": {
                        "total": total,
                        "page": page_i,
                        "limit": limit_i,
                        "pages": (total + limit_i - 1) // limit_i,
                    },
                },
            }
        except Exception as e:
            return {"success": False, "error": str(e)}, 500


@blp.route("/incidents/count")
class IncidentsCountResource(MethodView):
    @blp.doc(
        summary="Get total incident count",
        description="Returns the total number of incidents in the database"
    )
    @blp.response(200, IncidentsCountSchema)
    def get(self):
        """Get total count of incidents."""
        try:
            db = get_db()
            count = db["incidents"].count_documents({})
            return {"count": count}
        except Exception as e:
            return {"success": False, "error": str(e)}, 500


@blp.route("/test-count")
class TestCountResource(MethodView):
    def get(self):
        """Simple test endpoint that doesn't use MongoDB."""
        return {"test": "ok", "value": 123}


@blp.route("/incidents/<string:incident_id>")
class IncidentDetailResource(MethodView):
    @blp.response(200, IncidentDocResponseSchema)
    @blp.response(400, ApiMessageErrorSchema)
    @blp.response(404, ApiMessageErrorSchema)
    @blp.response(500, ApiErrorSchema)
    def get(self, incident_id):
        """Get one incident by MongoDB ObjectId."""
        try:
            db = get_db()
            try:
                object_id = ObjectId(incident_id)
            except Exception:
                return {"success": False, "message": "Invalid incident id"}, 400

            incident = db["incidents"].find_one({"_id": object_id})
            if not incident:
                return {"success": False, "message": "Incident not found"}, 404

            return {"success": True, "data": serialize_mongo_doc(incident)}
        except Exception as e:
            return {"success": False, "error": str(e)}, 500


@blp.route("/incidents/<string:incident_id>/status")
class IncidentStatusResource(MethodView):
    @blp.arguments(UpdateIncidentStatusSchema)
    @blp.response(200, IncidentStatusUpdateResponseSchema)
    @blp.response(400, ApiMessageErrorSchema)
    @blp.response(500, ApiErrorSchema)
    def put(self, body, incident_id):
        """Update incident status (and optional assignee). Not found returns success with data null."""
        try:
            db = get_db()
            try:
                object_id = ObjectId(incident_id)
            except Exception:
                return {"success": False, "message": "Invalid incident id"}, 400

            status = body.get("status")
            assigned_to = body.get("assigned_to")

            update = {"status": status, "updated_at": datetime.utcnow()}
            if assigned_to is not None:
                update["assigned_to"] = assigned_to

            result = db["incidents"].find_one_and_update(
                {"_id": object_id},
                {"$set": update},
                return_document=ReturnDocument.AFTER,
            )

            return {
                "success": True,
                "message": "Incident status updated",
                "data": serialize_mongo_doc(result),
            }
        except Exception as e:
            return {"success": False, "error": str(e)}, 500


@blp.route("/incidents/<string:incident_id>/close")
class IncidentCloseResource(MethodView):
    @blp.arguments(CloseIncidentBodySchema)
    @blp.response(200, IncidentCloseResponseSchema)
    @blp.response(400, ApiMessageErrorSchema)
    @blp.response(500, ApiErrorSchema)
    def put(self, body, incident_id):
        """Close an incident and set resolution fields."""
        try:
            db = get_db()
            try:
                object_id = ObjectId(incident_id)
            except Exception:
                return {"success": False, "message": "Invalid incident id"}, 400

            update = {
                "status": body.get("status"),
                "resolution": body.get("resolution"),
                "resolution_reason": body.get("resolution_reason"),
                "blocked_ip": body.get("blocked_ip") or None,
                "resolved_by": body.get("resolved_by"),
                "resolved_at": datetime.utcnow(),
                "updated_at": datetime.utcnow(),
            }

            result = db["incidents"].find_one_and_update(
                {"_id": object_id},
                {"$set": update},
                return_document=ReturnDocument.AFTER,
            )

            return {
                "success": True,
                "message": "Incident closed",
                "data": serialize_mongo_doc(result),
            }
        except Exception as e:
            return {"success": False, "error": str(e)}, 500

