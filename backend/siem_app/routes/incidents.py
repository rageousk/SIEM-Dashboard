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
import os
import json

blp = Blueprint("incidents", __name__, url_prefix="/api", description="Incidents APIs")
IP_DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "..", "ai-model", "data", "ip_reputation_db.json")
try:
    with open(IP_DB_PATH, 'r') as f:
        ip_reputation_db = json.load(f)
except:
    ip_reputation_db = {}

def enrich_incident_with_ip_data(incident, index_offset=0):
    """Add IP location data to an incident."""
    src_ip = incident.get('source_ip')
    if src_ip and src_ip in ip_reputation_db:
        ip_data = ip_reputation_db[src_ip]
        incident['ip_country'] = ip_data.get('country')
        incident['ip_city'] = ip_data.get('city')
        incident['ip_location'] = ip_data.get('location')
        incident['ip_isp'] = ip_data.get('isp')
    
    dst_ip = incident.get('dest_ip')
    if dst_ip and dst_ip in ip_reputation_db:
        ip_data = ip_reputation_db[dst_ip]
        incident['dest_ip_country'] = ip_data.get('country')
        incident['dest_ip_city'] = ip_data.get('city')
    
    # Generate 5-digit sequential incident_id based on database offset
    if not incident.get('incident_id'):
        incident['incident_id'] = str(index_offset + 1).zfill(5)
    
    return incident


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
            # Enrich with IP location data and sequential IDs
            start_offset = (page_i - 1) * limit_i
            incidents = [enrich_incident_with_ip_data(inc, start_offset + idx) for idx, inc in enumerate(incidents)]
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

