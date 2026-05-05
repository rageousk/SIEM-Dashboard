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
    IncidentsCountSchema,
    ListIncidentsQuerySchema,
    UpdateIncidentStatusSchema,
    AutoCloseNormalResponseSchema,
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

def enrich_incident_with_ip_data(incident):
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
    
    # Generate 5-digit sequential incident_id if missing, then persist it to MongoDB
    if not incident.get('incident_id'):
        db = get_db()
        total = db['incidents'].count_documents({})
        new_id = str(total + 1).zfill(5)
        incident['incident_id'] = new_id
        if incident.get('_id'):
            try:
                db['incidents'].update_one(
                    {'_id': incident['_id']},
                    {'$set': {'incident_id': new_id}},
                )
            except Exception:
                pass  # non-critical — display still works
    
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
            incidents = [enrich_incident_with_ip_data(inc) for inc in incidents]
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

            status = body.get("status") or None   # treat empty string as None
            assigned_to = body.get("assigned_to")

            # Fetch current incident for business-rule checks
            current = db["incidents"].find_one({"_id": object_id})
            if not current:
                return {"success": True, "message": "Incident not found", "data": None}

            update = {"updated_at": datetime.utcnow()}

            # Determine the effective assignee after this update
            if assigned_to is not None:
                effective_assignee = assigned_to  # may be "" (unassigning)
            else:
                effective_assignee = current.get("assigned_to") or ""

            # Rule: cannot set status to 'active' if there is no assignee
            if status == "active" and not effective_assignee:
                return {
                    "success": False,
                    "message": "Cannot set status to Active without assigning to someone first",
                }, 400

            # Rule: 'closed' status is reserved for AI_SIEM_PROXY (Normal traffic only)
            if status == "closed":
                return {
                    "success": False,
                    "message": "Closed status is reserved for AI_SIEM_PROXY (Normal traffic auto-close only)",
                }, 400

            # Apply explicit status if provided
            if status:
                update["status"] = status

            # Apply assignee update
            if assigned_to is not None:
                update["assigned_to"] = assigned_to
                current_status = current.get("status") or "new"  # treat None/null as 'new'
                # Auto-promote: assigning someone to a 'new' (or unset) incident → set active
                if assigned_to and not status and current_status == "new":
                    update["status"] = "active"
                # Auto-demote: removing assignee from an 'active' or 'resolved' incident → reset to new
                if not assigned_to and not status and current_status in ("active", "resolved"):
                    update["status"] = "new"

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
                "comment": body.get("comment"),
                "classification": body.get("classification"),
                "tags": body.get("tags") or [],
                "resolved_at": datetime.utcnow(),
                "updated_at": datetime.utcnow(),
            }
            # Allow overriding severity, name, assignee from manage panel
            if body.get("incident_name"):
                update["incident_name"] = body.get("incident_name")
            if body.get("severity"):
                update["severity"] = body.get("severity")
            if body.get("assigned_to") is not None:
                update["assigned_to"] = body.get("assigned_to")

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


@blp.route("/incidents/auto-close-normal")
class IncidentAutoCloseNormalResource(MethodView):
    @blp.response(200, AutoCloseNormalResponseSchema)
    def post(self):
        """Auto-close all Normal traffic incidents (label=Normal). Called by AI_SIEM_PROXY."""
        try:
            db = get_db()
            result = db["incidents"].update_many(
                {
                    "label": "Normal",
                    "status": {"$nin": ["closed", "resolved"]},
                },
                {
                    "$set": {
                        "status": "closed",
                        "assigned_to": "AI_SIEM_PROXY",
                        "resolution": "Auto-closed: Expected activity",
                        "resolution_reason": "Normal",
                        "classification": "Informational, expected activity - Confirmed activity",
                        "comment": "Automatically closed by AI_SIEM_PROXY. Normal traffic — expected activity, no threat detected.",
                        "resolved_by": "AI_SIEM_PROXY",
                        "resolved_at": datetime.utcnow(),
                        "updated_at": datetime.utcnow(),
                    }
                },
            )
            return {
                "success": True,
                "message": f"Auto-closed {result.modified_count} Normal traffic incidents",
                "closed": result.modified_count,
            }
        except Exception as e:
            return {"success": False, "error": str(e)}, 500

