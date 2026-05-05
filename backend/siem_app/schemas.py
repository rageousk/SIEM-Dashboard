from marshmallow import Schema, fields


class HealthSchema(Schema):
    status = fields.String(metadata={"example": "ok"})


class LogsResponseSchema(Schema):
    logs = fields.List(
        fields.Raw(metadata={"description": "Parsed JSON objects from logs.txt"})
    )


class IngestRequestSchema(Schema):
    source = fields.String(required=True, metadata={"example": "api"})
    message = fields.String(required=True, metadata={"example": "User login"})
    level = fields.String(required=True, metadata={"example": "info"})
    timestamp = fields.String(required=True, metadata={"example": "2025-02-08T12:00:00Z"})


class IngestSuccessSchema(Schema):
    status = fields.String(metadata={"example": "received"})
    message = fields.String()


class ApiMessageErrorSchema(Schema):
    success = fields.Boolean(metadata={"example": False})
    message = fields.String()


class ApiErrorSchema(Schema):
    success = fields.Boolean(metadata={"example": False})
    error = fields.String()


class PaginationSchema(Schema):
    total = fields.Integer()
    page = fields.Integer()
    limit = fields.Integer()
    pages = fields.Integer()


class IncidentsListDataSchema(Schema):
    incidents = fields.List(fields.Raw(metadata={"description": "Incident documents"}))
    pagination = fields.Nested(PaginationSchema)


class IncidentsCountSchema(Schema):
    count = fields.Integer(metadata={"example": 42})


class IncidentsListResponseSchema(Schema):
    success = fields.Boolean()
    data = fields.Nested(IncidentsListDataSchema)


class ListIncidentsQuerySchema(Schema):
    status = fields.String(required=False)
    severity = fields.String(required=False)
    page = fields.String(load_default="1", metadata={"example": "1"})
    limit = fields.String(load_default="20", metadata={"example": "20"})


class IncidentDocResponseSchema(Schema):
    success = fields.Boolean()
    data = fields.Raw(
        allow_none=True, metadata={"description": "Incident document or null"}
    )


class IncidentStatusUpdateResponseSchema(Schema):
    success = fields.Boolean()
    message = fields.String()
    data = fields.Raw(allow_none=True)


class IncidentCloseResponseSchema(Schema):
    success = fields.Boolean()
    message = fields.String()
    data = fields.Raw(allow_none=True)


class UpdateIncidentStatusSchema(Schema):
    status = fields.String(required=False, allow_none=True)
    assigned_to = fields.String(required=False, allow_none=True)


class CloseIncidentBodySchema(Schema):
    status = fields.String(required=False, allow_none=True)
    resolution = fields.String(required=False, allow_none=True)
    resolution_reason = fields.String(required=False, allow_none=True)
    blocked_ip = fields.String(required=False, allow_none=True)
    resolved_by = fields.String(required=False, allow_none=True)
    comment = fields.String(required=False, allow_none=True)
    classification = fields.String(required=False, allow_none=True)
    incident_name = fields.String(required=False, allow_none=True)
    tags = fields.List(fields.String(), required=False, allow_none=True)
    severity = fields.String(required=False, allow_none=True)
    assigned_to = fields.String(required=False, allow_none=True)


class UnblockIPSuccessSchema(Schema):
    success = fields.Boolean()
    message = fields.String()
    data = fields.Raw(allow_none=True)


class AutoCloseNormalResponseSchema(Schema):
    success = fields.Boolean()
    message = fields.String()
    closed = fields.Integer()


class ThreatDocResponseSchema(Schema):
    success = fields.Boolean()
    data = fields.Raw(allow_none=True, metadata={"description": "Threat intel document"})


class BlockThreatBodySchema(Schema):
    blocked_by = fields.String(required=False, allow_none=True)
    blocked_reason = fields.String(required=False, allow_none=True)


class BlockThreatSuccessSchema(Schema):
    success = fields.Boolean()
    message = fields.String()
    data = fields.Raw(allow_none=True)


class DashboardDataSchema(Schema):
    total_incidents = fields.Integer()
    by_severity = fields.Dict()
    by_status = fields.Dict()
    by_attack_type = fields.Dict()
    blocked_ips_count = fields.Integer()
    recent_24h = fields.Integer()


class DashboardStatsResponseSchema(Schema):
    success = fields.Boolean()
    data = fields.Nested(DashboardDataSchema)


class ChatRequestSchema(Schema):
    message = fields.String(required=True, metadata={"example": "Summarize all threat events from the last 24 hours"})
    incident_context = fields.Dict(load_default=None, metadata={"description": "Optional incident data for context-aware chat"})
    dashboard_context = fields.Dict(load_default=None, metadata={"description": "Live dashboard stats snapshot from the frontend"})
    conversation_history = fields.List(
        fields.Dict(),
        load_default=None,
        metadata={"description": "Prior turns: [{role, content}] last N messages"}
    )


class ChatResponseSchema(Schema):
    success = fields.Boolean()
    message = fields.String(allow_none=True, metadata={"description": "AI assistant response"})
    follow_up_suggestions = fields.List(
        fields.String(),
        load_default=None,
        metadata={"description": "3 contextual follow-up questions generated by the AI"}
    )
