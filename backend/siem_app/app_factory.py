from flask import Flask
from flask_cors import CORS
import os
from datetime import datetime

from flask_jwt_extended import JWTManager

from .config import apply_openapi_config
from .extensions import api, limiter
from .routes import ALL_BLUEPRINTS
from .auth import auth_bp, init_auth


def _auto_close_normal_incidents(app):
    """Auto-close all Normal traffic incidents at startup (AI_SIEM_PROXY behavior)."""
    with app.app_context():
        try:
            from .db import get_db
            db = get_db()
            # 1. Auto-close all Normal traffic incidents
            db["incidents"].update_many(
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
            # 2. Normalize legacy "SIEM-Proxy" assigned_to → "AI_SIEM_PROXY"
            db["incidents"].update_many(
                {"assigned_to": "SIEM-Proxy"},
                {"$set": {"assigned_to": "AI_SIEM_PROXY", "updated_at": datetime.utcnow()}}
            )
            # 3. Reset any non-Normal unassigned incidents that are incorrectly 'active' back to 'new'
            db["incidents"].update_many(
                {
                    "label": {"$ne": "Normal"},
                    "$or": [
                        {"assigned_to": None},
                        {"assigned_to": ""},
                        {"assigned_to": {"$exists": False}},
                    ],
                    "status": "active",
                },
                {
                    "$set": {
                        "status": "new",
                        "updated_at": datetime.utcnow(),
                    }
                },
            )
        except Exception:
            pass  # Don't block startup if DB unavailable


def create_app():
    app = Flask(__name__)

    # -------------------------
    # CORS (frontend access)
    # -------------------------
    CORS(
        app,
        resources={r"/*": {
            "origins": "*",
            "methods": ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
            "allow_headers": ["Content-Type", "Authorization"],
            "supports_credentials": False,
        }},
    )

    # -------------------------
    # OPENAPI / DOCS
    # -------------------------
    apply_openapi_config(app)

    # -------------------------
    # JWT SETUP
    # -------------------------
    JWTManager(app)
    
    # -------------------------
    # Rate limiter
    # -------------------------
    limiter.init_app(app)  # add after JWTManager(app)

    # -------------------------
    # AUTH SETUP (Google OAuth + email login)
    # -------------------------
    init_auth(app)
    app.register_blueprint(auth_bp)

    # -------------------------
    # API INIT
    # -------------------------
    api.init_app(app)

    for blp in ALL_BLUEPRINTS:
        api.register_blueprint(blp)

    # Auto-close Normal traffic incidents on startup (AI_SIEM-Proxy)
    _auto_close_normal_incidents(app)

    return app