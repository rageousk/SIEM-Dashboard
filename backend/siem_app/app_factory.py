from flask import Flask
from flask_cors import CORS
import os

from flask_jwt_extended import JWTManager

from .config import apply_openapi_config
from .extensions import api, limiter
from .routes import ALL_BLUEPRINTS
from .auth import auth_bp, init_auth


def create_app():
    app = Flask(__name__)

    # -------------------------
    # SECURITY / CONFIG
    # -------------------------
    app.config["JWT_SECRET_KEY"] = os.getenv("JWT_SECRET_KEY", "dev-secret-change-me")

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

    return app