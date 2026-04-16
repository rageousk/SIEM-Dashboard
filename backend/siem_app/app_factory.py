<<<<<<< HEAD
from flask import Flask
from flask_cors import CORS

=======
import os

from flask import Flask
from flask_cors import CORS
from flask_jwt_extended import JWTManager

from .auth import auth_bp, init_auth
>>>>>>> 0129c40 (Added login page with google sign in functionality)
from .config import apply_openapi_config
from .extensions import api
from .routes import ALL_BLUEPRINTS


def create_app():
    app = Flask(__name__)
<<<<<<< HEAD
    
    # Enable CORS for all routes
    CORS(app, resources={
        r"/*": {
            "origins": "*",
            "methods": ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
            "allow_headers": ["Content-Type", "Authorization"],
            "supports_credentials": False
        }
    })
    
    apply_openapi_config(app)
=======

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
    # AUTH SETUP (Google OAuth + email login)
    # -------------------------
    init_auth(app)

    # -------------------------
    # REGISTER ROUTES
    # -------------------------
    app.register_blueprint(auth_bp)

>>>>>>> 0129c40 (Added login page with google sign in functionality)
    api.init_app(app)

    for blp in ALL_BLUEPRINTS:
        api.register_blueprint(blp)

<<<<<<< HEAD
    return app

=======
    return app
>>>>>>> 0129c40 (Added login page with google sign in functionality)
