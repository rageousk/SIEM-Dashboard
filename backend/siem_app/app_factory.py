from flask import Flask
from flask_cors import CORS

from .config import apply_openapi_config
from .extensions import api
from .routes import ALL_BLUEPRINTS


def create_app():
    app = Flask(__name__)
    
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
    api.init_app(app)

    for blp in ALL_BLUEPRINTS:
        api.register_blueprint(blp)

    return app

