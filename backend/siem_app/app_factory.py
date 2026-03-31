from flask import Flask

from .config import apply_openapi_config
from .extensions import api
from .routes import ALL_BLUEPRINTS


def create_app():
    app = Flask(__name__)
    apply_openapi_config(app)
    api.init_app(app)

    @app.after_request
    def cors_headers(response):
        response.headers["Access-Control-Allow-Origin"] = "*"
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, OPTIONS"
        response.headers["Access-Control-Allow-Headers"] = "Content-Type"
        return response

    for blp in ALL_BLUEPRINTS:
        api.register_blueprint(blp)

    return app

