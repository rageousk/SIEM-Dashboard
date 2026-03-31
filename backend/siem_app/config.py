def apply_openapi_config(app):
    app.config.update(
        API_TITLE="Cyberpunks SIEM API",
        API_VERSION="v1",
        OPENAPI_VERSION="3.0.3",
        OPENAPI_URL_PREFIX="/",
        OPENAPI_SWAGGER_UI_PATH="/docs",
        OPENAPI_SWAGGER_UI_URL="https://cdn.jsdelivr.net/npm/swagger-ui-dist/",
        API_SPEC_OPTIONS={
            "info": {
                "description": (
                    "REST API for the SIEM dashboard: logs, incidents, threat intel, and stats. "
                    "Mongo-backed routes require MONGO_URI (or MONGODB_URI) and DB_NAME."
                ),
            }
        },
    )

