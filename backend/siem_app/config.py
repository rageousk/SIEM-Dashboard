<<<<<<< HEAD
=======
import os

>>>>>>> 0129c40 (Added login page with google sign in functionality)
def apply_openapi_config(app):
    app.config.update(
        API_TITLE="Cyberpunks SIEM API",
        API_VERSION="v1",
        OPENAPI_VERSION="3.0.3",
        OPENAPI_URL_PREFIX="/",
        OPENAPI_SWAGGER_UI_PATH="/docs",
        OPENAPI_SWAGGER_UI_URL="https://cdn.jsdelivr.net/npm/swagger-ui-dist/",
<<<<<<< HEAD
=======
        JWT_SECRET_KEY=os.getenv('JWT_SECRET_KEY', 'change-this-secret'),
        SECRET_KEY=os.getenv('FLASK_SECRET_KEY', 'change-this-secret'),
        FRONTEND_URL=os.getenv('FRONTEND_URL', 'http://localhost:5173'),
        OIDC_ISSUER=os.getenv('OIDC_ISSUER', ''),
        OIDC_CLIENT_ID=os.getenv('OIDC_CLIENT_ID', ''),
        OIDC_CLIENT_SECRET=os.getenv('OIDC_CLIENT_SECRET', ''),
>>>>>>> 0129c40 (Added login page with google sign in functionality)
        API_SPEC_OPTIONS={
            "info": {
                "description": (
                    "REST API for the SIEM dashboard: logs, incidents, threat intel, and stats. "
                    "Mongo-backed routes require MONGO_URI (or MONGODB_URI) and DB_NAME."
                ),
            }
        },
    )

