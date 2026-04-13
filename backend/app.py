"""
Flask REST API for SIEM dashboard backend.

This file is intentionally small: it creates the app via an app-factory and runs it.
Routes/schemas/config live under `backend/siem_app/`.
"""

import os

from siem_app import create_app

app = create_app()


if __name__ == "__main__":
    # OpenAPI UI: http://127.0.0.1:5000/docs
    # OpenAPI JSON: http://127.0.0.1:5000/openapi.json
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="0.0.0.0", port=port, debug=True)
"""
Flask REST API for SIEM dashboard backend.

This file is intentionally small: it creates the app via an app-factory and runs it.
Routes/schemas/config live under `backend/siem_app/`.
"""

import os

from siem_app import create_app

app = create_app()


if __name__ == "__main__":
    # OpenAPI UI: http://127.0.0.1:5000/docs
    # OpenAPI JSON: http://127.0.0.1:5000/openapi.json
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="0.0.0.0", port=port, debug=True)