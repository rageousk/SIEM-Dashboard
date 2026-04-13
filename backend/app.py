"""
Flask REST API for SIEM dashboard backend.

This file is intentionally small: it creates the app via an app-factory and runs it.
Routes/schemas/config live under `backend/siem_app/`.
"""

import os
import sys
from dotenv import load_dotenv

# Load environment variables from .env file BEFORE anything else
load_dotenv()

# Ensure the current directory is in the path so 'siem_app' can be imported
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

try:
    from siem_app import create_app
except ImportError as e:
    print(f"Error: Could not import 'siem_app'. Ensure the directory exists and contains an __init__.py file.")
    print(f"Details: {e}")
    sys.exit(1)

app = create_app()

if __name__ == "__main__":
    # OpenAPI UI: http://127.0.0.1:5000/docs
    # OpenAPI JSON: http://127.0.0.1:5000/openapi.json
    
    # Check for PORT environment variable (useful for deployment), default to 5000
    port = int(os.environ.get("PORT", 5000))
    
    print(f"Starting SIEM Dashboard Backend on port {port}...")
    app.run(host="0.0.0.0", port=port, debug=True)