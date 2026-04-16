import os

from flask import Blueprint, jsonify, request, redirect, url_for
from flask_jwt_extended import create_access_token
from authlib.integrations.flask_client import OAuth

auth_bp = Blueprint("auth", __name__)

oauth = OAuth()
google = None

ALLOWED_EMAILS = {
    "klimcz32@students.rowan.edu",
    "kamboj32@students.rowan.edu",
    "garlan83@students.rowan.edu",
    "samada46@rowan.edu",
    "chando44@students.rowan.edu",
}

def init_auth(app):
    global google

    oauth.init_app(app)

    app.secret_key = os.getenv("FLASK_SECRET_KEY", "dev-secret-key")

    google = oauth.register(
        name="google",
        client_id=os.getenv("GOOGLE_CLIENT_ID"),
        client_secret=os.getenv("GOOGLE_CLIENT_SECRET"),
        server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
        client_kwargs={
            "scope": "openid email profile"
        },
    )


@auth_bp.route("/auth/google")
def google_login():
    redirect_uri = url_for("auth.google_callback", _external=True)
    return google.authorize_redirect(redirect_uri)


@auth_bp.route("/auth/google/callback")
def google_callback():
    token = google.authorize_access_token()

    user = token.get("userinfo") or google.parse_id_token(token)

    email = (user.get("email") or "").lower().strip()

    if email not in ALLOWED_EMAILS:
        return jsonify({"error": "Unauthorized email"}), 401

    jwt_token = create_access_token(
        identity=email,
        additional_claims={"email": email},
    )

    # FIX: Use FRONTEND_URL from env instead of hardcoded localhost:3000
    frontend_url = os.getenv("FRONTEND_URL", "http://localhost:5173")
    return redirect(f"{frontend_url}/login?token={jwt_token}")


@auth_bp.route("/auth/login", methods=["POST"])
def email_login():
    """Email-based login — issues a JWT if the email is in the allowlist."""
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").lower().strip()

    if not email:
        return jsonify({"error": "Email is required"}), 400

    if email not in ALLOWED_EMAILS:
        return jsonify({"error": "Unauthorized email"}), 401

    jwt_token = create_access_token(
        identity=email,
        additional_claims={"email": email},
    )

    return jsonify({"token": jwt_token}), 200