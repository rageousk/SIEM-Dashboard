import os

from flask import Blueprint, jsonify, request, redirect, url_for
from flask_jwt_extended import create_access_token
from authlib.integrations.flask_client import OAuth

auth_bp = Blueprint("auth", __name__)

oauth = OAuth()

google = None
microsoft = None

# =========================================================
# ONLY ALLOW THESE SPECIFIC ACCOUNTS
# =========================================================

ALLOWED_EMAILS = {
    "klimcz32@students.rowan.edu",
    "samada46@rowan.edu",
    "kamboj32@students.rowan.edu",
    "chando44@students.rowan.edu",
    "garlan83@students.rowan.edu",
}


def is_allowed_email(email: str) -> bool:
    return (email or "").lower().strip() in ALLOWED_EMAILS


# =========================================================
# INIT AUTH PROVIDERS
# =========================================================

def init_auth(app):
    global google, microsoft

    oauth.init_app(app)

    app.secret_key = os.getenv("FLASK_SECRET_KEY", "dev-secret-key")

    # ---------------- GOOGLE ----------------
    google = oauth.register(
        name="google",
        client_id=os.getenv("GOOGLE_CLIENT_ID"),
        client_secret=os.getenv("GOOGLE_CLIENT_SECRET"),
        server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
        client_kwargs={
            "scope": "openid email profile"
        },
    )

    # ---------------- MICROSOFT ----------------
    microsoft = oauth.register(
        name="microsoft",
        client_id=os.getenv("MICROSOFT_CLIENT_ID"),
        client_secret=os.getenv("MICROSOFT_CLIENT_SECRET"),
        server_metadata_url=(
            "https://login.microsoftonline.com/organizations/v2.0/.well-known/openid-configuration"
        ),
        client_kwargs={
            "scope": "openid email profile"
        },
    )


# =========================================================
# GOOGLE LOGIN
# =========================================================

@auth_bp.route("/auth/google")
def google_login():
    redirect_uri = url_for("auth.google_callback", _external=True)
    return google.authorize_redirect(redirect_uri)


@auth_bp.route("/auth/google/callback")
def google_callback():
    token = google.authorize_access_token()

    user = token.get("userinfo") or google.parse_id_token(token)

    email = (user.get("email") or "").lower().strip()

    if not is_allowed_email(email):
        frontend_url = os.getenv("FRONTEND_URL", "http://localhost:5173")
        return redirect(f"{frontend_url}/login?error=unauthorized")

    jwt_token = create_access_token(
        identity=email,
        additional_claims={"email": email},
    )

    frontend_url = os.getenv("FRONTEND_URL", "http://localhost:5173")
    return redirect(f"{frontend_url}/login?token={jwt_token}")


# =========================================================
# MICROSOFT LOGIN
# =========================================================

@auth_bp.route("/auth/microsoft")
def microsoft_login():
    redirect_uri = url_for("auth.microsoft_callback", _external=True)
    return microsoft.authorize_redirect(redirect_uri)


@auth_bp.route("/auth/microsoft/callback")
def microsoft_callback():
    token = microsoft.authorize_access_token()

    user = token.get("userinfo") or microsoft.parse_id_token(token)

    email = (
        user.get("email")
        or user.get("preferred_username")
        or ""
    ).lower().strip()

    if not is_allowed_email(email):
        frontend_url = os.getenv("FRONTEND_URL", "http://localhost:5173")
        return redirect(f"{frontend_url}/login?error=unauthorized")

    jwt_token = create_access_token(
        identity=email,
        additional_claims={"email": email},
    )

    frontend_url = os.getenv("FRONTEND_URL", "http://localhost:5173")
    return redirect(f"{frontend_url}/login?token={jwt_token}")


# =========================================================
# EMAIL LOGIN (DIRECT)
# =========================================================

@auth_bp.route("/auth/login", methods=["POST"])
def email_login():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").lower().strip()

    if not email:
        return jsonify({"error": "Email is required"}), 400

    if not is_allowed_email(email):
        return jsonify({"error": "Unauthorized email"}), 401

    jwt_token = create_access_token(
        identity=email,
        additional_claims={"email": email},
    )

    return jsonify({"token": jwt_token}), 200