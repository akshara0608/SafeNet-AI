"""
SafeNet-AI accounts and authentication

Two ways to authenticate a request:
1. Dashboard: a signed session cookie set at login (Flask session).
   State-changing requests (anything but GET/HEAD/OPTIONS) made with the
   cookie must also send the header "X-SafeNet-Request: 1". Browsers do
   not let other sites add custom headers without a CORS preflight, which
   this app never allows, so this blocks cross-site request forgery.
2. Extension and scripts: "Authorization: Bearer <token>". Each user has
   at most one token; only its sha256 is stored, the token itself is
   shown once when generated.
"""

import hashlib
import re
import secrets
from datetime import datetime, timezone
from functools import wraps

from flask import g, jsonify, request, session
from werkzeug.security import check_password_hash, generate_password_hash

import db


CSRF_HEADER = "X-SafeNet-Request"
SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
TOKEN_PREFIX = "sn_"

EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,}$")
MIN_PASSWORD = 8
MAX_PASSWORD = 128

# Compared against when the email is unknown, so a login attempt takes
# about the same time whether or not the account exists.
_DUMMY_HASH = generate_password_hash(secrets.token_hex(16))


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _hash_token(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _public(user):
    return {
        "id": user["id"],
        "email": user["email"],
        "created_at": user["created_at"],
        "has_token": bool(user.get("token_hash")),
    }


# ============================================================
# ACCOUNTS
# ============================================================

def normalize_email(email):
    email = (email or "").strip().lower()

    if not EMAIL_RE.match(email):
        raise ValueError("Enter a valid email address")

    return email


def check_password(password):
    if not isinstance(password, str):
        raise ValueError("Password is required")

    if not MIN_PASSWORD <= len(password) <= MAX_PASSWORD:
        raise ValueError(
            f"Password must be {MIN_PASSWORD} to {MAX_PASSWORD} characters"
        )

    return password


def create_user(email, password):
    """Create an account. Raises ValueError on bad input or duplicate email."""

    email = normalize_email(email)
    password = check_password(password)

    try:
        db.execute(
            "INSERT INTO users (email, password_hash, created_at) "
            "VALUES (?, ?, ?)",
            (email, generate_password_hash(password), _now())
        )
    except db.IntegrityError:
        raise ValueError("An account with this email already exists")

    return get_user_by_email(email)


def get_user_by_email(email):
    return db.fetchone("SELECT * FROM users WHERE email = ?", (email,))


def get_user(user_id):
    return db.fetchone("SELECT * FROM users WHERE id = ?", (user_id,))


def verify_login(email, password):
    """Return the user for a correct email and password, else None."""

    try:
        email = normalize_email(email)
    except ValueError:
        email = ""

    user = get_user_by_email(email) if email else None
    password = password if isinstance(password, str) else ""

    if user is None:
        check_password_hash(_DUMMY_HASH, password)
        return None

    if not check_password_hash(user["password_hash"], password):
        return None

    return user


def delete_user(user_id):
    """Delete an account and, through ON DELETE CASCADE, its scans and settings."""
    return db.execute("DELETE FROM users WHERE id = ?", (user_id,))


# ============================================================
# API TOKENS
# ============================================================

def issue_token(user_id):
    """Create (or replace) the user's token and return it in plain text."""

    token = TOKEN_PREFIX + secrets.token_urlsafe(32)
    db.execute(
        "UPDATE users SET token_hash = ? WHERE id = ?",
        (_hash_token(token), user_id)
    )
    return token


def revoke_token(user_id):
    db.execute("UPDATE users SET token_hash = NULL WHERE id = ?", (user_id,))


def _user_from_token(token):
    if not token.startswith(TOKEN_PREFIX):
        return None

    return db.fetchone(
        "SELECT * FROM users WHERE token_hash = ?", (_hash_token(token),)
    )


# ============================================================
# SESSIONS
# ============================================================

def login_session(user):
    session.clear()
    session["uid"] = user["id"]
    session.permanent = True


def logout_session():
    session.clear()


def current_user():
    """
    Resolve the requesting user once per request (cached on flask.g).
    Sets g.csrf_failed when a session cookie was present on a
    state-changing request without the CSRF header.
    """

    if "user" in g:
        return g.user

    g.user = None
    g.auth_method = None
    g.csrf_failed = False

    header = request.headers.get("Authorization", "")

    if header.startswith("Bearer "):
        user = _user_from_token(header[len("Bearer "):].strip())
        if user:
            g.user, g.auth_method = user, "token"
        return g.user

    uid = session.get("uid")

    if uid is None:
        return None

    if request.method not in SAFE_METHODS and \
            request.headers.get(CSRF_HEADER) != "1":
        g.csrf_failed = True
        return None

    user = get_user(uid)

    if user is None:
        session.clear()
        return None

    g.user, g.auth_method = user, "session"
    return user


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        user = current_user()

        if user is None:
            if g.get("csrf_failed"):
                return jsonify({
                    "error": f"Missing {CSRF_HEADER} header"
                }), 403
            return jsonify({"error": "Sign in required"}), 401

        return view(*args, **kwargs)

    return wrapper


def public_user(user):
    return _public(user)
