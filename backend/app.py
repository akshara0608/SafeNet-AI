"""
SafeNet AI Backend - Flask Application

Every user has their own dashboard: scan history, threat intelligence,
reports, detection settings and webhook are stored per account.
/api/analyze stays public; scans are only saved when the request is
signed in (dashboard session or extension token).
"""

import copy
import csv
import io
import json
import logging
import os
import resource
import secrets
import sys
import threading
import time
from collections import OrderedDict
from urllib.parse import quote, urlparse
from datetime import datetime, timedelta, timezone

from flask import (
    Flask, Response, g, jsonify, redirect, request, send_from_directory
)

# Add project root to Python path
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(PROJECT_ROOT)

FRONTEND_DIR = os.path.join(PROJECT_ROOT, "frontend")

from analyze_url import analyze
from predict import get_predictor
import auth
import db
import ratelimit
from threatstore import (
    clear_scans, count_scans, init_db, list_scans, record_scan,
    threat_summary
)
from integrations import (
    get_webhook_config, notify_scan, save_webhook_config, send_test_alert
)
from user_settings import get_settings, reset_settings, save_settings


logging.basicConfig(level=logging.INFO)
log = logging.getLogger("safenet")

# Hosted behind a proxy that sets X-Forwarded-For and serves HTTPS
ON_VERCEL = bool(os.environ.get("VERCEL"))
BEHIND_PROXY = ON_VERCEL or bool(os.environ.get("RENDER"))

app = Flask(__name__)

# ============================================================
# CONFIGURATION
# ============================================================

secret_key = os.environ.get("SAFENET_SECRET_KEY", "")

if not secret_key:
    secret_key = secrets.token_hex(32)
    log.warning(
        "SAFENET_SECRET_KEY is not set: using a random key, so everyone "
        "is signed out whenever the server restarts."
    )

app.config.update(
    SECRET_KEY=secret_key,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=BEHIND_PROXY
    or os.environ.get("SAFENET_SECURE_COOKIES") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(days=30),
    MAX_CONTENT_LENGTH=64 * 1024,
)

# Behind Vercel's (or Render's) proxy the client address is in
# X-Forwarded-For. Only trust that header when a proxy is known to set it.
if BEHIND_PROXY or os.environ.get("SAFENET_TRUST_PROXY") == "1":
    from werkzeug.middleware.proxy_fix import ProxyFix
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

ALLOW_SIGNUP = os.environ.get("SAFENET_ALLOW_SIGNUP", "1") == "1"

init_db()

# ============================================================
# MODEL: load at startup (on Vercel: when an instance starts),
# not on the first scan
# ============================================================

MODEL_STATUS = {"loaded": False, "error": None, "seconds": None}


def _rss_mb():
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    # ru_maxrss is bytes on macOS, kilobytes on Linux
    return round(peak / (1024 * 1024 if sys.platform == "darwin" else 1024), 1)


def load_model():
    before = _rss_mb()
    started = time.monotonic()

    try:
        get_predictor()
    except Exception as e:
        MODEL_STATUS["error"] = str(e)
        log.error("Model failed to load: %s", e)
        return

    MODEL_STATUS.update(
        loaded=True, seconds=round(time.monotonic() - started, 2)
    )
    log.info(
        "Model loaded in %ss. Peak memory %s MB (was %s MB before loading).",
        MODEL_STATUS["seconds"], _rss_mb(), before
    )


load_model()

# ============================================================
# RESULT CACHE
# ============================================================
# analyze() gives the same answer for the same URL and settings, so
# repeat scans (reopening the popup on one page) skip the model.

CACHE_SIZE = int(os.environ.get("SAFENET_CACHE_SIZE", "5000"))
_cache = OrderedDict()
_cache_lock = threading.Lock()


def cached_analyze(url, settings):
    key = (url, json.dumps(settings, sort_keys=True))

    with _cache_lock:
        if key in _cache:
            _cache.move_to_end(key)
            return copy.deepcopy(_cache[key])

    result = analyze(url, settings)

    if "error" not in result:
        with _cache_lock:
            _cache[key] = copy.deepcopy(result)
            while len(_cache) > CACHE_SIZE:
                _cache.popitem(last=False)

    return result


# ============================================================
# RATE LIMITS
# ============================================================
# Counters live in this process. On Vercel each function instance keeps
# its own, so the limits are per instance: fine at hobby traffic, but a
# shared store (Postgres or Redis) is needed for strict limits.

def _client_ip():
    return request.remote_addr or "unknown"


def _limited(bucket, key, limit, window):
    allowed, retry = ratelimit.allow(bucket, key, limit, window)

    if allowed:
        return None

    response = jsonify({"error": "Too many requests. Try again shortly."})
    response.status_code = 429
    response.headers["Retry-After"] = str(retry)
    return response


# ============================================================
# PAGES
# ============================================================

# Site map (one host, so the sign-in cookie covers every page):
#   /                  product landing page, signed in or not
#   /login, /signup    sign in / create an account
#   /dashboard         the dashboard (signed in only)
#   /dashboard/report  printable report (signed in only)
#   /privacy           privacy policy (linked from the Chrome Web Store)

def _safe_next(value, default="/dashboard"):
    """Only follow ?next= to a page on this site, never to another host."""
    if (isinstance(value, str) and value.startswith("/")
            and not value.startswith("//") and "\\" not in value
            and not value.startswith("/api/")):
        return value
    return default


def _to_login():
    nxt = request.full_path if request.query_string else request.path
    return redirect("/login?next=" + quote(nxt, safe="/"))


@app.route("/")
def home():
    return send_from_directory(FRONTEND_DIR, "landing.html")


@app.route("/dashboard")
@app.route("/dashboard/")
def dashboard_page():
    if auth.current_user() is None:
        return _to_login()
    return send_from_directory(FRONTEND_DIR, "mainindex.html")


@app.route("/dashboard/report")
def report_page():
    if auth.current_user() is None:
        return _to_login()
    # Printable report; reads ?days= and calls /api/reports
    return send_from_directory(FRONTEND_DIR, "report.html")


@app.route("/report")
def old_report_page():
    # Moved under /dashboard; keep old links and bookmarks working
    qs = request.query_string.decode("latin-1")
    return redirect("/dashboard/report" + ("?" + qs if qs else ""), code=301)


@app.route("/privacy")
def privacy_page():
    return send_from_directory(FRONTEND_DIR, "privacy.html")


@app.route("/login")
@app.route("/signup")
def login_page():
    if auth.current_user() is not None:
        return redirect(_safe_next(request.args.get("next")))
    return send_from_directory(FRONTEND_DIR, "login.html")


@app.route("/api/health")
def health():
    ok = MODEL_STATUS["loaded"]

    return jsonify({
        "status": "success" if ok else "error",
        "message": "SafeNet AI Backend is running" if ok
        else "Model is not loaded",
        "model_loaded": ok,
        "signup_open": ALLOW_SIGNUP,
    }), 200 if ok else 503


# ============================================================
# ACCOUNTS
# ============================================================

@app.route("/api/auth/signup", methods=["POST"])
def signup():
    if not ALLOW_SIGNUP:
        return jsonify({"error": "Sign-up is closed on this server"}), 403

    limited = _limited("signup", _client_ip(), 5, 3600)
    if limited:
        return limited

    data = request.get_json(silent=True) or {}

    try:
        user = auth.create_user(data.get("email"), data.get("password"))
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    auth.login_session(user)
    return jsonify({"user": auth.public_user(user)}), 201


@app.route("/api/auth/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    email = str(data.get("email", "")).strip().lower()[:320]

    limited = _limited("login-ip", _client_ip(), 10, 300) or \
        _limited("login-email", email, 10, 900)
    if limited:
        return limited

    user = auth.verify_login(email, data.get("password"))

    if user is None:
        return jsonify({"error": "Wrong email or password"}), 401

    auth.login_session(user)
    return jsonify({"user": auth.public_user(user)}), 200


@app.route("/api/auth/logout", methods=["POST"])
def logout():
    auth.logout_session()
    return jsonify({"ok": True}), 200


@app.route("/api/auth/me")
@auth.login_required
def me():
    return jsonify({"user": auth.public_user(g.user)}), 200


@app.route("/api/auth/token", methods=["POST"])
@auth.login_required
def create_token():
    if g.auth_method != "session":
        return jsonify({"error": "Generate tokens from the dashboard"}), 403

    return jsonify({"token": auth.issue_token(g.user["id"])}), 201


@app.route("/api/auth/token", methods=["DELETE"])
@auth.login_required
def delete_token():
    if g.auth_method != "session":
        return jsonify({"error": "Revoke tokens from the dashboard"}), 403

    auth.revoke_token(g.user["id"])
    return jsonify({"ok": True}), 200


@app.route("/api/auth/account", methods=["DELETE"])
@auth.login_required
def delete_account():
    if g.auth_method != "session":
        return jsonify({"error": "Delete the account from the dashboard"}), 403

    data = request.get_json(silent=True) or {}

    if auth.verify_login(g.user["email"], data.get("password")) is None:
        return jsonify({"error": "Password is incorrect"}), 401

    auth.delete_user(g.user["id"])
    auth.logout_session()
    return jsonify({"ok": True}), 200


# ============================================================
# ANALYSIS
# ============================================================

# SafeNet's own site sits on vercel.app, a free hosting platform, so the
# model scores it as phishing. Pages on the host serving this API (plus
# Vercel's production host and SAFENET_TRUSTED_HOSTS, comma separated)
# are reported as SafeNet's own site instead. Exact host match only:
# other *.vercel.app sites are still checked normally.
def _own_hosts():
    hosts = {(request.host or "").split(":")[0].lower()}
    for name in ("VERCEL_PROJECT_PRODUCTION_URL", "SAFENET_TRUSTED_HOSTS"):
        for h in os.environ.get(name, "").split(","):
            h = h.strip().lower()
            if h:
                hosts.add(urlparse(h if "://" in h else "//" + h).hostname or "")
    hosts.discard("")
    return hosts


def _own_site_result(result):
    url = result.get("url") or ""
    host = (urlparse(url if "://" in url else "//" + url).hostname or "").rstrip(".").lower()
    # A user's own allow/block list entry still wins
    if not host or host not in _own_hosts() or result.get("list_match"):
        return result
    result = dict(result)
    result.update({
        "classification": "Legitimate",
        "is_phishing": False,
        "risk_level": "Low",
        "risk_score": 0.0,
        "phishing_probability": 0.0,
        "legitimate_probability": 100.0,
        "own_site": True,
        "indicators": ["This is SafeNet AI's own website."],
        "recommendations": ["No action needed."],
    })
    return result


@app.route("/api/analyze", methods=["POST"])
def analyze_url():
    user = auth.current_user()

    if user:
        limited = _limited("analyze-user", user["id"], 60, 60)
    else:
        limited = _limited("analyze-ip", _client_ip(), 20, 60)

    if limited:
        return limited

    data = request.get_json(silent=True)

    if not data or "url" not in data:
        return jsonify({"error": "URL is required"}), 400

    if not isinstance(data["url"], str):
        return jsonify({"error": "URL must be a string"}), 400

    url = data["url"].strip()

    if not url:
        return jsonify({"error": "URL cannot be empty"}), 400

    if len(url) > 4096:
        return jsonify({"error": "URL is too long"}), 400

    try:
        result = cached_analyze(url, get_settings(user["id"] if user else None))
    except Exception:
        log.exception("Analysis failed")
        return jsonify({"error": "Analysis failed"}), 500

    if "error" in result:
        return jsonify(result), 400

    result = _own_site_result(result)
    result["saved"] = False

    if user:
        # Never fail the analysis because history or alerts failed
        try:
            record_scan(user["id"], result)
            result["saved"] = True
        except Exception as e:
            log.warning("Could not record scan: %s", e)

        try:
            notify_scan(user["id"], result)
        except Exception as e:
            log.warning("Could not send webhook alert: %s", e)

    return jsonify(result), 200


@app.route("/api/threats")
@auth.login_required
def threats():
    return jsonify(threat_summary(g.user["id"])), 200


# ============================================================
# REPORTS
# ============================================================

def _report_days():
    """
    Read ?days= (1-3650). Missing or "all" means every scan.
    """

    raw = request.args.get("days", "all")

    if raw == "all":
        return None

    days = int(raw)

    if not 1 <= days <= 3650:
        raise ValueError("days must be between 1 and 3650")

    return days


REPORT_FIELDS = [
    "scanned_at", "url", "host", "classification",
    "phishing_probability", "risk_score", "risk_level", "https",
]


@app.route("/api/reports")
@auth.login_required
def report():
    try:
        days = _report_days()
    except ValueError:
        return jsonify({"error": "days must be 'all' or 1-3650"}), 400

    scans = list_scans(g.user["id"], days)

    return jsonify({
        "period_days": days,
        "generated_at": datetime.now(timezone.utc).isoformat(
            timespec="seconds"
        ),
        "account": g.user["email"],
        "summary": threat_summary(g.user["id"], days=days),
        "scans": [
            {**{k: s[k] for k in REPORT_FIELDS},
             "indicators": s["indicators"]}
            for s in scans
        ],
    }), 200


@app.route("/api/reports/csv")
@auth.login_required
def report_csv():
    try:
        days = _report_days()
    except ValueError:
        return jsonify({"error": "days must be 'all' or 1-3650"}), 400

    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(REPORT_FIELDS + ["indicators"])

    for s in list_scans(g.user["id"], days):
        writer.writerow(
            [s[k] for k in REPORT_FIELDS] + ["; ".join(s["indicators"])]
        )

    name = f"safenet-report-{'all' if days is None else str(days) + 'd'}.csv"

    return Response(
        out.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename={name}"},
    )


# ============================================================
# INTEGRATIONS
# ============================================================

@app.route("/api/integrations")
@auth.login_required
def integrations():
    return jsonify({
        "webhook": get_webhook_config(g.user["id"]),
        "api": {
            "analyze": "/api/analyze",
            "threats": "/api/threats",
            "reports": "/api/reports",
        },
    }), 200


@app.route("/api/integrations/webhook", methods=["PUT"])
@auth.login_required
def update_webhook():
    data = request.get_json(silent=True) or {}

    try:
        config = save_webhook_config(
            g.user["id"],
            data.get("url", ""),
            data.get("enabled", False),
            data.get("min_level", "High"),
        )
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    return jsonify(config), 200


@app.route("/api/integrations/webhook/test", methods=["POST"])
@auth.login_required
def test_webhook():
    limited = _limited("webhook-test", g.user["id"], 5, 60)
    if limited:
        return limited

    try:
        status = send_test_alert(g.user["id"])
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    return jsonify({
        "status": status, "webhook": get_webhook_config(g.user["id"])
    }), 200


# ============================================================
# SETTINGS
# ============================================================

@app.route("/api/settings")
@auth.login_required
def settings():
    return jsonify(get_settings(g.user["id"])), 200


@app.route("/api/settings", methods=["PUT"])
@auth.login_required
def update_settings():
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"error": "JSON object required"}), 400

    try:
        return jsonify(save_settings(g.user["id"], data)), 200
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


@app.route("/api/settings/reset", methods=["POST"])
@auth.login_required
def restore_settings():
    return jsonify(reset_settings(g.user["id"])), 200


@app.route("/api/scans", methods=["DELETE"])
@auth.login_required
def delete_scans():
    return jsonify({"deleted": clear_scans(g.user["id"])}), 200


@app.route("/api/scans/count")
@auth.login_required
def scan_count():
    return jsonify({"count": count_scans(g.user["id"])}), 200


@app.errorhandler(500)
def server_error(e):
    log.exception("Unhandled error")
    return jsonify({"error": "Internal server error"}), 500


if __name__ == "__main__":
    # macOS AirPlay Receiver holds port 5000; set PORT to use another one
    port = int(os.environ.get("PORT", "5000"))

    print("\n===================================")
    print("        SAFENET AI BACKEND         ")
    print("===================================")
    print("Server running at:")
    print(f"http://127.0.0.1:{port}")
    print("Database:", db.backend_name())
    print("===================================\n")

    app.run(
        host="127.0.0.1",
        port=port,
        debug=os.environ.get("FLASK_DEBUG") == "1"
    )
