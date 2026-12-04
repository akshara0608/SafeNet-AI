"""
SafeNet-AI Threat Store

Records each signed-in user's scans (PostgreSQL or SQLite, see db.py)
and builds per-user threat intelligence from them:
1. Risk level distribution
2. Detection signal frequency
3. Most flagged domains
4. Recent high-risk scans
"""

import json
import logging
import os
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse, urlunparse

import db

log = logging.getLogger("safenet")

HIGH_RISK_LEVELS = ("High", "Critical")


# ============================================================
# DETECTION SIGNALS
# ============================================================
# Each signal: (key, label, description, test on a stored scan)

SIGNALS = [
    ("ip_host", "IP address host",
     "Raw IP used instead of a domain name",
     lambda s, f: f.get("has_ip_address", 0) == 1),

    ("suspicious_tld", "Suspicious TLD",
     "Domain ends in a TLD common in phishing (.xyz, .top, .tk ...)",
     lambda s, f: f.get("has_suspicious_tld", 0) == 1),

    ("phishing_keywords", "Phishing keywords",
     "URL contains words like login, verify, account, wallet",
     lambda s, f: f.get("has_suspicious_keyword", 0) == 1),

    ("shortener", "URL shortener",
     "Real destination hidden behind a link shortener",
     lambda s, f: f.get("is_shortened_url", 0) == 1),

    ("at_in_authority", "@ in host part",
     "Text before @ can disguise the real host",
     lambda s, f: f.get("has_at_symbol_in_authority", 0) == 1),

    ("deep_subdomains", "Deep subdomains",
     "Three or more subdomain levels",
     lambda s, f: f.get("subdomain_depth", 0) >= 3),

    ("custom_port", "Non-standard port",
     "Explicit port number in the URL",
     lambda s, f: f.get("has_port", 0) == 1),

    ("no_https", "No HTTPS",
     "Connection is not encrypted",
     lambda s, f: not s["https"]),
]


# ============================================================
# DATABASE
# ============================================================

RETENTION_DAYS = int(os.environ.get("SAFENET_RETENTION_DAYS", "90"))
_PURGE_EVERY = 200
_inserts_since_purge = 0


def init_db(attempts=3):
    """
    Create tables, retrying on a collision.

    Several function instances can start at once on a fresh database.
    Postgres can then fail one CREATE TABLE IF NOT EXISTS with a
    duplicate-key error on pg_type. A lock does not help behind the
    Transaction pooler (statements may use different connections), so
    retry: by the next attempt the other instance has created the table.
    """

    for attempt in range(1, attempts + 1):
        try:
            _create_tables()
            return
        except Exception as e:
            if attempt == attempts:
                raise
            log.warning(
                "Table setup collided with another instance (%s); retrying",
                type(e).__name__
            )
            time.sleep(0.5 * attempt)


def _create_tables():
    """
    A database from before user accounts existed has scans/settings
    without user_id; those tables are renamed to *_legacy and kept,
    not deleted.
    """

    for table in ("scans", "settings"):
        cols = db.table_columns(table)
        if cols and "user_id" not in cols:
            db.execute(f"ALTER TABLE {table} RENAME TO {table}_legacy")

    db.execute(
        f"""
        CREATE TABLE IF NOT EXISTS users (
            {db.id_column()},
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            token_hash TEXT UNIQUE,
            created_at TEXT NOT NULL
        )
        """
    )
    db.execute(
        f"""
        CREATE TABLE IF NOT EXISTS scans (
            {db.id_column()},
            user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            url TEXT NOT NULL,
            host TEXT NOT NULL,
            classification TEXT NOT NULL,
            phishing_probability REAL NOT NULL,
            risk_score REAL NOT NULL,
            risk_level TEXT NOT NULL,
            https INTEGER NOT NULL,
            indicators TEXT NOT NULL,
            features TEXT NOT NULL,
            scanned_at TEXT NOT NULL
        )
        """
    )
    db.execute(
        "CREATE INDEX IF NOT EXISTS scans_user_time "
        "ON scans (user_id, scanned_at)"
    )
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS settings (
            user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            key TEXT NOT NULL,
            value TEXT NOT NULL,
            PRIMARY KEY (user_id, key)
        )
        """
    )

    if db.IS_POSTGRES:
        _lock_down_tables()

    purge_old_scans()


def _lock_down_tables():
    """
    Supabase exposes tables in the public schema through its Data API
    (PostgREST) to the anon and authenticated roles. Row level security
    with no policies denies those roles every row. This app connects as
    the table owner, which RLS does not restrict, so it keeps working.
    Harmless on PostgreSQL servers that have no Data API.
    """

    tables = ["users", "scans", "settings"]

    for legacy in ("scans_legacy", "settings_legacy"):
        if db.table_columns(legacy):
            tables.append(legacy)

    for table in tables:
        db.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")


def purge_old_scans():
    """
    Delete scans older than SAFENET_RETENTION_DAYS (0 keeps everything).
    """

    if RETENTION_DAYS <= 0:
        return 0

    cutoff = datetime.now(timezone.utc) - timedelta(days=RETENTION_DAYS)

    return db.execute(
        "DELETE FROM scans WHERE scanned_at < ?",
        (cutoff.isoformat(timespec="seconds"),)
    )


def get_setting(user_id, key, default=None):
    row = db.fetchone(
        "SELECT value FROM settings WHERE user_id = ? AND key = ?",
        (user_id, key)
    )

    return json.loads(row["value"]) if row else default


def set_setting(user_id, key, value):
    db.execute(
        "INSERT INTO settings (user_id, key, value) VALUES (?, ?, ?) "
        "ON CONFLICT (user_id, key) DO UPDATE SET value = excluded.value",
        (user_id, key, json.dumps(value))
    )


def _host_of(url):
    parsed = urlparse(url if "://" in url else "https://" + url)
    return (parsed.hostname or url).lower()


def storable_url(url):
    """
    The URL as it is stored: scheme, host, port and path only.
    Query strings, fragments and user:password@ often carry tokens,
    email addresses or session IDs, so they are never saved.
    """

    parsed = urlparse(url if "://" in url else "https://" + url)
    host = parsed.hostname or ""

    if parsed.port:
        host = f"{host}:{parsed.port}"

    if not host:
        return url.split("?")[0].split("#")[0]

    return urlunparse((parsed.scheme, host, parsed.path, "", "", ""))


def record_scan(user_id, result):
    """
    Store one result from analyze_url.analyze() for a user.
    """

    global _inserts_since_purge

    db.execute(
        """
        INSERT INTO scans (
            user_id, url, host, classification, phishing_probability,
            risk_score, risk_level, https, indicators,
            features, scanned_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            user_id,
            storable_url(result["url"]),
            _host_of(result["url"]),
            result["classification"],
            result["phishing_probability"],
            result["risk_score"],
            result["risk_level"],
            int(result["https"]),
            json.dumps(result["indicators"]),
            json.dumps(result["features"]),
            datetime.now(timezone.utc).isoformat(timespec="seconds"),
        )
    )

    _inserts_since_purge += 1

    if _inserts_since_purge >= _PURGE_EVERY:
        _inserts_since_purge = 0
        purge_old_scans()


def clear_scans(user_id):
    """
    Delete every stored scan of a user. Returns how many were removed.
    """

    return db.execute("DELETE FROM scans WHERE user_id = ?", (user_id,))


def count_scans(user_id):
    row = db.fetchone(
        "SELECT COUNT(*) AS n FROM scans WHERE user_id = ?", (user_id,)
    )
    return int(row["n"])


# ============================================================
# THREAT INTELLIGENCE SUMMARY
# ============================================================

def list_scans(user_id, days=None):
    """
    Return a user's stored scans, newest first.
    days: only scans from the last N days (None = all).
    """

    query = "SELECT * FROM scans WHERE user_id = ?"
    params = [user_id]

    if days:
        since = datetime.now(timezone.utc) - timedelta(days=days)
        query += " AND scanned_at >= ?"
        params.append(since.isoformat(timespec="seconds"))

    rows = db.fetchall(query + " ORDER BY id DESC", params)

    return [
        {
            "url": r["url"],
            "host": r["host"],
            "classification": r["classification"],
            "phishing_probability": r["phishing_probability"],
            "risk_score": r["risk_score"],
            "risk_level": r["risk_level"],
            "https": bool(r["https"]),
            "indicators": json.loads(r["indicators"]),
            "features": json.loads(r["features"]),
            "scanned_at": r["scanned_at"],
        }
        for r in rows
    ]


def threat_summary(user_id, recent_limit=10, days=None):
    scans = list_scans(user_id, days)

    high_risk = [s for s in scans if s["risk_level"] in HIGH_RISK_LEVELS]

    # --------------------------------------------------------
    # Risk level distribution
    # --------------------------------------------------------

    levels = {level: 0 for level in ("Low", "Medium", "High", "Critical")}

    for s in scans:
        levels[s["risk_level"]] = levels.get(s["risk_level"], 0) + 1

    # --------------------------------------------------------
    # Detection signals: hits across all scans and high-risk scans
    # --------------------------------------------------------

    signals = []

    for key, label, description, test in SIGNALS:
        hits = [s for s in scans if test(s, s["features"])]

        if not hits:
            continue

        signals.append({
            "key": key,
            "label": label,
            "description": description,
            "count": len(hits),
            "high_risk_count": sum(
                s["risk_level"] in HIGH_RISK_LEVELS for s in hits
            ),
        })

    signals.sort(key=lambda x: (x["high_risk_count"], x["count"]), reverse=True)

    # --------------------------------------------------------
    # Most flagged domains (High / Critical only)
    # --------------------------------------------------------

    domains = {}

    for s in high_risk:
        d = domains.setdefault(s["host"], {
            "host": s["host"],
            "count": 0,
            "max_risk_score": 0.0,
            "last_seen": s["scanned_at"],
        })
        d["count"] += 1
        d["max_risk_score"] = max(d["max_risk_score"], s["risk_score"])

    top_domains = sorted(
        domains.values(),
        key=lambda d: (d["count"], d["max_risk_score"]),
        reverse=True
    )[:10]

    return {
        "total_scans": len(scans),
        "high_risk_scans": len(high_risk),
        "phishing_scans": sum(s["classification"] == "Phishing" for s in scans),
        "avg_risk_score": round(
            sum(s["risk_score"] for s in scans) / len(scans), 2
        ) if scans else 0.0,
        "levels": levels,
        "signals": signals,
        "top_domains": top_domains,
        "recent_high_risk": [
            {k: s[k] for k in (
                "url", "host", "risk_score", "risk_level",
                "phishing_probability", "scanned_at"
            )}
            for s in high_risk[:recent_limit]
        ],
    }
