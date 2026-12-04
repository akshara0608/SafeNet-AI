"""
SafeNet-AI Integrations

Webhook alerts:
    POST a JSON message to a user-configured URL whenever a scan
    reaches the chosen risk level. The payload carries "text" (Slack)
    and "content" (Discord) so incoming webhooks of either work as-is,
    plus a structured "safenet" object for custom receivers.
"""

import ipaddress
import json
import os
import socket
import threading
import urllib.request
from datetime import datetime, timezone
from urllib.parse import urlparse

from threatstore import get_setting, set_setting


LEVEL_RANK = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}

SYNC_WEBHOOKS = bool(os.environ.get("VERCEL")) or \
    os.environ.get("SAFENET_SYNC_WEBHOOKS") == "1"

DEFAULT_WEBHOOK = {
    "url": "",
    "enabled": False,
    "min_level": "High",
    "last_status": None,
    "last_sent_at": None,
}


# ============================================================
# CONFIGURATION
# ============================================================

def check_webhook_target(url):
    """
    Reject webhook targets that resolve to private, loopback, link-local
    or otherwise non-public addresses (SSRF protection).
    Raises ValueError. Set SAFENET_ALLOW_PRIVATE_WEBHOOKS=1 to skip
    (local development only).
    """

    if os.environ.get("SAFENET_ALLOW_PRIVATE_WEBHOOKS") == "1":
        return

    host = urlparse(url).hostname

    if not host:
        raise ValueError("Webhook URL has no host")

    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        raise ValueError("Webhook host could not be resolved")

    for info in infos:
        address = ipaddress.ip_address(info[4][0].split("%")[0])

        if not address.is_global:
            raise ValueError(
                "Webhook URL must point to a public address"
            )


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def get_webhook_config(user_id):
    return {**DEFAULT_WEBHOOK, **get_setting(user_id, "webhook", {})}


def save_webhook_config(user_id, url, enabled, min_level):
    """
    Validate and store webhook settings. Raises ValueError on bad input.
    """

    url = (url or "").strip()

    if url:
        parsed = urlparse(url)

        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError("Webhook URL must be an http(s) URL")

        check_webhook_target(url)

    if enabled and not url:
        raise ValueError("Set a webhook URL before enabling alerts")

    if min_level not in LEVEL_RANK:
        raise ValueError(
            "min_level must be one of: " + ", ".join(LEVEL_RANK)
        )

    config = get_webhook_config(user_id)
    config.update(url=url, enabled=bool(enabled), min_level=min_level)
    set_setting(user_id, "webhook", config)

    return config


def _record_status(user_id, status):
    config = get_webhook_config(user_id)
    config["last_status"] = status
    config["last_sent_at"] = datetime.now(timezone.utc).isoformat(
        timespec="seconds"
    )
    set_setting(user_id, "webhook", config)


# ============================================================
# DELIVERY
# ============================================================

def build_payload(result, test=False):
    prefix = "[TEST] " if test else ""

    text = (
        f"{prefix}SafeNet-AI alert: {result['risk_level']} risk "
        f"({result['risk_score']:.0f}/100)\n"
        f"URL: {result['url']}\n"
        f"Model: {result['classification']}, "
        f"phishing probability {result['phishing_probability']}%"
    )

    if result.get("recommendations"):
        text += f"\nAdvice: {result['recommendations'][0]}"

    return {
        "text": text,
        "content": text,
        "safenet": {
            "test": test,
            "url": result["url"],
            "classification": result["classification"],
            "phishing_probability": result["phishing_probability"],
            "risk_score": result["risk_score"],
            "risk_level": result["risk_level"],
            "indicators": result.get("indicators", []),
        },
    }


def send_webhook(url, payload, timeout=5):
    """
    POST payload as JSON. Returns a short status string, never raises.
    """

    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "User-Agent": "SafeNet-AI-Webhook/1.0",
        },
        method="POST",
    )

    try:
        check_webhook_target(url)
        opener = urllib.request.build_opener(_NoRedirect)

        with opener.open(request, timeout=timeout) as response:
            return f"Delivered (HTTP {response.status})"

    except Exception as e:
        return f"Failed: {e}"


def notify_scan(user_id, result):
    """
    Send an alert for this scan if webhooks are enabled and the scan
    meets the minimum risk level. Runs in the background on a long-running
    server, or before the response on serverless hosts.
    """

    config = get_webhook_config(user_id)

    if not (config["enabled"] and config["url"]):
        return

    if LEVEL_RANK.get(result["risk_level"], 0) < LEVEL_RANK[config["min_level"]]:
        return

    def deliver():
        _record_status(
            user_id, send_webhook(config["url"], build_payload(result))
        )

    # Serverless instances (Vercel) can be frozen as soon as the response
    # is sent, which would drop a background send. There, deliver before
    # responding; the 5 second timeout bounds the extra wait.
    if SYNC_WEBHOOKS:
        deliver()
    else:
        threading.Thread(target=deliver, daemon=True).start()


def send_test_alert(user_id):
    """
    Send a sample alert synchronously and return the status.
    """

    config = get_webhook_config(user_id)

    if not config["url"]:
        raise ValueError("Set a webhook URL first")

    sample = {
        "url": "http://secure-login-verify-account-update.xyz/login.php",
        "classification": "Phishing",
        "phishing_probability": 100.0,
        "risk_score": 100.0,
        "risk_level": "Critical",
        "indicators": ["Random Forest detected strong phishing characteristics."],
        "recommendations": ["Do not open or interact with this URL."],
    }

    status = send_webhook(config["url"], build_payload(sample, test=True))
    _record_status(user_id, status)

    return status
