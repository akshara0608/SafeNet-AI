"""
Smoke test with the real model: the app must load it and score an obvious
phishing URL above a well-known site. Needs the real
ml/model/safenet_model_v2.pkl (git lfs pull), not the LFS pointer.

Run: python tests/test_model_smoke.py
"""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from index import app  # noqa: E402

client = app.test_client()

health = client.get("/api/health").get_json()
print("health:", health)
assert health["model_loaded"] is True, "model did not load"

phish = client.post("/api/analyze", json={"url": "http://secure-paypal-account-verify.xyz/login.php"}).get_json()
legit = client.post("/api/analyze", json={"url": "https://www.wikipedia.org"}).get_json()
print("phishing:", phish["classification"], phish["risk_score"])
print("legit:", legit["classification"], legit["risk_score"])

assert phish["risk_score"] >= 70, "phishing URL scored too low"
assert legit["risk_score"] < 40, "legitimate URL scored too high"
assert phish["saved"] is False and legit["saved"] is False

print("MODEL SMOKE TEST PASSED")
