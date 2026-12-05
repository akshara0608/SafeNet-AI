"""
End-to-end checks for per-user dashboards. The real model is not
available, so analyze() is replaced with a stub; everything else
(auth, DB, cache, rate limits, storage) is the real code.

Run: python tests/test_multiuser.py
Uses DATABASE_URL if set, else SQLite at SAFENET_DB_PATH. Point either
at an empty database: the test creates fixed accounts.
"""

import os
import sys

root = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(root, "backend"))
sys.path.insert(0, os.path.join(root, "ml"))

import app as appmod  # noqa: E402
import db  # noqa: E402
import ratelimit  # noqa: E402

calls = {"n": 0}


def fake_analyze(url, settings=None):
    calls["n"] += 1
    high = "xyz" in url
    return {
        "url": url,
        "classification": "Phishing" if high else "Legitimate",
        "phishing_probability": 95.0 if high else 3.0,
        "risk_score": 90.0 if high else 5.0 + settings.get("http_penalty", 0) / 100,
        "risk_level": "Critical" if high else "Low",
        "https": url.startswith("https"),
        "indicators": ["stub"],
        "recommendations": ["stub"],
        "features": {"has_suspicious_tld": int(high)},
    }


appmod.analyze = fake_analyze
appmod.MODEL_STATUS["loaded"] = True
app = appmod.app
H = {"X-SafeNet-Request": "1"}
failures = []


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        failures.append(name)


print("backend:", db.backend_name())

a = app.test_client()
b = app.test_client()
anon = app.test_client()

# Pages
r = anon.get("/")
check("landing page served when signed out", r.status_code == 200 and b"Stop phishing" in r.data)
r = anon.get("/dashboard")
check("dashboard redirects to login when signed out", r.status_code == 302 and r.headers["Location"].endswith("/login?next=/dashboard"))
r = anon.get("/dashboard/report?days=30")
check("report redirects to login with next", r.status_code == 302 and "next=/dashboard/report%3Fdays%3D30" in r.headers["Location"], r.headers.get("Location"))
r = anon.get("/report?days=7")
check("old /report moved permanently", r.status_code == 301 and r.headers["Location"].endswith("/dashboard/report?days=7"))
check("login page served", anon.get("/login").status_code == 200)
check("signup page served", anon.get("/signup").status_code == 200)
check("privacy page served", anon.get("/privacy").status_code == 200)
check("health ok", anon.get("/api/health").get_json()["model_loaded"] is True)

# Sign-up validation
check("bad email rejected", a.post("/api/auth/signup", json={"email": "nope", "password": "longenough"}, headers=H).status_code == 400)
check("short password rejected", a.post("/api/auth/signup", json={"email": "a@example.com", "password": "short"}, headers=H).status_code == 400)
r = a.post("/api/auth/signup", json={"email": "A@Example.com", "password": "password-a1"}, headers=H)
check("signup A", r.status_code == 201, r.get_data(as_text=True))
check("email normalized", r.get_json()["user"]["email"] == "a@example.com")
check("duplicate email rejected", b.post("/api/auth/signup", json={"email": "a@example.com", "password": "password-x1"}, headers=H).status_code == 400)
check("signup B", b.post("/api/auth/signup", json={"email": "b@example.com", "password": "password-b1"}, headers=H).status_code == 201)

# Login
c = app.test_client()
check("wrong password 401", c.post("/api/auth/login", json={"email": "a@example.com", "password": "wrong-pass"}, headers=H).status_code == 401)
check("unknown email 401", c.post("/api/auth/login", json={"email": "z@example.com", "password": "whatever1"}, headers=H).status_code == 401)
check("correct login", c.post("/api/auth/login", json={"email": "a@example.com", "password": "password-a1"}, headers=H).status_code == 200)
r = c.get("/")
check("landing page served when signed in", r.status_code == 200 and b"Stop phishing" in r.data)
r = c.get("/dashboard")
check("dashboard served when signed in", r.status_code == 200 and b"Stop phishing" not in r.data and b"Threat Intelligence" in r.data)
check("report served when signed in", c.get("/dashboard/report").status_code == 200)
r = c.get("/login")
check("login goes to dashboard when signed in", r.status_code == 302 and r.headers["Location"].endswith("/dashboard"))
r = c.get("/signup?next=/dashboard/report%3Fdays%3D30")
check("signed-in signup follows next", r.status_code == 302 and r.headers["Location"].endswith("/dashboard/report?days=30"), r.headers.get("Location"))
for bad in ["//evil.example", "https://evil.example", "/\\evil.example", "/api/auth/logout"]:
    r = c.get("/login", query_string={"next": bad})
    check(f"next ignored: {bad}", r.status_code == 302 and r.headers["Location"].endswith("/dashboard"), r.headers.get("Location"))

# SafeNet's own site is never reported as phishing (it sits on vercel.app)
OWN = "https://safenet-ai-rosy.vercel.app"
def scan(url, base=OWN):
    return anon.post("/api/analyze", json={"url": url}, headers=H, base_url=base).get_json()
d = scan(OWN + "/")
check("own site is Legitimate", d["classification"] == "Legitimate" and d["risk_score"] == 0 and d["phishing_probability"] == 0 and d.get("own_site") is True, d)
d = scan("safenet-ai-rosy.vercel.app/dashboard")
check("own site path without scheme is Legitimate", d["classification"] == "Legitimate" and d.get("own_site") is True, d)
d = scan("https://safenet-ai-rosy.vercel.app.evil.example/login")
check("lookalike of own host still checked", not d.get("own_site"), d)
d = scan("https://other-site.vercel.app/")
check("other vercel.app sites still checked", not d.get("own_site") and d.get("indicators") != ["This is SafeNet AI's own website."], d)
d = scan(OWN + "/", base="https://somewhere-else.example")
check("own host only trusted when it serves the API", not d.get("own_site"), d)
os.environ["SAFENET_TRUSTED_HOSTS"] = "safenet.example, https://app.safenet.example"
d = scan("https://app.safenet.example/dashboard", base="http://localhost")
check("SAFENET_TRUSTED_HOSTS respected", d.get("own_site") is True, d)
del os.environ["SAFENET_TRUSTED_HOSTS"]

# Protected reads
for path in ["/api/threats", "/api/reports", "/api/reports/csv", "/api/settings", "/api/integrations", "/api/auth/me"]:
    check(f"anon blocked {path}", anon.get(path).status_code == 401)
    check(f"signed-in ok {path}", a.get(path).status_code == 200)

# CSRF
check("session PUT without header -> 403", a.put("/api/settings", json={"http_penalty": 20}).status_code == 403)
r = a.put("/api/settings", json={"http_penalty": 20, "low_max": 30, "medium_max": 50, "high_max": 75}, headers=H)
check("session PUT with header -> 200", r.status_code == 200, r.get_data(as_text=True))
check("settings per user (A changed)", a.get("/api/settings").get_json()["http_penalty"] == 20)
check("settings per user (B default)", b.get("/api/settings").get_json()["http_penalty"] == 10)
check("session DELETE without header -> 403", a.delete("/api/scans").status_code == 403)

# Analyze and storage
r = anon.post("/api/analyze", json={"url": "https://example.com/x?token=abc"})
check("anon analyze works", r.status_code == 200)
check("anon scan not saved", r.get_json()["saved"] is False)

r = a.post("/api/analyze", json={"url": "https://user:pw@evil.xyz:8443/login?reset=SECRET123#frag"}, headers=H)
check("A analyze saved", r.get_json().get("saved") is True, r.get_data(as_text=True))
r = a.post("/api/analyze", json={"url": "https://good.com/page?q=1"})
check("session without CSRF header -> scan not saved", r.get_json()["saved"] is False)

rep = a.get("/api/reports").get_json()
urls = [s["url"] for s in rep["scans"]]
check("A has exactly 1 stored scan", len(urls) == 1, urls)
check("query, fragment and credentials stripped", urls == ["https://evil.xyz:8443/login"], urls)
check("CSV has no secret", "SECRET123" not in a.get("/api/reports/csv").get_data(as_text=True))
check("A threat summary counts", a.get("/api/threats").get_json()["total_scans"] == 1)
check("B sees nothing of A", b.get("/api/threats").get_json()["total_scans"] == 0 and b.get("/api/reports").get_json()["scans"] == [])

# Cache
before = calls["n"]
anon.post("/api/analyze", json={"url": "https://cache-me.com"})
anon.post("/api/analyze", json={"url": "https://cache-me.com"})
check("repeat scan served from cache", calls["n"] - before == 1, calls["n"] - before)
before = calls["n"]
a.post("/api/analyze", json={"url": "https://cache-me.com"}, headers=H)
check("different settings -> cache miss", calls["n"] - before == 1)
r = a.post("/api/analyze", json={"url": "https://cache-me.com"}, headers=H)
check("cached result still saved for user", r.get_json()["saved"] is True)

# Tokens
r = a.post("/api/auth/token", headers=H)
token = r.get_json()["token"]
check("token issued", r.status_code == 201 and token.startswith("sn_"))
check("me shows has_token", a.get("/api/auth/me").get_json()["user"]["has_token"] is True)
T = {"Authorization": f"Bearer {token}"}
r = anon.post("/api/analyze", json={"url": "https://via-extension.com"}, headers=T)
check("bearer analyze saved to A", r.get_json()["saved"] is True)
check("bearer can read A threats", anon.get("/api/threats", headers=T).get_json()["total_scans"] == 4)
check("bearer cannot mint tokens", anon.post("/api/auth/token", headers=T).status_code == 403)
check("bad bearer rejected", anon.get("/api/threats", headers={"Authorization": "Bearer sn_wrong"}).status_code == 401)
r = a.post("/api/auth/token", headers=H)
check("regenerating invalidates old token", anon.get("/api/threats", headers=T).status_code == 401)
token2 = r.get_json()["token"]
a.delete("/api/auth/token", headers=H)
check("revoked token rejected", anon.get("/api/threats", headers={"Authorization": f"Bearer {token2}"}).status_code == 401)
check("stored as hash only", db.fetchone("SELECT token_hash FROM users WHERE email = ?", ("a@example.com",))["token_hash"] is None)

# Webhook per user and SSRF
check("webhook private target rejected", a.put("/api/integrations/webhook", json={"url": "http://127.0.0.1/x", "enabled": True}, headers=H).status_code == 400)

# Clear history only affects own scans
b.post("/api/analyze", json={"url": "https://b-site.com"}, headers=H)
d = a.delete("/api/scans", headers=H).get_json()["deleted"]
check("A cleared own scans", d == 4, d)
check("B's scan untouched", b.get("/api/threats").get_json()["total_scans"] == 1)

# Logout
check("logout", c.post("/api/auth/logout", headers=H).status_code == 200)
check("after logout blocked", c.get("/api/threats").status_code == 401)

# Account deletion cascades
check("delete needs password", b.delete("/api/auth/account", json={"password": "nope-nope"}, headers=H).status_code == 401)
check("delete account", b.delete("/api/auth/account", json={"password": "password-b1"}, headers=H).status_code == 200)
check("B scans cascaded", db.fetchone("SELECT COUNT(*) AS n FROM scans s LEFT JOIN users u ON u.id = s.user_id WHERE u.id IS NULL")["n"] == 0
      and db.fetchone("SELECT COUNT(*) AS n FROM settings WHERE user_id NOT IN (SELECT id FROM users)")["n"] == 0)
check("B gone", db.fetchone("SELECT id FROM users WHERE email = ?", ("b@example.com",)) is None)

# Rate limits
ratelimit.reset()
codes = [anon.post("/api/analyze", json={"url": f"https://r{i}.com"}).status_code for i in range(21)]
check("anon analyze limited at 21st", codes[:20] == [200] * 20 and codes[20] == 429, codes[-3:])
ratelimit.reset()
codes = [anon.post("/api/auth/login", json={"email": "a@example.com", "password": "bad-pass"}).status_code for _ in range(11)]
check("login limited at 11th", codes[:10] == [401] * 10 and codes[10] == 429, codes[-3:])

print()
print("FAILED:" if failures else "ALL PASSED", failures if failures else "")
sys.exit(1 if failures else 0)
