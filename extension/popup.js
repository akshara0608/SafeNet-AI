// Backend base URL. Edit config.js to point the extension at your deployment.
const API_URL = `${SAFENET_API_BASE.replace(/\/+$/, "")}/api/analyze`;
// A sleeping free-tier server can take close to a minute to wake up
const REQUEST_TIMEOUT_MS = 60000;
const WAKE_NOTICE_MS = 5000;

function getToken() {
    return new Promise((resolve) => {
        chrome.storage.local.get({ safenetToken: "" }, (items) => resolve(items.safenetToken || ""));
    });
}

// Clean the URL before sending so it matches what you'd type on the website
function normalizeUrl(rawUrl) {
    try {
        const u = new URL(rawUrl.trim());
        u.hash = ""; // fragments are never sent to servers and only add noise
        return u.toString();
    } catch {
        return rawUrl.trim();
    }
}

document.addEventListener("DOMContentLoaded", () => {
    const tokenInput = document.getElementById("tokenInput");
    const tokenStatus = document.getElementById("tokenStatus");
    const dashboardLink = document.getElementById("dashboardLink");

    dashboardLink.href = SAFENET_API_BASE.replace(/\/+$/, "") + "/";

    getToken().then((token) => {
        tokenStatus.textContent = token ? "Token saved. Scans go to your history." : "No token saved.";
    });

    document.getElementById("tokenSave").addEventListener("click", () => {
        const token = tokenInput.value.trim();
        if (!token.startsWith("sn_")) {
            tokenStatus.textContent = "That does not look like a SafeNet token (it starts with sn_).";
            return;
        }
        chrome.storage.local.set({ safenetToken: token }, () => {
            tokenInput.value = "";
            tokenStatus.textContent = "Token saved. Scans go to your history.";
        });
    });

    document.getElementById("tokenClear").addEventListener("click", () => {
        chrome.storage.local.remove("safenetToken", () => {
            tokenStatus.textContent = "Token removed. Scans will not be saved.";
        });
    });

    const websiteUrl = document.getElementById("websiteUrl");
    const checkButton = document.getElementById("checkBtn");
    const result = document.getElementById("result");
    let activeUrl = "";

    result.style.whiteSpace = "pre-line";
    checkButton.disabled = true;

    async function scanCurrentWebsite() {
        if (!activeUrl || !/^https?:\/\//i.test(activeUrl)) {
            return;
        }

        checkButton.disabled = true;
        checkButton.textContent = "SCANNING...";
        result.textContent = "Checking this website...";

        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
        const wakeTimer = setTimeout(() => {
            result.textContent = "Waking the server. This can take up to a minute after it has been idle...";
        }, WAKE_NOTICE_MS);

        try {
            console.log("Sending URL to backend:", activeUrl);

            const token = await getToken();
            const headers = { "Content-Type": "application/json" };
            if (token) {
                headers.Authorization = `Bearer ${token}`;
            }

            const response = await fetch(API_URL, {
                method: "POST",
                headers,
                body: JSON.stringify({ url: activeUrl }),
                cache: "no-store",
                signal: controller.signal
            });

            let data;
            try {
                data = await response.json();
            } catch {
                throw new Error(`Backend returned an invalid response (HTTP ${response.status}).`);
            }

            if (!response.ok) {
                throw new Error(data.error || `Backend returned HTTP ${response.status}.`);
            }

            console.log("Backend response:", data);

            const score = Number.isFinite(Number(data.risk_score)) ? Math.round(Number(data.risk_score)) : "N/A";
            const isLegitimate = String(data.classification || "").toLowerCase() === "legitimate";
            const riskLevel = isLegitimate ? "Low" : data.risk_level;
            const details = [
                `${data.classification} — ${riskLevel} risk (${score}/100)`,
                `Phishing probability: ${data.phishing_probability}%`,
                "",
                ...(data.indicators || []).map((item) => `• ${item}`),
                "",
                `Recommendation: ${(data.recommendations || [])[0] || "Review the website carefully."}`,
                "",
                data.saved
                    ? "Saved to your dashboard."
                    : (token ? "Not saved: the token was not accepted. Generate a new one in the dashboard." : "Not saved: add your account token below to keep a history.")
            ];
            result.textContent = details.join("\n");
        } catch (error) {
            let message;
            if (error.name === "AbortError") {
                message = "The scan timed out after 60 seconds. The server may be down; try again shortly.";
            } else if (error instanceof TypeError) {
                message = `${error.message}. Check that the backend is reachable at ${SAFENET_API_BASE} and that its host is listed in manifest.json host_permissions.`;
            } else {
                message = error.message;
            }
            result.textContent = `Scan failed: ${message}`;
        } finally {
            clearTimeout(timer);
            clearTimeout(wakeTimer);
            checkButton.disabled = false;
            checkButton.textContent = "🛡️ SCAN WEBSITE";
        }
    }

    chrome.tabs.query({ active: true, currentWindow: true }, async (tabs) => {
        const rawUrl = tabs[0] && tabs[0].url ? tabs[0].url : "";
        activeUrl = normalizeUrl(rawUrl);
        websiteUrl.textContent = activeUrl || "Unable to read the current website.";

        if (!/^https?:\/\//i.test(activeUrl)) {
            result.textContent = "Chrome internal pages and local files cannot be scanned.";
            return;
        }

        checkButton.disabled = false;
        await scanCurrentWebsite();
    });

    checkButton.addEventListener("click", scanCurrentWebsite);
});