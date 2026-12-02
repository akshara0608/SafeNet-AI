const API_URL = "http://127.0.0.1:5000/api/analyze";
const REQUEST_TIMEOUT_MS = 30000;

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

        try {
            console.log("Sending URL to backend:", activeUrl);

            const response = await fetch(API_URL, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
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
                `Recommendation: ${(data.recommendations || [])[0] || "Review the website carefully."}`
            ];
            result.textContent = details.join("\n");
        } catch (error) {
            let message;
            if (error.name === "AbortError") {
                message = "The scan timed out. The backend may be slow or not responding.";
            } else if (error instanceof TypeError) {
                message = `${error.message}. Check that the backend is running at 127.0.0.1:5000 and CORS is enabled.`;
            } else {
                message = error.message;
            }
            result.textContent = `Scan failed: ${message}`;
        } finally {
            clearTimeout(timer);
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