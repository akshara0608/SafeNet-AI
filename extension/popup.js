const API_URL = "http://127.0.0.1:5000/api/analyze";

document.addEventListener("DOMContentLoaded", () => {
    const websiteUrl = document.getElementById("websiteUrl");
    const checkButton = document.getElementById("checkBtn");
    const result = document.getElementById("result");
    let activeUrl = "";

    checkButton.disabled = true;
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
        activeUrl = tabs[0] && tabs[0].url ? tabs[0].url : "";
        websiteUrl.textContent = activeUrl || "Unable to read the current website.";

        if (!/^https?:\/\//i.test(activeUrl)) {
            result.textContent = "Chrome internal pages and local files cannot be scanned.";
            return;
        }

        checkButton.disabled = false;
    });

    checkButton.addEventListener("click", async () => {
        if (!activeUrl || !/^https?:\/\//i.test(activeUrl)) {
            return;
        }

        checkButton.disabled = true;
        checkButton.textContent = "SCANNING...";
        result.textContent = "Checking this website...";

        try {
            const response = await fetch(API_URL, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ url: activeUrl })
            });
            const data = await response.json();

            if (!response.ok) {
                throw new Error(data.error || `Backend returned HTTP ${response.status}.`);
            }

            const details = [
                `${data.classification} — ${data.risk_level} risk (${Math.round(data.risk_score)}/100)`,
                `Phishing probability: ${data.phishing_probability}%`,
                "",
                ...(data.indicators || []).map((item) => `• ${item}`),
                "",
                `Recommendation: ${(data.recommendations || [])[0] || "Review the website carefully."}`
            ];
            result.textContent = details.join("\n");
            result.style.whiteSpace = "pre-line";
        } catch (error) {
            const message = error instanceof TypeError
                ? `${error.message} Check that the backend is running at 127.0.0.1:5000.`
                : error.message;
            result.textContent = `Scan failed: ${message}`;
        } finally {
            checkButton.disabled = false;
            checkButton.textContent = "🛡️ SCAN WEBSITE";
        }
    });
});