// Backend base URL. Edit config.js to point the extension at your deployment.
const API_URL = `${SAFENET_API_BASE.replace(/\/+$/, "")}/api/analyze`;
// A sleeping free-tier server can take close to a minute to wake up
const REQUEST_TIMEOUT_MS = 60000;
const WAKE_NOTICE_MS = 5000;
const SCAN_LABEL = "🛡️ SCAN WEBSITE";
const SITE_BASE = SAFENET_API_BASE.replace(/\/+$/, "");
const OWN_HOST = new URL(SAFENET_API_BASE).host;

// SafeNet's own website (the dashboard and landing page) is never checked,
// the same as automatic checks in background.js.
function isOwnSite(rawUrl) {
    try {
        return new URL(rawUrl).host === OWN_HOST;
    } catch {
        return false;
    }
}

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

async function getCachedEntry(key) {
    const { scanCache } = await chrome.storage.local.get({ scanCache: {} });
    const entry = scanCache[key];
    return entry && Date.now() - entry.t <= SafeNet.CACHE_TTL_MS ? entry : null;
}

async function putCachedEntry(key, entry) {
    const { scanCache } = await chrome.storage.local.get({ scanCache: {} });
    scanCache[key] = entry;
    await chrome.storage.local.set({ scanCache });
}

document.addEventListener("DOMContentLoaded", () => {
    const tokenInput = document.getElementById("tokenInput");
    const tokenStatus = document.getElementById("tokenStatus");
    const dashboardLink = document.getElementById("dashboardLink");
    const autoScanBox = document.getElementById("autoScan");
    const mascot = document.getElementById("mascot");
    const headline = document.getElementById("headline");
    const lead = document.getElementById("lead");

    dashboardLink.href = SITE_BASE + "/dashboard";

    getToken().then((token) => {
        tokenStatus.textContent = token ? "Token saved. Scans go to your history." : "No token saved.";
    });

    chrome.storage.local.get({ autoScan: true }, (items) => {
        autoScanBox.checked = items.autoScan;
    });
    autoScanBox.addEventListener("change", () => {
        chrome.storage.local.set({ autoScan: autoScanBox.checked });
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
    let tabId = null;

    result.style.whiteSpace = "pre-line";
    checkButton.disabled = true;

    function setMood(mood) {
        mascot.dataset.mood = mood;
    }

    // blocked: true only when this tab is (or is about to be) the warning page
    function showEntry(entry, footnote, blocked = false) {
        const danger = SafeNet.isDanger(entry);
        const riskLevel = entry.c === "Legitimate" ? "Low" : entry.l;
        setMood(danger ? "threat" : "safe");
        if (danger) {
            headline.textContent = blocked ? "Dangerous page blocked" : "This page looks dangerous";
            lead.textContent = blocked
                ? "SafeNet AI rated this page high risk and replaced it with a warning."
                : "SafeNet AI rated this page high risk. Don't enter passwords or payment details here.";
        } else {
            headline.textContent = entry.c === "Legitimate" ? "This page looks safe" : "Be careful on this page";
            lead.textContent = "SafeNet AI checks every page you open. Scan again any time.";
        }
        result.classList.toggle("danger", danger);
        result.textContent = [
            `${entry.c} — ${riskLevel} risk (${entry.s ?? "N/A"}/100)`,
            `Phishing probability: ${entry.p}%`,
            "",
            ...entry.i.map((item) => `• ${item}`),
            "",
            `Recommendation: ${entry.r || "Review the website carefully."}`,
            "",
            footnote,
        ].join("\n");
    }

    async function scanCurrentWebsite() {
        if (!activeUrl || !/^https?:\/\//i.test(activeUrl) || isOwnSite(activeUrl)) {
            return;
        }

        checkButton.disabled = true;
        checkButton.textContent = "SCANNING...";
        setMood("scan");
        headline.textContent = "Checking this page...";
        result.classList.remove("danger");
        result.textContent = "Checking this website...";
        if (tabId !== null) {
            chrome.runtime.sendMessage({ type: "markTab", tabId, state: "scanning" });
        }

        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
        const wakeTimer = setTimeout(() => {
            result.textContent = "Waking the server. This can take up to a minute after it has been idle...";
        }, WAKE_NOTICE_MS);
        let iconState = "normal";

        try {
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

            const entry = { ...SafeNet.toEntry(data), reported: !!data.saved };
            const key = SafeNet.pageKey(activeUrl);
            await putCachedEntry(key, entry);
            showEntry(entry, data.saved
                ? "Saved to your dashboard."
                : (token ? "Not saved: the token was not accepted. Generate a new one in the dashboard." : "Not saved: add your account token in Settings to keep a history."),
                SafeNet.isDanger(entry) && tabId !== null);

            if (SafeNet.isDanger(entry)) {
                iconState = "danger";
                if (tabId !== null) {
                    chrome.runtime.sendMessage({ type: "blockTab", tabId, url: activeUrl, entry });
                }
            }
        } catch (error) {
            let message;
            if (error.name === "AbortError") {
                message = "The scan timed out after 60 seconds. The server may be down; try again shortly.";
            } else if (error instanceof TypeError) {
                message = `${error.message}. Check that the backend is reachable at ${SAFENET_API_BASE} and that its host is listed in manifest.json host_permissions.`;
            } else {
                message = error.message;
            }
            setMood("safe");
            headline.textContent = "Scan failed";
            result.textContent = `Scan failed: ${message}`;
        } finally {
            clearTimeout(timer);
            clearTimeout(wakeTimer);
            if (tabId !== null) {
                chrome.runtime.sendMessage({ type: "markTab", tabId, state: iconState });
            }
            checkButton.disabled = false;
            checkButton.textContent = SCAN_LABEL;
        }
    }

    chrome.tabs.query({ active: true, currentWindow: true }, async (tabs) => {
        const tab = tabs[0] || {};
        tabId = Number.isInteger(tab.id) ? tab.id : null;
        const rawUrl = tab.url || "";

        // The tab is showing the scanning screen
        if (rawUrl.startsWith(chrome.runtime.getURL("scanning.html"))) {
            websiteUrl.textContent = SafeNet.pageKey(decodeURIComponent(rawUrl.split("#")[1] || ""));
            setMood("scan");
            headline.textContent = "Checking this page...";
            return;
        }

        // The tab is showing the warning page for a blocked site
        const blockedPage = chrome.runtime.getURL("blocked.html");
        if (rawUrl.startsWith(blockedPage)) {
            const key = decodeURIComponent(rawUrl.split("#")[1] || "");
            websiteUrl.textContent = key || "Blocked page";
            const entry = key ? await getCachedEntry(key) : null;
            if (entry) {
                showEntry(entry, "The page stays blocked. Close the tab or open a new one.", true);
            } else {
                setMood("threat");
                headline.textContent = "Dangerous page blocked";
            }
            return;
        }

        activeUrl = normalizeUrl(rawUrl);
        if (!/^https?:\/\//i.test(activeUrl)) {
            // New tab, browser settings, extension pages and local files:
            // the browser does not share these addresses, and they are not websites.
            websiteUrl.textContent = activeUrl && !/^(chrome|brave|edge|about):/i.test(activeUrl)
                ? activeUrl
                : "New tab or browser page";
            headline.textContent = "Nothing to check here";
            lead.textContent = "Open any website and SafeNet AI checks it automatically.";
            checkButton.textContent = "OPEN A WEBSITE TO SCAN";
            return;
        }

        websiteUrl.textContent = activeUrl;

        if (isOwnSite(activeUrl)) {
            setMood("safe");
            headline.textContent = "This is SafeNet AI";
            lead.textContent = "SafeNet AI's own website and dashboard are not checked.";
            result.classList.remove("danger");
            result.textContent = "";
            checkButton.textContent = "NOTHING TO CHECK HERE";
            return;
        }

        checkButton.disabled = false;
        const cached = await getCachedEntry(SafeNet.pageKey(activeUrl));
        if (cached) {
            const when = Math.max(1, Math.round((Date.now() - cached.t) / 60000));
            showEntry(cached, `Checked ${when} min ago. Press Scan website to check again.`);
            return;
        }
        await scanCurrentWebsite();
    });

    checkButton.addEventListener("click", scanCurrentWebsite);
});
