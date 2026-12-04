// SafeNet AI background worker.
//
// Checks every page the user opens (top-level navigations only), caches
// the verdict in chrome.storage.local, animates the toolbar mascot while a
// check runs, turns it red for high-risk pages and replaces those pages
// with a warning that cannot be bypassed.

importScripts("config.js", "shared.js");

const ANALYZE_URL = `${SAFENET_API_BASE.replace(/\/+$/, "")}/api/analyze`;
const OWN_HOST = new URL(SAFENET_API_BASE).host;
const REQUEST_TIMEOUT_MS = 60000;
const FRAME_MS = 120;
const SCAN_FRAMES = 8;

const ICONS = {
    normal: { 16: "icons/icon16.png", 32: "icons/icon32.png" },
    danger: { 16: "icons/icon-red16.png", 32: "icons/icon-red32.png" },
};
const scanFrame = (i) => ({ 16: `icons/scan${i}-16.png`, 32: `icons/scan${i}-32.png` });

const inFlight = new Map();   // cache key -> Promise<entry|null>
const passOnce = new Set();   // pages the scanning screen let through
const animations = new Map(); // tabId -> interval id

// ---------------------------------------------------------------- icon

function stopAnimation(tabId) {
    clearInterval(animations.get(tabId));
    animations.delete(tabId);
}

function setTabIcon(tabId, state) {
    stopAnimation(tabId);
    if (state === "scanning") {
        let frame = 0;
        const tick = () => {
            chrome.action.setIcon({ tabId, path: scanFrame(frame) }).catch(() => stopAnimation(tabId));
            frame = (frame + 1) % SCAN_FRAMES;
        };
        tick();
        animations.set(tabId, setInterval(tick, FRAME_MS));
        return;
    }
    chrome.action.setIcon({ tabId, path: ICONS[state] || ICONS.normal }).catch(() => {});
}

// ---------------------------------------------------------------- cache

async function getCache() {
    const { scanCache } = await chrome.storage.local.get({ scanCache: {} });
    return scanCache;
}

async function getCached(key) {
    const entry = (await getCache())[key];
    if (!entry || Date.now() - entry.t > SafeNet.CACHE_TTL_MS) {
        return null;
    }
    return entry;
}

async function putCached(key, entry) {
    const cache = await getCache();
    cache[key] = entry;
    const keys = Object.keys(cache);
    if (keys.length > SafeNet.CACHE_MAX) {
        keys.sort((a, b) => cache[a].t - cache[b].t)
            .slice(0, keys.length - SafeNet.CACHE_MAX)
            .forEach((k) => delete cache[k]);
    }
    await chrome.storage.local.set({ scanCache: cache });
}

// ---------------------------------------------------------------- scan

async function analyze(url, token) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
    try {
        const headers = { "Content-Type": "application/json" };
        if (token) {
            headers.Authorization = `Bearer ${token}`;
        }
        const response = await fetch(ANALYZE_URL, {
            method: "POST",
            headers,
            body: JSON.stringify({ url }),
            cache: "no-store",
            signal: controller.signal,
        });
        if (!response.ok) {
            return null; // rate limited or server error: leave the page alone
        }
        return await response.json();
    } catch {
        return null;
    } finally {
        clearTimeout(timer);
    }
}

// One request per page key at a time, even if several tabs open it.
function scanKey(key) {
    if (!inFlight.has(key)) {
        const job = (async () => {
            const data = await analyze(key, "");
            if (!data) {
                return null;
            }
            const entry = SafeNet.toEntry(data);
            await putCached(key, entry);
            return entry;
        })().finally(() => inFlight.delete(key));
        inFlight.set(key, job);
    }
    return inFlight.get(key);
}

// ---------------------------------------------------------------- block

// Record a blocked page in the user's dashboard, if they saved a token.
async function report(key, entry) {
    const { safenetToken } = await chrome.storage.local.get({ safenetToken: "" });
    if (safenetToken && !entry.reported) {
        const saved = await analyze(key, safenetToken);
        if (saved && saved.saved) {
            await putCached(key, { ...entry, reported: true });
        }
    }
}

const blockedUrl = (key) => chrome.runtime.getURL(`blocked.html#${encodeURIComponent(key)}`);

async function block(tabId, key, entry) {
    setTabIcon(tabId, "danger");
    await chrome.tabs.update(tabId, { url: blockedUrl(key) }).catch(() => {});
    await report(key, entry);
}

// ---------------------------------------------------------------- navigation

function shouldCheck(url) {
    let u;
    try {
        u = new URL(url);
    } catch {
        return false;
    }
    if (!/^https?:$/.test(u.protocol) || u.host === OWN_HOST) {
        return false;
    }
    const h = u.hostname;
    return !(h === "localhost" || h.endsWith(".localhost") || /^127\./.test(h) || h === "[::1]" ||
        /^10\./.test(h) || /^192\.168\./.test(h) || /^172\.(1[6-9]|2\d|3[01])\./.test(h));
}

// True if any page on this host has been checked before.
async function hostSeen(host) {
    return Object.keys(await getCache()).some((k) => {
        try {
            return new URL(k).host === host;
        } catch {
            return false;
        }
    });
}

async function onNavigate(details) {
    if (details.frameId !== 0 || details.tabId < 0 || !shouldCheck(details.url)) {
        return;
    }
    const { autoScan } = await chrome.storage.local.get({ autoScan: true });
    if (!autoScan) {
        return;
    }
    const { tabId } = details;
    const key = SafeNet.pageKey(details.url);

    if (passOnce.delete(key)) {
        return; // just checked by the scanning screen
    }

    let entry = await getCached(key);
    if (!entry && !(await hostSeen(new URL(details.url).host))) {
        // First visit to this website: show the scanning screen, which
        // opens the page (or the warning) when the check is done.
        setTabIcon(tabId, "scanning");
        const screen = chrome.runtime.getURL(`scanning.html#${encodeURIComponent(details.url)}`);
        await chrome.tabs.update(tabId, { url: screen }).catch(() => {});
        return;
    }
    if (!entry) {
        setTabIcon(tabId, "scanning");
        entry = await scanKey(key);
    }

    // The user may have moved on while the check ran.
    const tab = await chrome.tabs.get(tabId).catch(() => null);
    if (!tab) {
        stopAnimation(tabId);
        return;
    }
    const current = tab.pendingUrl || tab.url || "";
    if (current && shouldCheck(current) && SafeNet.pageKey(current) !== key) {
        return;
    }

    if (!entry) {
        setTabIcon(tabId, "normal");
        return;
    }
    if (SafeNet.isDanger(entry)) {
        await block(tabId, key, entry);
    } else {
        setTabIcon(tabId, "normal");
    }
}

chrome.webNavigation.onBeforeNavigate.addListener(onNavigate);

chrome.tabs.onRemoved.addListener(stopAnimation);

// The popup and the warning page ask for these.
chrome.runtime.onMessage.addListener((msg, sender, reply) => {
    if (msg && msg.type === "checkPage" && sender.tab && /^https?:\/\//i.test(msg.url || "")) {
        // The scanning screen asks whether its page may open.
        const tabId = sender.tab.id;
        const key = SafeNet.pageKey(msg.url);
        (async () => {
            const entry = (await getCached(key)) || (await scanKey(key));
            if (SafeNet.isDanger(entry)) {
                setTabIcon(tabId, "danger");
                reply({ blockedUrl: blockedUrl(key) });
                report(key, entry);
            } else {
                passOnce.add(key);
                setTabIcon(tabId, "normal");
                reply({});
            }
        })();
        return true; // reply is sent asynchronously
    } else if (msg && msg.type === "markTab" && Number.isInteger(msg.tabId)) {
        setTabIcon(msg.tabId, msg.state);
        reply({ ok: true });
    } else if (msg && msg.type === "closeTab" && sender.tab) {
        chrome.tabs.remove(sender.tab.id);
    } else if (msg && msg.type === "safePage" && sender.tab) {
        chrome.tabs.update(sender.tab.id, { url: "chrome://newtab/" });
    } else if (msg && msg.type === "blockTab" && Number.isInteger(msg.tabId) && msg.url) {
        // The popup found a high-risk page with a manual check.
        const key = SafeNet.pageKey(msg.url);
        putCached(key, msg.entry).then(() => block(msg.tabId, key, msg.entry));
        reply({ ok: true });
    }
});
