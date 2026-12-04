// Helpers shared by the background worker, the popup and the warning page.

const SafeNet = {
    CACHE_TTL_MS: 24 * 60 * 60 * 1000, // re-check a page after a day
    CACHE_MAX: 1000,                   // keep at most this many pages
    DANGER_LEVELS: ["High", "Critical"], // same as "Threats detected" on the dashboard

    // The part of a URL that is checked and cached: scheme, host, port and
    // path. The query string, fragment and any user:password are dropped,
    // so tokens in URLs are never sent for automatic checks.
    pageKey(rawUrl) {
        try {
            const u = new URL(rawUrl);
            return `${u.protocol}//${u.host}${u.pathname}`;
        } catch {
            return rawUrl;
        }
    },

    // Keep only what the popup and warning page show.
    toEntry(data) {
        return {
            c: data.classification || "",
            l: data.risk_level || "",
            s: Number.isFinite(Number(data.risk_score)) ? Math.round(Number(data.risk_score)) : null,
            p: data.phishing_probability,
            i: Array.isArray(data.indicators) ? data.indicators.slice(0, 6) : [],
            r: Array.isArray(data.recommendations) ? (data.recommendations[0] || "") : "",
            t: Date.now(),
        };
    },

    isDanger(entry) {
        return !!entry && entry.c !== "Legitimate" && SafeNet.DANGER_LEVELS.includes(entry.l);
    },
};

if (typeof self !== "undefined") {
    self.SafeNet = SafeNet;
}
