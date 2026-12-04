// Warning page shown instead of a high-risk website. There is deliberately
// no way to continue to the page from here.
(async () => {
    const key = decodeURIComponent(location.hash.slice(1));
    document.getElementById("url").textContent = key || "Unknown page";

    const { scanCache } = await chrome.storage.local.get({ scanCache: {} });
    const entry = scanCache[key];
    if (entry) {
        document.getElementById("score").textContent =
            `${entry.c} · ${entry.l} risk · ${entry.s}/100`;
        const list = document.getElementById("reasons");
        entry.i.forEach((text) => {
            const li = document.createElement("li");
            li.textContent = text;
            list.appendChild(li);
        });
        if (!entry.i.length) {
            list.remove();
        }
    } else {
        document.getElementById("reasons").remove();
    }

    // Keep the toolbar mascot red while this warning is open.
    const tab = await chrome.tabs.getCurrent();
    if (tab) {
        chrome.runtime.sendMessage({ type: "markTab", tabId: tab.id, state: "danger" });
    }
})();

document.getElementById("closeBtn").addEventListener("click", () => chrome.runtime.sendMessage({ type: "closeTab" }));
document.getElementById("homeBtn").addEventListener("click", () => chrome.runtime.sendMessage({ type: "safePage" }));
