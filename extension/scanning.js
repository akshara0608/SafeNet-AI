// Shown while SafeNet AI checks a website before it opens. When the check
// is done, this page is replaced by the website or by the warning page,
// so it never stays in the tab's history.
const MIN_SHOW_MS = 1200; // long enough to see the animation
const target = decodeURIComponent(location.hash.slice(1));
const started = Date.now();

document.getElementById("url").textContent = SafeNet.pageKey(target);
const slowTimer = setTimeout(() => document.getElementById("slow").classList.add("show"), 5000);

chrome.runtime.sendMessage({ type: "checkPage", url: target }, (res) => {
    clearTimeout(slowTimer);
    const wait = Math.max(0, MIN_SHOW_MS - (Date.now() - started));
    setTimeout(() => {
        if (res && res.blockedUrl) {
            location.replace(res.blockedUrl);
        } else if (/^https?:\/\//i.test(target)) {
            location.replace(target);
        }
    }, wait);
});
