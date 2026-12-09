// The gate: a protected origin's page waits here while the extension
// checks the release manifest and starts watching this tab.
const api = globalThis.browser ?? globalThis.chrome;
const url = decodeURIComponent(location.hash.slice(1));
document.getElementById('what').textContent = `Verifying the signed release of ${new URL(url).origin} before the app loads…`;
api.runtime.sendMessage({ op: 'open', url });
