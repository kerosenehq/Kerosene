const api = globalThis.browser ?? globalThis.chrome;
const [tab] = await api.tabs.query({ active: true, currentWindow: true });
const s = await api.runtime.sendMessage({ op: 'status' });
const list = document.getElementById('list');
for (const o of s.origins) {
  const li = document.createElement('li');
  li.textContent = `${o}${s.versions[o] ? ` — release ${s.versions[o]}` : ''}`;
  list.append(li);
}
let origin = null;
try {
  const u = new URL(tab?.url ?? '');
  if (u.protocol === 'https:' || u.protocol === 'http:') origin = u.origin;
} catch {
  /* not a web page */
}
const site = document.getElementById('site');
const toggle = document.getElementById('toggle');
if (origin) {
  const on = s.origins.includes(origin);
  site.textContent = on ? `${origin} is checked on every load.` : `${origin} is not checked.`;
  toggle.textContent = on ? 'Stop checking this server' : 'Check this server (Kerosene)';
  toggle.hidden = false;
  toggle.onclick = async () => {
    await api.runtime.sendMessage({ op: on ? 'unprotect' : 'protect', origin });
    if (!on) await api.tabs.reload(tab.id);
    window.close();
  };
} else site.textContent = 'Open your Kerosene server, then check it here.';
