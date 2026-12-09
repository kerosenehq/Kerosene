const { origin, reason } = JSON.parse(decodeURIComponent(location.hash.slice(1)) || '{}');
document.getElementById('reason').textContent = reason ?? '';
document.getElementById('origin').textContent = origin ?? '';
// Retry only ever opens a web address; anything else is not a Kerosene server.
const web = typeof origin === 'string' && /^https?:\/\//.test(origin);
document.getElementById('retry').onclick = () => {
  if (web) location.href = origin + '/';
};
