// Netlify serverless function — proxies the LIVE aipowe.org ASKUE API server-side.
// This runs on every request, so the dashboard always shows fresh, real data
// with zero manual work. The token stays here on the server, never exposed to the browser.
//
// Resilience: aipowe.org is sometimes temporarily unavailable (502 from their own host).
// When that happens, we fall back to the last successfully fetched snapshot (cached in
// Blobs) instead of showing nothing / mock data — so the dashboard stays usable.

const { getStore } = require('@netlify/blobs');
const SOURCE_URL = 'https://aipowe.org/api/tp?token=tkd_FiUn4ZWC1xd5fIlK12wW&limit=2000&sort=loading_pct&order=desc';

function getBlobsStore(name) {
  const siteID = process.env.NETLIFY_SITE_ID;
  const token = process.env.NETLIFY_API_TOKEN;
  if (siteID && token) return getStore({ name, siteID, token });
  return getStore(name);
}

exports.handler = async (event) => {
  let store;
  try { store = getBlobsStore('aipower-tpdata'); } catch (e) { store = null; }

  try {
    const resp = await fetch(SOURCE_URL, { headers: { 'Accept': 'application/json' } });
    if (!resp.ok) throw new Error('Upstream status ' + resp.status);
    const data = await resp.json();
    const items = data.items || [];
    const fetchedAt = new Date().toISOString();

    // cache this good snapshot for future fallback use
    if (store && items.length) {
      store.setJSON('lastgood', { items, fetchedAt }).catch(() => {});
    }

    return {
      statusCode: 200,
      headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
      body: JSON.stringify({ items, fetchedAt, stale: false })
    };
  } catch (e) {
    // upstream (aipowe.org) is down — fall back to the last known-good snapshot
    if (store) {
      try {
        const cached = await store.get('lastgood', { type: 'json' });
        if (cached && Array.isArray(cached.items) && cached.items.length) {
          return {
            statusCode: 200,
            headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
            body: JSON.stringify({ items: cached.items, fetchedAt: cached.fetchedAt, stale: true })
          };
        }
      } catch (e2) {}
    }
    return { statusCode: 502, body: JSON.stringify({ error: 'Upstream unavailable and no cached snapshot', detail: String(e.message) }) };
  }
};
