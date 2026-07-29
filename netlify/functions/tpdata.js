// Netlify serverless function — stores the real (imported) TP dataset.
// GET  -> public, returns the current real TP list (or null if none imported yet)
// POST -> admin-only, replaces the stored TP list

const { getStore } = require('@netlify/blobs');

function getBlobsStore(name) {
  const siteID = process.env.NETLIFY_SITE_ID;
  const token = process.env.NETLIFY_API_TOKEN;
  if (siteID && token) return getStore({ name, siteID, token });
  return getStore(name);
}

exports.handler = async (event) => {
  let store;
  try {
    store = getBlobsStore('aipower-tpdata');
  } catch (e) {
    return { statusCode: 500, body: JSON.stringify({ error: 'Blob store unavailable', detail: String(e.message) }) };
  }

  if (event.httpMethod === 'GET') {
    try {
      const data = await store.get('real', { type: 'json' });
      return {
        statusCode: 200,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ data: data || null })
      };
    } catch (e) {
      return { statusCode: 500, body: JSON.stringify({ error: 'Failed to read', detail: String(e.message) }) };
    }
  }

  if (event.httpMethod === 'POST') {
    let payload;
    try {
      payload = JSON.parse(event.body || '{}');
    } catch (e) {
      return { statusCode: 400, body: JSON.stringify({ error: 'Invalid JSON body' }) };
    }
    const ADMIN_SECRET = process.env.ADMIN_SECRET;
    if (!ADMIN_SECRET || payload.adminSecret !== ADMIN_SECRET) {
      if (process.env.ADMIN_2FA_CODE && payload.adminTwoFactorCode !== process.env.ADMIN_2FA_CODE) {
        return { statusCode: 401, body: JSON.stringify({ error: 'Неверный админ-доступ.' }) };
      }
      if (!ADMIN_SECRET || payload.adminSecret !== ADMIN_SECRET) {
        return { statusCode: 401, body: JSON.stringify({ error: 'Неверный админ-доступ.' }) };
      }
    }
    if (!Array.isArray(payload.tps)) {
      return { statusCode: 400, body: JSON.stringify({ error: 'tps массив бўлиши керак.' }) };
    }
    try {
      await store.setJSON('real', { tps: payload.tps, importedAt: new Date().toISOString(), count: payload.tps.length });
      return { statusCode: 200, body: JSON.stringify({ ok: true, count: payload.tps.length }) };
    } catch (e) {
      return { statusCode: 500, body: JSON.stringify({ error: 'Failed to save', detail: String(e.message) }) };
    }
  }

  return { statusCode: 405, body: JSON.stringify({ error: 'Method not allowed' }) };
};
