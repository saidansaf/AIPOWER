// Netlify serverless function — persists the live grid state using Netlify Blobs,
// a key-value store bundled with your Netlify site (no extra signup needed).
//
// GET  -> returns the last saved state (or null if nothing saved yet)
// POST -> saves the state sent in the request body

const { getStore } = require('@netlify/blobs');

function getBlobsStore(name) {
  const siteID = process.env.NETLIFY_SITE_ID;
  const token = process.env.NETLIFY_API_TOKEN;
  if (siteID && token) {
    return getStore({ name, siteID, token });
  }
  return getStore(name);
}

exports.handler = async (event) => {
  let store;
  try {
    store = getBlobsStore('aipower-state');
  } catch (e) {
    return { statusCode: 500, body: JSON.stringify({ error: 'Blob store unavailable', detail: String(e.message) }) };
  }

  if (event.httpMethod === 'GET') {
    try {
      const data = await store.get('world', { type: 'json' });
      return {
        statusCode: 200,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ state: data || null })
      };
    } catch (e) {
      return { statusCode: 500, body: JSON.stringify({ error: 'Failed to read state', detail: String(e) }) };
    }
  }

  if (event.httpMethod === 'POST') {
    let payload;
    try {
      payload = JSON.parse(event.body || '{}');
    } catch (e) {
      return { statusCode: 400, body: JSON.stringify({ error: 'Invalid JSON body' }) };
    }
    try {
      await store.setJSON('world', payload);
      return { statusCode: 200, body: JSON.stringify({ ok: true }) };
    } catch (e) {
      return { statusCode: 500, body: JSON.stringify({ error: 'Failed to save state', detail: String(e) }) };
    }
  }

  return { statusCode: 405, body: JSON.stringify({ error: 'Method not allowed' }) };
};
