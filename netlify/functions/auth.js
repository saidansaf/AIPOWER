// Netlify serverless function — auth + full admin toolkit.
// Passwords are salted + hashed with scrypt. Sessions are signed HMAC tokens.
//
// Env vars used:
//   SESSION_SECRET   - signs session tokens (recommended)
//   ADMIN_SECRET     - master admin password (required for any admin_* action)
//   ADMIN_2FA_CODE   - optional second factor; if set, admin actions also require this code
//   NETLIFY_SITE_ID / NETLIFY_API_TOKEN - needed for Blobs on manual/drag-drop deploys
//   GEMINI_API_KEY   - checked (not called) by admin_health

const crypto = require('crypto');
const { getStore } = require('@netlify/blobs');

function getBlobsStore(name) {
  const siteID = process.env.NETLIFY_SITE_ID;
  const token = process.env.NETLIFY_API_TOKEN;
  if (siteID && token) return getStore({ name, siteID, token });
  return getStore(name);
}

const SECRET = process.env.SESSION_SECRET || 'aipower-dev-secret-change-me-in-env-vars';
const TOKEN_TTL_MS = 1000 * 60 * 60 * 24 * 30;
const MAX_LOGIN_ATTEMPTS = 5;
const LOCKOUT_MS = 15 * 60 * 1000;

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString('hex');
}
function b64url(buf) {
  return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function fromB64url(str) {
  return Buffer.from(str.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString();
}
function signToken(payload) {
  const body = b64url(JSON.stringify(payload));
  const sig = b64url(crypto.createHmac('sha256', SECRET).update(body).digest());
  return `${body}.${sig}`;
}
function verifyTokenRaw(token) {
  if (!token || typeof token !== 'string' || !token.includes('.')) return null;
  const [body, sig] = token.split('.');
  const expected = b64url(crypto.createHmac('sha256', SECRET).update(body).digest());
  if (sig !== expected) return null;
  try {
    const payload = JSON.parse(fromB64url(body));
    if (payload.exp && Date.now() > payload.exp) return null;
    return payload;
  } catch (e) {
    return null;
  }
}

async function logActivity(kind, detail) {
  try {
    const store = getBlobsStore('aipower-activity');
    const log = (await store.get('log', { type: 'json' }).catch(() => null)) || [];
    log.unshift({ kind, detail, at: new Date().toISOString() });
    await store.setJSON('log', log.slice(0, 300));
  } catch (e) { /* logging is best-effort */ }
}

function isMasterAdmin(payload) {
  if (!process.env.ADMIN_SECRET || payload.adminSecret !== process.env.ADMIN_SECRET) return false;
  if (process.env.ADMIN_2FA_CODE && payload.adminTwoFactorCode !== process.env.ADMIN_2FA_CODE) return false;
  return true;
}
async function isAnyAdmin(payload) {
  if (isMasterAdmin(payload)) return true;
  if (process.env.ADMIN_2FA_CODE && payload.adminTwoFactorCode !== process.env.ADMIN_2FA_CODE) return false;
  if (payload.adminUsername && payload.adminPassword) {
    try {
      const store = getBlobsStore('aipower-admins');
      const admin = await store.get(payload.adminUsername.trim().toLowerCase(), { type: 'json' });
      if (admin && hashPassword(payload.adminPassword, admin.salt) === admin.hash) return true;
    } catch (e) {}
  }
  return false;
}

exports.handler = async (event) => {
  if (event.httpMethod !== 'POST') {
    return { statusCode: 405, body: JSON.stringify({ error: 'Method not allowed' }) };
  }
  let payload;
  try { payload = JSON.parse(event.body || '{}'); }
  catch (e) { return { statusCode: 400, body: JSON.stringify({ error: 'Invalid JSON body' }) }; }

  const { action } = payload;

  // ==================== PUBLIC (no admin needed) ====================

  if (action === 'get_broadcast') {
    try {
      const store = getBlobsStore('aipower-settings');
      const b = await store.get('broadcast', { type: 'json' }).catch(() => null);
      return { statusCode: 200, body: JSON.stringify({ broadcast: (b && b.active) ? b : null }) };
    } catch (e) {
      return { statusCode: 200, body: JSON.stringify({ broadcast: null }) };
    }
  }

  if (action === 'get_maintenance') {
    try {
      const store = getBlobsStore('aipower-settings');
      const s = await store.get('general', { type: 'json' }).catch(() => null);
      return { statusCode: 200, body: JSON.stringify({ active: !!(s && s.maintenanceMode), message: (s && s.maintenanceMessage) || '' }) };
    } catch (e) {
      return { statusCode: 200, body: JSON.stringify({ active: false }) };
    }
  }

  if (action === 'verify') {
    const data = verifyTokenRaw(payload.token);
    if (!data) return { statusCode: 401, body: JSON.stringify({ error: 'invalid' }) };
    try {
      const store = getBlobsStore('aipower-users');
      const user = await store.get(data.u, { type: 'json' });
      if (!user) return { statusCode: 401, body: JSON.stringify({ error: 'invalid' }) };
      if (user.blocked) return { statusCode: 403, body: JSON.stringify({ error: 'blocked' }) };
      if ((user.tokenVersion || 0) !== (data.v || 0)) return { statusCode: 401, body: JSON.stringify({ error: 'stale' }) };
      return { statusCode: 200, body: JSON.stringify({ username: data.u }) };
    } catch (e) {
      return { statusCode: 401, body: JSON.stringify({ error: 'invalid' }) };
    }
  }

  // ==================== ADMIN ACTIONS ====================
  if (typeof action === 'string' && action.startsWith('admin_')) {
    const authorized = await isAnyAdmin(payload);
    if (!authorized) {
      return { statusCode: 401, body: JSON.stringify({ error: 'Неверный админ-доступ.' }) };
    }
    const store = getBlobsStore('aipower-users');
    const settingsStore = getBlobsStore('aipower-settings');
    const adminsStore = getBlobsStore('aipower-admins');

    try {
      if (action === 'admin_list') {
        const { blobs } = await store.list();
        const users = await Promise.all(blobs.map(async (b) => {
          const u = await store.get(b.key, { type: 'json' }).catch(() => null);
          return { username: b.key, createdAt: u && u.createdAt, lastLoginAt: u && u.lastLoginAt, blocked: !!(u && u.blocked), note: (u && u.note) || '' };
        }));
        return { statusCode: 200, body: JSON.stringify({ users }) };
      }

      if (action === 'admin_set_note') {
        const targetUsername = (payload.targetUsername || '').trim().toLowerCase();
        const note = (payload.note || '').slice(0, 300);
        const existing = await store.get(targetUsername, { type: 'json' });
        if (!existing) return { statusCode: 404, body: JSON.stringify({ error: 'Пользователь не найден.' }) };
        await store.setJSON(targetUsername, { ...existing, note });
        return { statusCode: 200, body: JSON.stringify({ ok: true }) };
      }

      if (action === 'admin_reset') {
        const targetUsername = (payload.targetUsername || '').trim().toLowerCase();
        const newPassword = payload.newPassword || '';
        if (!targetUsername) return { statusCode: 400, body: JSON.stringify({ error: 'Укажите логин пользователя.' }) };
        if (newPassword.length < 6) return { statusCode: 400, body: JSON.stringify({ error: 'Новый пароль — минимум 6 символов.' }) };
        const existing = await store.get(targetUsername, { type: 'json' });
        if (!existing) return { statusCode: 404, body: JSON.stringify({ error: 'Пользователь не найден.' }) };
        const salt = crypto.randomBytes(16).toString('hex');
        const hash = hashPassword(newPassword, salt);
        await store.setJSON(targetUsername, { ...existing, salt, hash, passwordResetAt: new Date().toISOString(), tokenVersion: (existing.tokenVersion || 0) + 1 });
        await logActivity('admin_reset', targetUsername);
        return { statusCode: 200, body: JSON.stringify({ ok: true }) };
      }

      if (action === 'admin_delete') {
        const targetUsername = (payload.targetUsername || '').trim().toLowerCase();
        if (!targetUsername) return { statusCode: 400, body: JSON.stringify({ error: 'Укажите логин пользователя.' }) };
        await store.delete(targetUsername);
        await logActivity('admin_delete', targetUsername);
        return { statusCode: 200, body: JSON.stringify({ ok: true }) };
      }

      if (action === 'admin_block' || action === 'admin_unblock') {
        const targetUsername = (payload.targetUsername || '').trim().toLowerCase();
        const existing = await store.get(targetUsername, { type: 'json' });
        if (!existing) return { statusCode: 404, body: JSON.stringify({ error: 'Пользователь не найден.' }) };
        const blocked = action === 'admin_block';
        await store.setJSON(targetUsername, { ...existing, blocked, tokenVersion: (existing.tokenVersion || 0) + 1 });
        await logActivity(blocked ? 'block' : 'unblock', targetUsername);
        return { statusCode: 200, body: JSON.stringify({ ok: true }) };
      }

      if (action === 'admin_force_logout') {
        const targetUsername = (payload.targetUsername || '').trim().toLowerCase();
        const existing = await store.get(targetUsername, { type: 'json' });
        if (!existing) return { statusCode: 404, body: JSON.stringify({ error: 'Пользователь не найден.' }) };
        await store.setJSON(targetUsername, { ...existing, tokenVersion: (existing.tokenVersion || 0) + 1 });
        await logActivity('force_logout', targetUsername);
        return { statusCode: 200, body: JSON.stringify({ ok: true }) };
      }

      if (action === 'admin_activity_log') {
        const activityStore = getBlobsStore('aipower-activity');
        const log = (await activityStore.get('log', { type: 'json' }).catch(() => null)) || [];
        return { statusCode: 200, body: JSON.stringify({ log: log.slice(0, 200) }) };
      }

      if (action === 'admin_health') {
        const result = { blobs: false, gemini: false, sessionSecretSet: !!process.env.SESSION_SECRET, siteBlobsConfig: !!(process.env.NETLIFY_SITE_ID && process.env.NETLIFY_API_TOKEN), twoFaEnabled: !!process.env.ADMIN_2FA_CODE };
        try { await store.setJSON('__health_check__', { at: Date.now() }); result.blobs = true; } catch (e) {}
        result.gemini = !!process.env.GEMINI_API_KEY;
        try {
          const { blobs } = await store.list();
          const users = await Promise.all(blobs.map(b => store.get(b.key, { type: 'json' }).catch(() => null)));
          result.lockedAccounts = users.filter(u => u && u.lockedUntil && u.lockedUntil > Date.now()).length;
        } catch (e) { result.lockedAccounts = 0; }
        return { statusCode: 200, body: JSON.stringify(result) };
      }

      if (action === 'admin_broadcast_set') {
        const text = (payload.text || '').slice(0, 500);
        const active = !!payload.active;
        await settingsStore.setJSON('broadcast', { text, active, updatedAt: new Date().toISOString() });
        await logActivity('broadcast_set', active ? text.slice(0, 60) : '(deactivated)');
        return { statusCode: 200, body: JSON.stringify({ ok: true }) };
      }
      if (action === 'admin_broadcast_get') {
        const b = await settingsStore.get('broadcast', { type: 'json' }).catch(() => null);
        return { statusCode: 200, body: JSON.stringify({ broadcast: b || { text: '', active: false } }) };
      }

      if (action === 'admin_settings_get') {
        const s = (await settingsStore.get('general', { type: 'json' }).catch(() => null)) || {};
        return { statusCode: 200, body: JSON.stringify({
          siteName: s.siteName || 'AIPOWER',
          blockedUsernames: s.blockedUsernames || [],
          maintenanceMode: !!s.maintenanceMode,
          maintenanceMessage: s.maintenanceMessage || '',
          minPasswordLength: s.minPasswordLength || 6,
          sessionDays: s.sessionDays || 30,
          maxUsers: s.maxUsers || '',
        }) };
      }
      if (action === 'admin_settings_set') {
        const s = (await settingsStore.get('general', { type: 'json' }).catch(() => null)) || {};
        const next = { ...s };
        if (typeof payload.siteName === 'string') next.siteName = payload.siteName.slice(0, 40);
        if (Array.isArray(payload.blockedUsernames)) next.blockedUsernames = payload.blockedUsernames.slice(0, 200).map(x => String(x).toLowerCase());
        if (typeof payload.maintenanceMode === 'boolean') next.maintenanceMode = payload.maintenanceMode;
        if (typeof payload.maintenanceMessage === 'string') next.maintenanceMessage = payload.maintenanceMessage.slice(0, 300);
        if (payload.minPasswordLength) next.minPasswordLength = Math.max(4, Math.min(64, Number(payload.minPasswordLength)));
        if (payload.sessionDays) next.sessionDays = Math.max(1, Math.min(365, Number(payload.sessionDays)));
        if (payload.maxUsers !== undefined) next.maxUsers = payload.maxUsers ? Number(payload.maxUsers) : '';
        await settingsStore.setJSON('general', next);
        await logActivity('settings_set', JSON.stringify(next).slice(0, 100));
        return { statusCode: 200, body: JSON.stringify({ ok: true }) };
      }

      if (action === 'admin_backup') {
        const { blobs } = await store.list();
        const users = await Promise.all(blobs.map(async (b) => {
          const u = await store.get(b.key, { type: 'json' });
          return { username: b.key, ...u };
        }));
        const settings = (await settingsStore.get('general', { type: 'json' }).catch(() => null)) || {};
        const broadcast = (await settingsStore.get('broadcast', { type: 'json' }).catch(() => null)) || {};
        return { statusCode: 200, body: JSON.stringify({ exportedAt: new Date().toISOString(), users, settings, broadcast }) };
      }

      if (action === 'admin_restore') {
        const backup = payload.backup;
        if (!backup || !Array.isArray(backup.users)) {
          return { statusCode: 400, body: JSON.stringify({ error: 'Backup fayli noto\'g\'ri formatda.' }) };
        }
        let restored = 0;
        for (const u of backup.users) {
          if (u && u.hash && u.salt) {
            const uname = (u.username || '').trim().toLowerCase();
            if (!uname) continue;
            const { username, ...rest } = u;
            await store.setJSON(uname, rest);
            restored++;
          }
        }
        if (backup.settings) await settingsStore.setJSON('general', backup.settings);
        if (backup.broadcast) await settingsStore.setJSON('broadcast', backup.broadcast);
        await logActivity('restore', `${restored} users`);
        return { statusCode: 200, body: JSON.stringify({ ok: true, restored }) };
      }

      if (action === 'admin_trim_log') {
        const days = Number(payload.days) || 30;
        const activityStore = getBlobsStore('aipower-activity');
        const log = (await activityStore.get('log', { type: 'json' }).catch(() => null)) || [];
        const cutoff = Date.now() - days * 24 * 60 * 60 * 1000;
        const trimmed = log.filter(l => new Date(l.at).getTime() >= cutoff);
        await activityStore.setJSON('log', trimmed);
        await logActivity('log_trimmed', `${log.length - trimmed.length} removed`);
        return { statusCode: 200, body: JSON.stringify({ ok: true, removed: log.length - trimmed.length, remaining: trimmed.length }) };
      }

      if (action === 'admin_test_gemini') {
        const apiKey = process.env.GEMINI_API_KEY;
        if (!apiKey) return { statusCode: 200, body: JSON.stringify({ ok: false, error: 'GEMINI_API_KEY sozlanmagan.' }) };
        try {
          const resp = await fetch(
            `https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-flash-lite:generateContent?key=${apiKey}`,
            { method: 'POST', headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ contents: [{ role: 'user', parts: [{ text: 'Skажи одно слово: OK' }] }], generationConfig: { maxOutputTokens: 10 } }) }
          );
          const ok = resp.ok;
          const data = ok ? await resp.json() : await resp.text();
          return { statusCode: 200, body: JSON.stringify({ ok, detail: ok ? 'API javob berdi' : String(data).slice(0, 200) }) };
        } catch (e) {
          return { statusCode: 200, body: JSON.stringify({ ok: false, error: String(e.message) }) };
        }
      }

      if (action === 'admin_add_admin') {
        if (!isMasterAdmin(payload)) {
          return { statusCode: 401, body: JSON.stringify({ error: 'Только главный админ может добавлять других админов.' }) };
        }
        const newAdminUsername = (payload.newAdminUsername || '').trim().toLowerCase();
        const newAdminPassword = payload.newAdminPassword || '';
        if (!newAdminUsername || newAdminPassword.length < 6) {
          return { statusCode: 400, body: JSON.stringify({ error: 'Login va parol (kamida 6 belgi) kerak.' }) };
        }
        const salt = crypto.randomBytes(16).toString('hex');
        const hash = hashPassword(newAdminPassword, salt);
        await adminsStore.setJSON(newAdminUsername, { salt, hash, createdAt: new Date().toISOString() });
        await logActivity('admin_added', newAdminUsername);
        return { statusCode: 200, body: JSON.stringify({ ok: true }) };
      }
      if (action === 'admin_list_admins') {
        const { blobs } = await adminsStore.list();
        return { statusCode: 200, body: JSON.stringify({ admins: blobs.map(b => b.key) }) };
      }
      if (action === 'admin_remove_admin') {
        if (!isMasterAdmin(payload)) {
          return { statusCode: 401, body: JSON.stringify({ error: 'Только главный админ может удалять админов.' }) };
        }
        const rm = (payload.targetAdminUsername || '').trim().toLowerCase();
        await adminsStore.delete(rm);
        await logActivity('admin_removed', rm);
        return { statusCode: 200, body: JSON.stringify({ ok: true }) };
      }

      return { statusCode: 400, body: JSON.stringify({ error: 'Unknown admin action' }) };
    } catch (e) {
      console.error('admin action error:', action, e.message, e.stack);
      return { statusCode: 500, body: JSON.stringify({ error: 'Ошибка сервера', detail: String(e.message) }) };
    }
  }

  // ==================== REGULAR USER ACTIONS ====================

  if (action === 'change_password') {
    const data = verifyTokenRaw(payload.token);
    if (!data) return { statusCode: 401, body: JSON.stringify({ error: 'Сессия истекла, войдите снова.' }) };
    const { oldPassword, newPassword } = payload;
    if (!oldPassword || !newPassword || newPassword.length < 6) {
      return { statusCode: 400, body: JSON.stringify({ error: 'Введите старый пароль и новый (минимум 6 символов).' }) };
    }
    try {
      const store = getBlobsStore('aipower-users');
      const user = await store.get(data.u, { type: 'json' });
      if (!user) return { statusCode: 404, body: JSON.stringify({ error: 'Пользователь не найден.' }) };
      if (hashPassword(oldPassword, user.salt) !== user.hash) {
        return { statusCode: 401, body: JSON.stringify({ error: 'Старый пароль неверен.' }) };
      }
      const salt = crypto.randomBytes(16).toString('hex');
      const hash = hashPassword(newPassword, salt);
      const tokenVersion = (user.tokenVersion || 0) + 1;
      await store.setJSON(data.u, { ...user, salt, hash, tokenVersion, passwordChangedAt: new Date().toISOString() });
      await logActivity('self_password_change', data.u);
      const token = signToken({ u: data.u, v: tokenVersion, exp: Date.now() + TOKEN_TTL_MS });
      return { statusCode: 200, body: JSON.stringify({ token }) };
    } catch (e) {
      return { statusCode: 500, body: JSON.stringify({ error: 'Ошибка сервера', detail: String(e.message) }) };
    }
  }

  const { username, password } = payload;
  if (!username || !password || typeof username !== 'string' || typeof password !== 'string') {
    return { statusCode: 400, body: JSON.stringify({ error: 'Логин и пароль обязательны.' }) };
  }
  const uname = username.trim().toLowerCase();
  if (uname.length < 3 || uname.length > 30 || !/^[a-z0-9_.-]+$/.test(uname)) {
    return { statusCode: 400, body: JSON.stringify({ error: 'Логин: 3-30 символов, латиница/цифры/._-' }) };
  }
  if (password.length < 6) {
    return { statusCode: 400, body: JSON.stringify({ error: 'Пароль должен быть не короче 6 символов.' }) };
  }

  let store;
  try { store = getBlobsStore('aipower-users'); }
  catch (e) { return { statusCode: 500, body: JSON.stringify({ error: 'Хранилище недоступно', detail: String(e.message) }) }; }

  if (action === 'register') {
    try {
      const existing = await store.get(uname, { type: 'json' });
      if (existing) return { statusCode: 409, body: JSON.stringify({ error: 'Этот логин уже занят.' }) };
      try {
        const settingsStore = getBlobsStore('aipower-settings');
        const s = await settingsStore.get('general', { type: 'json' }).catch(() => null);
        if (s && Array.isArray(s.blockedUsernames) && s.blockedUsernames.includes(uname)) {
          return { statusCode: 403, body: JSON.stringify({ error: 'Этот логин запрещён.' }) };
        }
        if (s && s.minPasswordLength && password.length < Number(s.minPasswordLength)) {
          return { statusCode: 400, body: JSON.stringify({ error: `Пароль должен быть не короче ${s.minPasswordLength} символов.` }) };
        }
        if (s && s.maxUsers) {
          const { blobs } = await store.list();
          if (blobs.length >= Number(s.maxUsers)) {
            return { statusCode: 403, body: JSON.stringify({ error: 'Достигнут лимит регистраций.' }) };
          }
        }
      } catch (e) {}
      const salt = crypto.randomBytes(16).toString('hex');
      const hash = hashPassword(password, salt);
      await store.setJSON(uname, { salt, hash, createdAt: new Date().toISOString(), tokenVersion: 0 });
      await logActivity('register', uname);
      const token = signToken({ u: uname, v: 0, exp: Date.now() + TOKEN_TTL_MS });
      return { statusCode: 200, body: JSON.stringify({ token, username: uname }) };
    } catch (e) {
      console.error('register error:', e.message);
      return { statusCode: 500, body: JSON.stringify({ error: 'Хранилище недоступно', detail: String(e.message) }) };
    }
  }

  if (action === 'login') {
    try {
      const user = await store.get(uname, { type: 'json' });
      if (!user) return { statusCode: 401, body: JSON.stringify({ error: 'Неверный логин или пароль.' }) };

      // brute-force protection
      if (user.lockedUntil && Date.now() < user.lockedUntil) {
        const mins = Math.ceil((user.lockedUntil - Date.now()) / 60000);
        return { statusCode: 429, body: JSON.stringify({ error: `Слишком много попыток. Попробуйте через ${mins} мин.` }) };
      }

      const hash = hashPassword(password, user.salt);
      if (hash !== user.hash) {
        const attempts = (user.failedAttempts || 0) + 1;
        const update = { ...user, failedAttempts: attempts };
        if (attempts >= MAX_LOGIN_ATTEMPTS) {
          update.lockedUntil = Date.now() + LOCKOUT_MS;
          update.failedAttempts = 0;
          await logActivity('login_locked', uname);
        }
        await store.setJSON(uname, update).catch(() => {});
        return { statusCode: 401, body: JSON.stringify({ error: 'Неверный логин или пароль.' }) };
      }
      if (user.blocked) return { statusCode: 403, body: JSON.stringify({ error: 'Аккаунт заблокирован администратором.' }) };

      try {
        const settingsStore = getBlobsStore('aipower-settings');
        const s = await settingsStore.get('general', { type: 'json' }).catch(() => null);
        if (s && s.maintenanceMode) {
          return { statusCode: 503, body: JSON.stringify({ error: s.maintenanceMessage || 'Идут технические работы. Попробуйте позже.' }) };
        }
      } catch (e) {}

      await store.setJSON(uname, { ...user, lastLoginAt: new Date().toISOString(), failedAttempts: 0, lockedUntil: null }).catch(() => {});
      const clientIp = event.headers['x-nf-client-connection-ip'] || event.headers['client-ip'] || '';
      await logActivity('login', clientIp ? `${uname} · ${clientIp}` : uname);
      let ttl = TOKEN_TTL_MS;
      try {
        const settingsStore2 = getBlobsStore('aipower-settings');
        const s2 = await settingsStore2.get('general', { type: 'json' }).catch(() => null);
        if (s2 && s2.sessionDays) ttl = Number(s2.sessionDays) * 24 * 60 * 60 * 1000;
      } catch (e) {}
      const token = signToken({ u: uname, v: user.tokenVersion || 0, exp: Date.now() + ttl });
      return { statusCode: 200, body: JSON.stringify({ token, username: uname }) };
    } catch (e) {
      console.error('login error:', e.message);
      return { statusCode: 500, body: JSON.stringify({ error: 'Хранилище недоступно', detail: String(e.message) }) };
    }
  }

  return { statusCode: 400, body: JSON.stringify({ error: 'Unknown action' }) };
};
