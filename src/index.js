const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, X-Telegram-Init-Data',
  'Content-Type': 'application/json; charset=utf-8',
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: corsHeaders });
}

function hex(buffer) {
  return [...new Uint8Array(buffer)].map(b => b.toString(16).padStart(2, '0')).join('');
}

async function hmac(keyBytes, message) {
  const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(message)));
}

async function validateTelegramInitData(initData, botToken, maxAgeSeconds = 86400) {
  if (!initData || !botToken) throw new Error('telegram_auth_missing');
  const params = new URLSearchParams(initData);
  const receivedHash = params.get('hash');
  const authDate = Number(params.get('auth_date'));
  if (!receivedHash || !Number.isFinite(authDate)) throw new Error('telegram_auth_malformed');
  const now = Math.floor(Date.now() / 1000);
  if (authDate > now + 60 || now - authDate > maxAgeSeconds) throw new Error('telegram_auth_expired');
  params.delete('hash');
  const dataCheckString = [...params.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([k, v]) => `${k}=${v}`).join('\n');
  const secretKey = await hmac(new TextEncoder().encode('WebAppData'), botToken);
  const calculatedHash = hex(await hmac(secretKey, dataCheckString));
  if (calculatedHash.length !== receivedHash.length) throw new Error('telegram_auth_invalid');
  let diff = 0;
  for (let i = 0; i < calculatedHash.length; i++) diff |= calculatedHash.charCodeAt(i) ^ receivedHash.toLowerCase().charCodeAt(i);
  if (diff !== 0) throw new Error('telegram_auth_invalid');
  const userRaw = params.get('user');
  if (!userRaw) throw new Error('telegram_user_missing');
  let user;
  try { user = JSON.parse(userRaw); } catch { throw new Error('telegram_user_malformed'); }
  if (!user.id) throw new Error('telegram_user_missing');
  return user;
}

async function supabaseRpc(env, name, args) {
  const response = await fetch(`${env.SUPABASE_URL}/rest/v1/rpc/${name}`, {
    method: 'POST',
    headers: {
      apikey: env.SUPABASE_SERVICE_ROLE_KEY,
      Authorization: `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(args),
  });
  const body = await response.text();
  if (!response.ok) throw new Error(`database_error_${response.status}: ${body.slice(0, 300)}`);
  return body ? JSON.parse(body) : null;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === '/health' && request.method === 'GET') {
      return json({ ok: true, service: 'AdsBox API', stage: 1, frontend: 'enabled' });
    }

    if (url.pathname === '/api/bootstrap') {
      if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: corsHeaders });
      if (request.method !== 'POST') return json({ ok: false, error: 'method_not_allowed' }, 405);
      try {
        for (const key of ['SUPABASE_URL', 'SUPABASE_SERVICE_ROLE_KEY', 'TELEGRAM_BOT_TOKEN']) {
          if (!env[key]) throw new Error(`missing_server_config_${key}`);
        }
        const initData = request.headers.get('X-Telegram-Init-Data');
        const telegramUser = await validateTelegramInitData(initData, env.TELEGRAM_BOT_TOKEN);
        const result = await supabaseRpc(env, 'adsbox_bootstrap_user', {
          p_telegram_user_id: telegramUser.id,
          p_first_name: telegramUser.first_name || '',
          p_last_name: telegramUser.last_name || null,
          p_username: telegramUser.username || null,
          p_photo_url: telegramUser.photo_url || null,
        });
        return json({ ok: true, data: result });
      } catch (error) {
        const message = String(error?.message || 'internal_error');
        const status = message.startsWith('telegram_') ? 401 : 500;
        return json({ ok: false, error: message }, status);
      }
    }

    // Serve the mini-app static files for / and other non-API paths.
    if (env.ASSETS) return env.ASSETS.fetch(request);
    return json({ ok: false, error: 'not_found' }, 404);
  },
};
