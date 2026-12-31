
const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, X-Telegram-Init-Data',
  'Content-Type': 'application/json; charset=utf-8',
};

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...corsHeaders, ...extraHeaders },
  });
}

function hex(buffer) {
  return [...new Uint8Array(buffer)]
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

async function hmac(keyBytes, message) {
  const key = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );

  return new Uint8Array(
    await crypto.subtle.sign(
      'HMAC',
      key,
      new TextEncoder().encode(message)
    )
  );
}

function constantTimeEqual(left, right) {
  const a = new TextEncoder().encode(String(left));
  const b = new TextEncoder().encode(String(right));

  let diff = a.length ^ b.length;
  const length = Math.max(a.length, b.length);

  for (let i = 0; i < length; i++) {
    diff |= (a[i] || 0) ^ (b[i] || 0);
  }

  return diff === 0;
}

async function validateTelegramInitData(
  initData,
  botToken,
  maxAgeSeconds = 86400
) {
  if (!initData || !botToken) {
    throw new Error('telegram_auth_missing');
  }

  const params = new URLSearchParams(initData);
  const receivedHash = params.get('hash');
  const authDate = Number(params.get('auth_date'));

  if (!receivedHash || !Number.isFinite(authDate)) {
    throw new Error('telegram_auth_malformed');
  }

  const now = Math.floor(Date.now() / 1000);

  if (authDate > now + 60 || now - authDate > maxAgeSeconds) {
    throw new Error('telegram_auth_expired');
  }

  params.delete('hash');

  const dataCheckString = [...params.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${k}=${v}`)
    .join('\n');

  const secretKey = await hmac(
    new TextEncoder().encode('WebAppData'),
    botToken
  );

  const calculatedHash = hex(
    await hmac(secretKey, dataCheckString)
  );

  if (
    !constantTimeEqual(
      calculatedHash.toLowerCase(),
      receivedHash.toLowerCase()
    )
  ) {
    throw new Error('telegram_auth_invalid');
  }

  const userRaw = params.get('user');

  if (!userRaw) {
    throw new Error('telegram_user_missing');
  }

  let user;

  try {
    user = JSON.parse(userRaw);
  } catch {
    throw new Error('telegram_user_malformed');
  }

  if (!user.id) {
    throw new Error('telegram_user_missing');
  }

  return user;
}

async function supabaseRpc(env, name, args, timeoutMs = 1800) {
  const response = await fetch(
    `${env.SUPABASE_URL}/rest/v1/rpc/${name}`,
    {
      method: 'POST',
      headers: {
        apikey: env.SUPABASE_SERVICE_ROLE_KEY,
        Authorization: `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(args),
      signal: AbortSignal.timeout(timeoutMs),
    }
  );

  const body = await response.text();

  if (!response.ok) {
    throw new Error(`database_error_${response.status}`);
  }

  return body ? JSON.parse(body) : null;
}

function isUuid(value) {
  return (
    typeof value === 'string' &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value)
  );
}

async function telegramMembership(env, row) {
  const response = await fetch(
    `https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/getChatMember`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        chat_id: row.chat_id,
        user_id: row.telegram_user_id,
      }),
      signal: AbortSignal.timeout(1400),
    }
  );

  const payload = await response.json();

  if (!response.ok || payload?.ok !== true || !payload.result) {
    throw new Error('telegram_membership_check_failed');
  }

  const member = payload.result;

  if (
    member.status === 'creator' ||
    member.status === 'administrator' ||
    member.status === 'member'
  ) {
    return true;
  }

  if (member.status === 'restricted') {
    return member.is_member === true;
  }

  if (member.status === 'left' || member.status === 'kicked') {
    return false;
  }

  throw new Error('telegram_unknown_member_status');
}

async function recordMembership(env, item) {
  return supabaseRpc(
    env,
    'adsbox_record_membership_check_result',
    {
      p_session_id: item.session_id,
      p_claim_token: item.claim_token,
      p_is_member: item.is_member,
    },
    1600
  );
}

/* =========================================================
   DESTINATION VERIFICATION
========================================================= */

async function telegramApi(env, method, params = {}) {
  const response = await fetch(
    `https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/${method}`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(params),
      signal: AbortSignal.timeout(5000),
    }
  );

  let payload;

  try {
    payload = await response.json();
  } catch {
    throw new Error('telegram_invalid_response');
  }

  if (!response.ok || payload?.ok !== true) {
    throw new Error('telegram_api_request_failed');
  }

  return payload.result;
}

function normalizePublicUsername(value) {
  if (typeof value !== 'string') return null;

  const username = value.trim().replace(/^@/, '');

  if (!/^[A-Za-z][A-Za-z0-9_]{4,31}$/.test(username)) {
    return null;
  }

  return username;
}

async function verifyAndRegisterDestination(
  env,
  telegramUser,
  username
) {
  const normalizedUsername = normalizePublicUsername(username);

  if (!normalizedUsername) {
    throw new Error('invalid_public_username');
  }

  const chat = await telegramApi(env, 'getChat', {
    chat_id: '@' + normalizedUsername,
  });

  if (
    !chat ||
    !['channel', 'group', 'supergroup'].includes(chat.type) ||
    !chat.username ||
    chat.username.toLowerCase() !== normalizedUsername.toLowerCase()
  ) {
    throw new Error('unsupported_destination');
  }

  const bot = await telegramApi(env, 'getMe');

  if (!bot?.id || bot.is_bot !== true) {
    throw new Error('telegram_bot_identity_invalid');
  }

  const botMember = await telegramApi(env, 'getChatMember', {
    chat_id: chat.id,
    user_id: bot.id,
  });

  if (
    !botMember ||
    !['administrator', 'creator'].includes(botMember.status)
  ) {
    throw new Error('bot_is_not_admin');
  }

  const destinationType =
    chat.type === 'channel' ? 'channel' : 'group';

  const result = await supabaseRpc(
    env,
    'adsbox_upsert_verified_destination',
    {
      p_telegram_user_id: telegramUser.id,
      p_chat_id: chat.id,
      p_destination_type: destinationType,
      p_title: chat.title || '',
      p_username: chat.username,
    },
    5000
  );

  if (!result?.success || !result?.destination_id) {
    throw new Error('destination_registration_failed');
  }

  return {
    destination_id: result.destination_id,
    chat_id: String(result.chat_id),
    title: result.title,
    username: result.username,
    destination_type: result.destination_type,
    status: result.status,
    bot_admin_verified: true,
  };
}

function destinationErrorResponse(error) {
  const message = String(error?.message || '');

  if (
    message.startsWith('telegram_auth_') ||
    message.startsWith('telegram_user_')
  ) {
    return json(
      { ok: false, error: 'telegram_auth_invalid' },
      401
    );
  }

  if (
    message === 'invalid_public_username' ||
    message === 'unsupported_destination'
  ) {
    return json(
      { ok: false, error: message },
      400
    );
  }

  if (message === 'bot_is_not_admin') {
    return json(
      { ok: false, error: message },
      403
    );
  }

  if (message === 'telegram_api_request_failed') {
    return json(
      {
        ok: false,
        error: 'destination_not_found_or_unavailable',
      },
      400
    );
  }

  if (message === 'destination_unavailable') {
    return json(
      { ok: false, error: message },
      409
    );
  }

  return json(
    {
      ok: false,
      error: 'destination_verification_failed',
    },
    500
  );
}
export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === '/health' && request.method === 'GET') {
      if (!env.MEMBERSHIP_CHECK_QUEUE) {
        return json({
          ok: false,
          service: 'AdsBox API',
          stage: 2,
          membership_queue: 'binding_missing',
        }, 503);
      }

      try {
        const healthId = env.MEMBERSHIP_CHECK_QUEUE.idFromName(
          'adsbox-membership-queue-health'
        );

        const healthStub = env.MEMBERSHIP_CHECK_QUEUE.get(healthId);

        const healthResponse = await healthStub.fetch(
          'https://membership-queue.internal/health',
          {
            method: 'GET',
            signal: AbortSignal.timeout(2000),
          }
        );

        if (!healthResponse.ok) {
          throw new Error(
            `durable_object_health_${healthResponse.status}`
          );
        }

        const health = await healthResponse.json();

        if (
          health?.ok !== true ||
          health?.class !== 'MembershipCheckQueue'
        ) {
          throw new Error('durable_object_health_invalid');
        }

        return json({
          ok: true,
          service: 'AdsBox API',
          stage: 2,
          membership_queue: 'connected',
        });
      } catch (error) {
        return json({
          ok: false,
          service: 'AdsBox API',
          stage: 2,
          membership_queue: 'unavailable',
          error: String(
            error?.message || 'durable_object_unavailable'
          ),
        }, 503);
      }
    }

    if (url.pathname === '/internal/membership-checks/wake') {
      if (request.method !== 'POST') {
        return json({
          ok: false,
          error: 'method_not_allowed',
        }, 405);
      }

      if (!env.ADSBOX_WEBHOOK_SECRET) {
        return json({
          ok: false,
          error: 'webhook_secret_not_configured',
        }, 503);
      }

      const authorization =
        request.headers.get('Authorization') || '';

      if (
        !constantTimeEqual(
          authorization,
          `Bearer ${env.ADSBOX_WEBHOOK_SECRET}`
        )
      ) {
        return json({
          ok: false,
          error: 'unauthorized',
        }, 401);
      }

      let body;

      try {
        body = await request.json();
      } catch {
        return json({
          ok: false,
          error: 'invalid_json',
        }, 400);
      }

      if (
        body?.event !== 'manual_membership_check_ready' ||
        !isUuid(body?.session_id)
      ) {
        return json({
          ok: false,
          error: 'invalid_event',
        }, 400);
      }

      if (!env.MEMBERSHIP_CHECK_QUEUE) {
        return json({
          ok: false,
          error: 'durable_object_binding_missing',
        }, 503);
      }

      const shard =
        parseInt(body.session_id.slice(0, 2), 16) % 8;

      const id = env.MEMBERSHIP_CHECK_QUEUE.idFromName(
        `manual-view-membership-checks-${shard}`
      );

      const stub = env.MEMBERSHIP_CHECK_QUEUE.get(id);

      const response = await stub.fetch(
        'https://membership-queue.internal/wake',
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            session_id: body.session_id,
          }),
        }
      );

      if (!response.ok) {
        return json({
          ok: false,
          error: 'queue_wake_failed',
        }, 502);
      }

      return json({
        ok: true,
        accepted: true,
      }, 202);
    }

    if (url.pathname === '/api/bootstrap') {
      if (request.method === 'OPTIONS') {
        return new Response(null, {
          status: 204,
          headers: corsHeaders,
        });
      }

      if (request.method !== 'POST') {
        return json({
          ok: false,
          error: 'method_not_allowed',
        }, 405);
      }

      try {
        for (const key of [
          'SUPABASE_URL',
          'SUPABASE_SERVICE_ROLE_KEY',
          'TELEGRAM_BOT_TOKEN',
        ]) {
          if (!env[key]) {
            throw new Error(
              `missing_server_config_${key}`
            );
          }
        }

        const initData = request.headers.get(
          'X-Telegram-Init-Data'
        );

        const telegramUser = await validateTelegramInitData(
          initData,
          env.TELEGRAM_BOT_TOKEN
        );

        const result = await supabaseRpc(
          env,
          'adsbox_bootstrap_user',
          {
            p_telegram_user_id: telegramUser.id,
            p_first_name: telegramUser.first_name || '',
            p_last_name: telegramUser.last_name || null,
            p_username: telegramUser.username || null,
            p_photo_url: telegramUser.photo_url || null,
          }
        );

        return json({
          ok: true,
          data: result,
        });
      } catch (error) {
        const message = String(
          error?.message || 'internal_error'
        );

        const status = message.startsWith('telegram_')
          ? 401
          : 500;

        return json({
          ok: false,
          error: message,
        }, status);
      }
    }

    if (url.pathname === '/api/destinations/verify') {
      if (request.method === 'OPTIONS') {
        return new Response(null, {
          status: 204,
          headers: corsHeaders,
        });
      }

      if (request.method !== 'POST') {
        return json({
          ok: false,
          error: 'method_not_allowed',
        }, 405);
      }

      try {
        for (const key of [
          'SUPABASE_URL',
          'SUPABASE_SERVICE_ROLE_KEY',
          'TELEGRAM_BOT_TOKEN',
        ]) {
          if (!env[key]) {
            return json({
              ok: false,
              error: `missing_server_config_${key}`,
            }, 503);
          }
        }

        const initData = request.headers.get(
          'X-Telegram-Init-Data'
        );

        const telegramUser = await validateTelegramInitData(
          initData,
          env.TELEGRAM_BOT_TOKEN
        );

        let body;

        try {
          body = await request.json();
        } catch {
          return json({
            ok: false,
            error: 'invalid_json',
          }, 400);
        }

        if (
          !body ||
          typeof body !== 'object' ||
          Array.isArray(body)
        ) {
          return json({
            ok: false,
            error: 'invalid_request_body',
          }, 400);
        }

        const username = normalizePublicUsername(
          body.username
        );

        const result = await verifyAndRegisterDestination(
          env,
          telegramUser,
          username
        );

        return json({
          ok: true,
          data: result,
        });
      } catch (error) {
        return destinationErrorResponse(error);
      }
    }

    if (env.ASSETS) {
      return env.ASSETS.fetch(request);
    }

    return json({
      ok: false,
      error: 'not_found',
    }, 404);
  },
};
/**
 * Eight deterministic Durable Object shards coordinate the manual-view queue.
 * Each shard persists wake generations and ambiguous result writes, then uses
 * alarms to retry transient failures without depending on the Mini App staying open.
 */
export class MembershipCheckQueue {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
  }

  async fetch(request) {
    const url = new URL(request.url);

    if (url.pathname === '/health' && request.method === 'GET') {
      return Response.json({
        ok: true,
        class: 'MembershipCheckQueue',
      });
    }

    if (request.method !== 'POST') {
      return new Response('Method Not Allowed', {
        status: 405,
      });
    }

    if (url.pathname !== '/wake') {
      return new Response('Not Found', {
        status: 404,
      });
    }

    let body;

    try {
      body = await request.json();
    } catch {
      return new Response('Bad Request', {
        status: 400,
      });
    }

    if (!isUuid(body?.session_id)) {
      return new Response('Bad Request', {
        status: 400,
      });
    }

    await this.ctx.storage.transaction(async txn => {
      const generation =
        (await txn.get('wake_generation')) || 0;

      await txn.put('wake_generation', generation + 1);
      await txn.put(
        'last_wake_session_id',
        body.session_id
      );
      await txn.put('claim_failures', 0);
    });

    await this.ctx.storage.setAlarm(Date.now() + 50);

    return Response.json({
      ok: true,
      accepted: true,
    }, {
      status: 202,
    });
  }

  async alarm() {
    const generationAtStart =
      (await this.ctx.storage.get('wake_generation')) || 0;

    let nextAlarmAt = null;

    const storedRetryAt =
      await this.ctx.storage.get('retry_at');

    if (storedRetryAt && storedRetryAt <= Date.now()) {
      await this.ctx.storage.delete('retry_at');
    }

    // Retry result writes first. A timeout may have happened after PostgreSQL
    // committed the result; the RPC safely returns already_recorded then.
    const pendingResults =
      (await this.ctx.storage.get('pending_results')) || [];

    const pendingOutcomes = await Promise.all(
      pendingResults.map(async item => {
        try {
          const result = await recordMembership(
            this.env,
            item
          );

          return {
            item,
            keep: ![
              'recorded',
              'already_recorded',
              'result_conflict',
              'claim_invalid_or_expired',
            ].includes(result),
            retryClaim:
              result === 'claim_invalid_or_expired',
          };
        } catch {
          return {
            item,
            keep: true,
            retryClaim: false,
          };
        }
      })
    );

    const remainingResults = pendingOutcomes
      .filter(x => x.keep)
      .map(x => x.item);

    await this.ctx.storage.put(
      'pending_results',
      remainingResults
    );

    if (remainingResults.length) {
      nextAlarmAt = Math.min(
        nextAlarmAt || Infinity,
        Date.now() + 500
      );
    }

    if (pendingOutcomes.some(x => x.retryClaim)) {
      nextAlarmAt = Math.min(
        nextAlarmAt || Infinity,
        Date.now() + 100
      );
    }

    // A single batch is claimed atomically by Supabase (maximum five rows).
    try {
      for (const key of [
        'SUPABASE_URL',
        'SUPABASE_SERVICE_ROLE_KEY',
        'TELEGRAM_BOT_TOKEN',
      ]) {
        if (!this.env[key]) {
          throw new Error(
            `missing_server_config_${key}`
          );
        }
      }

      const claimed = await supabaseRpc(
        this.env,
        'adsbox_claim_membership_checks',
        {},
        1800
      );

      const rows = Array.isArray(claimed)
        ? claimed
        : [];

      const outcomes = await Promise.all(
        rows.map(async row => {
          try {
            const is_member = await telegramMembership(
              this.env,
              row
            );

            return {
              session_id: row.session_id,
              claim_token: row.claim_token,
              is_member,
              outcome: 'result',
            };
          } catch {
            return {
              claim_expires_at: row.claim_expires_at,
              membership_check_deadline:
                row.membership_check_deadline,
              outcome: 'retry',
            };
          }
        })
      );

      const newPending = outcomes
        .filter(outcome => outcome.outcome === 'result')
        .map(outcome => ({
          session_id: outcome.session_id,
          claim_token: outcome.claim_token,
          is_member: outcome.is_member,
        }));

      for (const outcome of outcomes.filter(
        x => x.outcome === 'retry'
      )) {
        const retryAt =
          Date.parse(outcome.claim_expires_at) + 100;

        if (
          Number.isFinite(retryAt) &&
          retryAt + 4500 <
            Date.parse(outcome.membership_check_deadline)
        ) {
          const previousRetryAt =
            (await this.ctx.storage.get('retry_at')) ||
            Infinity;

          await this.ctx.storage.put(
            'retry_at',
            Math.min(previousRetryAt, retryAt)
          );
        }
      }

      if (newPending.length) {
        const current =
          (await this.ctx.storage.get('pending_results')) ||
          [];

        const combined = [
          ...current,
          ...newPending,
        ];

        await this.ctx.storage.put(
          'pending_results',
          combined
        );

        const writes = await Promise.all(
          combined.map(async item => {
            try {
              const result = await recordMembership(
                this.env,
                item
              );

              return {
                item,
                keep: ![
                  'recorded',
                  'already_recorded',
                  'result_conflict',
                  'claim_invalid_or_expired',
                ].includes(result),
                retryClaim:
                  result === 'claim_invalid_or_expired',
              };
            } catch {
              return {
                item,
                keep: true,
                retryClaim: false,
              };
            }
          })
        );

        const stillPending = writes
          .filter(x => x.keep)
          .map(x => x.item);

        await this.ctx.storage.put(
          'pending_results',
          stillPending
        );

        if (stillPending.length) {
          nextAlarmAt = Math.min(
            nextAlarmAt || Infinity,
            Date.now() + 500
          );
        }

        if (writes.some(x => x.retryClaim)) {
          nextAlarmAt = Math.min(
            nextAlarmAt || Infinity,
            Date.now() + 100
          );
        }
      }

      await this.ctx.storage.put(
        'claim_failures',
        0
      );

      // A full batch means there may be more eligible rows; drain immediately.
      if (rows.length === 5) {
        nextAlarmAt = Math.min(
          nextAlarmAt || Infinity,
          Date.now() + 100
        );
      }
    } catch {
      const failures =
        (await this.ctx.storage.get('claim_failures')) || 0;

      if (failures < 5) {
        const delay = Math.min(
          2000,
          250 * (2 ** Math.min(failures, 3))
        );

        await this.ctx.storage.put(
          'claim_failures',
          failures + 1
        );

        nextAlarmAt = Math.min(
          nextAlarmAt || Infinity,
          Date.now() + delay
        );
      }
    }

    const generationAfterWork =
      (await this.ctx.storage.get('wake_generation')) || 0;

    await this.ctx.storage.put(
      'last_processed_generation',
      generationAtStart
    );

    if (generationAfterWork > generationAtStart) {
      nextAlarmAt = Math.min(
        nextAlarmAt || Infinity,
        Date.now() + 50
      );
    }

    const pending =
      (await this.ctx.storage.get('pending_results')) || [];

    if (pending.length) {
      nextAlarmAt = Math.min(
        nextAlarmAt || Infinity,
        Date.now() + 500
      );
    }

    const retryAt =
      (await this.ctx.storage.get('retry_at')) || null;

    if (retryAt && retryAt > Date.now()) {
      nextAlarmAt = Math.min(
        nextAlarmAt || Infinity,
        retryAt
      );
    }

    if (
      nextAlarmAt !== null &&
      Number.isFinite(nextAlarmAt)
    ) {
      await this.ctx.storage.setAlarm(
        Math.max(Date.now() + 50, nextAlarmAt)
      );
    }
  }
}
