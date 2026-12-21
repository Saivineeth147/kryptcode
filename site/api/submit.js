// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0
//
// Receives the security, contact and conduct forms and emails each one to
// its own fixed address through Resend. Nothing is stored here.

import { checkBotId } from 'botid/server';
import { FORMS, validate } from '../src/forms/schema.js';

const MAX_BODY = 64 * 1024;
const RESEND_URL = 'https://api.resend.com/emails';
const FROM = 'KryptCode website <forms@kryptcode.com>';

// Per-instance limit: a few sends per address per window. The firewall rule
// on this path is the limit across instances; this one stops quick bursts.
const WINDOW_MS = 10 * 60 * 1000;
const PER_WINDOW = 5;
const hits = new Map();

function limited(ip) {
  const now = Date.now();
  const recent = (hits.get(ip) || []).filter((t) => now - t < WINDOW_MS);
  if (recent.length >= PER_WINDOW) {
    hits.set(ip, recent);
    return true;
  }
  recent.push(now);
  hits.set(ip, recent);
  if (hits.size > 5000) {
    for (const [k, v] of hits) if (!v.some((t) => now - t < WINDOW_MS)) hits.delete(k);
  }
  return false;
}

function reply(status, body, form = '-') {
  // Outcome only: never the message, the sender or the address.
  console.log(`submit: form=${form} status=${status} result=${body.ok ? 'ok' : body.error}`);
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
  });
}

function sameOrigin(request) {
  const origin = request.headers.get('origin');
  if (!origin) return false;
  let host;
  try {
    host = new URL(origin).host;
  } catch {
    return false;
  }
  return host === request.headers.get('host');
}

export async function POST(request) {
  if (!sameOrigin(request)) return reply(403, { ok: false, error: 'origin' });
  const ct = (request.headers.get('content-type') || '').split(';')[0].trim().toLowerCase();
  if (ct !== 'application/json') return reply(415, { ok: false, error: 'content_type' });
  const declared = Number(request.headers.get('content-length') || 0);
  if (declared > MAX_BODY) return reply(413, { ok: false, error: 'too_large' });

  const ip = request.headers.get('x-real-ip') || 'unknown';
  if (limited(ip)) return reply(429, { ok: false, error: 'rate_limited' });

  // isDevelopment false: without it, botid answers "human" unchecked whenever
  // NODE_ENV is not "production". Refuse on any error or a bypassed result.
  let verdict;
  try {
    verdict = await checkBotId({ developmentOptions: { isDevelopment: false } });
  } catch {
    return reply(503, { ok: false, error: 'bot_check' });
  }
  if (!verdict || verdict.bypassed || verdict.isBot || verdict.isVerifiedBot || !verdict.isHuman) return reply(403, { ok: false, error: 'bot' });

  let raw;
  try {
    const buf = await request.arrayBuffer();
    if (buf.byteLength > MAX_BODY) return reply(413, { ok: false, error: 'too_large' });
    raw = new TextDecoder('utf-8', { fatal: true }).decode(buf);
  } catch {
    return reply(400, { ok: false, error: 'encoding' });
  }
  let data;
  try {
    data = JSON.parse(raw);
  } catch {
    return reply(400, { ok: false, error: 'json' });
  }
  if (!data || typeof data !== 'object' || Array.isArray(data)) return reply(400, { ok: false, error: 'json' });

  if (typeof data.form !== 'string' || !Object.hasOwn(FORMS, data.form)) return reply(400, { ok: false, error: 'form' });
  const form = FORMS[data.form];

  // Honeypot: people never see this field. Drop the message quietly.
  if (typeof data.website === 'string' && data.website !== '') return reply(200, { ok: true }, `${data.form}:trap`);

  const checked = validate(form, data.fields);
  if (!checked.ok) return reply(400, { ok: false, error: checked.error, field: checked.field }, data.form);

  const key = process.env.RESEND_API_KEY;
  if (!key) return reply(503, { ok: false, error: 'not_configured' }, data.form);

  const idem = typeof data.id === 'string' && /^[A-Za-z0-9-]{16,64}$/.test(data.id) ? data.id : null;
  const email = {
    from: FROM,
    to: [form.to],
    subject: form.subject(checked.values),
    text: form.body(checked.values, new Date().toISOString()),
  };
  if (checked.values.email) email.reply_to = checked.values.email;

  let res;
  try {
    res = await fetch(RESEND_URL, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${key}`,
        'content-type': 'application/json',
        ...(idem ? { 'idempotency-key': `${data.form}-${idem}` } : {}),
      },
      body: JSON.stringify(email),
      signal: AbortSignal.timeout(10000),
    });
  } catch {
    // Timeout or network error: Resend may have accepted it before we lost the answer.
    return reply(504, { ok: false, error: 'send_unknown' }, `${data.form}:unreachable`);
  }
  // 5xx: Resend may or may not have sent it. 4xx: it refused, nothing was sent.
  if (res.status >= 500) return reply(502, { ok: false, error: 'send_unknown' }, `${data.form}:resend_${res.status}`);
  if (!res.ok) return reply(502, { ok: false, error: 'send_failed' }, `${data.form}:resend_${res.status}`);
  return reply(200, { ok: true }, data.form);
}

export function GET() {
  return reply(405, { ok: false, error: 'method' });
}
