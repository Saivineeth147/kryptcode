// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0
//
// Tests for api/submit.js. No network: fetch is replaced, and the bot check
// runs the real botid code against a fake Vercel request context.
// Run with: npm test

import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';

process.env.NODE_ENV = 'development'; // botid must still check, not assume human
process.env.VERCEL_OIDC_TOKEN = 'test-oidc-token';
process.env.RESEND_API_KEY = 'test-key';

const BOT_URL = 'https://api.vercel.com/bot-protection';
const RESEND_URL = 'https://api.resend.com/emails';

let verdict; // what the fake bot check answers
let botMode; // 'ok' | 'throw'
let resendMode; // 'ok' | '500' | '422' | 'throw'
let sends; // requests that reached Resend

globalThis[Symbol.for('@vercel/request-context')] = {
  get: () => ({
    headers: { host: 'site.test', 'x-is-human': '1' },
    url: 'https://site.test/api/submit',
    mutateResponseHeadersBeforeFlush: () => {},
  }),
};

globalThis.fetch = async (url, init) => {
  const u = String(url);
  if (u.startsWith(BOT_URL)) {
    if (botMode === 'throw') throw new Error('bot check down');
    return new Response(JSON.stringify(verdict), { status: 200 });
  }
  if (u === RESEND_URL) {
    sends.push({ url: u, init });
    if (resendMode === 'throw') throw new Error('network down');
    if (resendMode === '500') return new Response('{}', { status: 500 });
    if (resendMode === '422') return new Response('{}', { status: 422 });
    return new Response('{"id":"x"}', { status: 200 });
  }
  throw new Error(`unexpected fetch ${u}`);
};

const { POST, GET } = await import('../api/submit.js');

let ipCounter = 0;
function req(body, { origin = 'https://site.test', host = 'site.test', ct = 'application/json', ip } = {}) {
  const headers = { host, 'content-type': ct, 'x-real-ip': ip || `10.0.${Math.floor(++ipCounter / 250)}.${ipCounter % 250}` };
  if (origin) headers.origin = origin;
  const raw = typeof body === 'string' || body instanceof Uint8Array ? body : JSON.stringify(body);
  return new Request('https://site.test/api/submit', { method: 'POST', headers, body: raw });
}

async function call(r) {
  const res = await POST(r);
  return { status: res.status, body: await res.json() };
}

const sec = { summary: 'Swap skipped', version: 'v0.3.0 proxy', steps: 'step 1\r\nstep 2', impact: 'leaks key' };
const human = { isBot: false, isVerifiedBot: false, bypassed: false };

beforeEach(() => {
  verdict = { ...human };
  botMode = 'ok';
  resendMode = 'ok';
  sends = [];
  process.env.RESEND_API_KEY = 'test-key';
});

test('GET is refused', async () => {
  assert.equal(GET().status, 405);
});

for (const [name, r, status, error] of [
  ['no origin', () => req({ form: 'security', fields: sec }, { origin: null }), 403, 'origin'],
  ['other origin', () => req({ form: 'security', fields: sec }, { origin: 'https://evil.test' }), 403, 'origin'],
  ['form content type', () => req('a=b', { ct: 'application/x-www-form-urlencoded' }), 415, 'content_type'],
  ['bad utf-8', () => req(new Uint8Array([0x7b, 0xff, 0xfe, 0x7d])), 400, 'encoding'],
  ['array body', () => req([1]), 400, 'json'],
  ['unknown form', () => req({ form: 'admin', fields: sec }), 400, 'form'],
  ['__proto__ form', () => req('{"form":"__proto__","fields":{}}'), 400, 'form'],
  ['missing field', () => req({ form: 'security', fields: { ...sec, summary: '  ' } }), 400, undefined],
  ['too long', () => req({ form: 'security', fields: { ...sec, summary: 'a'.repeat(201) } }), 400, undefined],
  ['bad email', () => req({ form: 'security', fields: { ...sec, email: 'nope' } }), 400, undefined],
  ['header injection in email', () => req({ form: 'security', fields: { ...sec, email: 'a@b.com\r\nBcc: x@y.com' } }), 400, undefined],
  ['unknown field', () => req({ form: 'security', fields: { ...sec, to: 'x@y.com' } }), 400, undefined],
  ['non-string value', () => req({ form: 'security', fields: { ...sec, steps: ['a'] } }), 400, undefined],
  ['body over 64 KB', () => req({ form: 'security', fields: { ...sec, steps: 'a'.repeat(70000) } }), 413, 'too_large'],
  ['bad contact topic', () => req({ form: 'contact', fields: { email: 'a@b.co', topic: 'Bogus', message: 'hi' } }), 400, undefined],
]) {
  test(`refuses: ${name}`, async () => {
    const out = await call(r());
    assert.equal(out.status, status);
    if (error) assert.equal(out.body.error, error);
    assert.equal(sends.length, 0);
  });
}

test('honeypot: answers ok, sends nothing', async () => {
  const out = await call(req({ form: 'security', fields: sec, website: 'x' }));
  assert.equal(out.status, 200);
  assert.equal(sends.length, 0);
});

test('bot check runs even when NODE_ENV is not production', async () => {
  verdict = { isBot: true, isVerifiedBot: false, bypassed: false };
  const out = await call(req({ form: 'security', fields: sec }));
  assert.deepEqual([out.status, out.body.error], [403, 'bot']);
  assert.equal(sends.length, 0);
});

test('bot check: bypassed result is refused', async () => {
  verdict = { isBot: false, isVerifiedBot: false, bypassed: true };
  const out = await call(req({ form: 'security', fields: sec }));
  assert.deepEqual([out.status, out.body.error], [403, 'bot']);
  assert.equal(sends.length, 0);
});

test('bot check: verified bot is refused', async () => {
  verdict = { isBot: false, isVerifiedBot: true, bypassed: false };
  const out = await call(req({ form: 'security', fields: sec }));
  assert.deepEqual([out.status, out.body.error], [403, 'bot']);
  assert.equal(sends.length, 0);
});

test('bot check: error fails closed', async () => {
  botMode = 'throw';
  const out = await call(req({ form: 'security', fields: sec }));
  assert.deepEqual([out.status, out.body.error], [503, 'bot_check']);
  assert.equal(sends.length, 0);
});

test('no API key: not configured', async () => {
  delete process.env.RESEND_API_KEY;
  const out = await call(req({ form: 'security', fields: sec }));
  assert.deepEqual([out.status, out.body.error], [503, 'not_configured']);
});

test('Resend refuses (4xx): send_failed', async () => {
  resendMode = '422';
  const out = await call(req({ form: 'security', fields: sec }));
  assert.deepEqual([out.status, out.body.error], [502, 'send_failed']);
});

test('Resend 5xx: send_unknown, it may have been sent', async () => {
  resendMode = '500';
  const out = await call(req({ form: 'security', fields: sec }));
  assert.deepEqual([out.status, out.body.error], [502, 'send_unknown']);
});

test('timeout or network error: send_unknown', async () => {
  resendMode = 'throw';
  const out = await call(req({ form: 'security', fields: sec }));
  assert.deepEqual([out.status, out.body.error], [504, 'send_unknown']);
});

test('security: fixed recipient, reply-to, idempotency key, cleaned subject', async () => {
  const id = '0b5c1f3e-1111-4222-8333-444455556666';
  const out = await call(req({ form: 'security', id, fields: { ...sec, summary: 'Line\u202Eevil\nbreak', email: 'r@example.com' } }));
  assert.equal(out.status, 200);
  const sent = JSON.parse(sends[0].init.body);
  assert.deepEqual(sent.to, ['security@kryptcode.com']);
  assert.equal(sent.reply_to, 'r@example.com');
  assert.equal(sends[0].init.headers['idempotency-key'], `security-${id}`);
  assert.ok(!/[\r\n\u202E]/.test(sent.subject));
});

test('conduct without email: no reply-to', async () => {
  const out = await call(req({ form: 'conduct', fields: { what: 'x' } }));
  assert.equal(out.status, 200);
  const sent = JSON.parse(sends[0].init.body);
  assert.deepEqual(sent.to, ['conduct@kryptcode.com']);
  assert.ok(!('reply_to' in sent));
});

test('contact goes to hello@', async () => {
  const out = await call(req({ form: 'contact', fields: { email: 'a@b.co', topic: 'Question', message: 'hi' } }));
  assert.equal(out.status, 200);
  assert.deepEqual(JSON.parse(sends[0].init.body).to, ['hello@kryptcode.com']);
});

test('per-instance rate limit: sixth request in the window is refused', async () => {
  const codes = [];
  for (let i = 0; i < 6; i++) codes.push((await call(req({ form: 'conduct', fields: { what: 'x' } }, { ip: '9.9.9.9' }))).status);
  assert.deepEqual(codes, [200, 200, 200, 200, 200, 429]);
});
