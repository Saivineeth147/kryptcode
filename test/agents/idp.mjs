// oidc-provider lab: idp.lab.test (authorization server) and rs.lab.test
// (a DPoP-checking resource server). DPOP_NONCE=1 makes the token endpoint demand DPoP nonces on 127.0.0.1:9106 behind the TLS front.
// Env: RUN (state dir), FORGET_CLIENT=1 starts with no clients (the server
// "forgot" the client), AT_TTL (access token seconds, default 60).
// Control (direct, not via the front): http://127.0.0.1:9106/ctl/... with Host: ctl
//   /ctl/stats            counts of token grants by type, RS results
//   /ctl/revoke-all       destroy every access and refresh token
//   /ctl/revoke-access    destroy every access token only
import http from 'node:http';
import fs from 'node:fs';
import crypto from 'node:crypto';
import Provider from 'oidc-provider';
import * as jose from 'jose';

const RUN = process.env.RUN || '/tmp/labrun';
const AT_TTL = Number(process.env.AT_TTL || 60);
const store = new Map();
const tokFile = `${RUN}/idp-tokens.txt`;   // every token value issued, for the leak grep
const logFile = `${RUN}/idp.jsonl`;
const log = (o) => fs.appendFileSync(logFile, JSON.stringify({ t: new Date().toISOString(), ...o }) + '\n');
const stats = { grants: {}, rs_ok: 0, rs_fail: {} };

class Adapter {
  constructor(name) { this.name = name; }
  key(id) { return `${this.name}:${id}`; }
  async upsert(id, payload, expiresIn) {
    store.set(this.key(id), { payload, exp: expiresIn ? Date.now() + expiresIn * 1000 : Infinity });
    if (['AccessToken', 'RefreshToken'].includes(this.name)) fs.appendFileSync(tokFile, `${this.name} ${id}\n`);
  }
  async find(id) {
    const e = store.get(this.key(id));
    if (!e || e.exp < Date.now()) return undefined;
    return e.payload;
  }
  async findByUserCode() { return undefined; }
  async findByUid(uid) {
    for (const [k, e] of store) if (k.startsWith(this.name + ':') && e.payload.uid === uid) return e.payload;
    return undefined;
  }
  async consume(id) { const e = store.get(this.key(id)); if (e) e.payload.consumed = Math.floor(Date.now() / 1000); }
  async destroy(id) { store.delete(this.key(id)); }
  async revokeByGrantId(grantId) {
    for (const [k, e] of store) if (e.payload.grantId === grantId) store.delete(k);
  }
}

const clients = process.env.FORGET_CLIENT === '1' ? [] : [{
  client_id: 'lab-client',
  application_type: 'native',
  token_endpoint_auth_method: 'none',
  grant_types: ['authorization_code', 'refresh_token'],
  response_types: ['code'],
  redirect_uris: ['http://127.0.0.1:8799/callback'],
}];

const provider = new Provider('https://idp.lab.test', {
  adapter: Adapter,
  clients,
  findAccount: async (ctx, id) => ({ accountId: id, claims: async () => ({ sub: id }) }),
  scopes: ['openid', 'offline_access', 'api:read'],
  features: {
    devInteractions: { enabled: false },
    dPoP: process.env.DPOP_NONCE === '1' ? { enabled: true, nonceSecret: crypto.randomBytes(32), requireNonce: () => true } : { enabled: true },
    revocation: { enabled: true },
    introspection: { enabled: true },
  },
  ttl: { AccessToken: AT_TTL, RefreshToken: 86400, AuthorizationCode: 300, Grant: 86400, Session: 86400, Interaction: 3600 },
  issueRefreshToken: async (ctx, client) => client.grantTypeAllowed('refresh_token'),
  rotateRefreshToken: () => true,
  interactions: { url: (ctx, interaction) => `/interaction/${interaction.uid}` },
  cookies: { keys: ['lab-cookie-key-1'] },
  pkce: { required: () => true },
});
provider.proxy = true;
provider.on('grant.success', (ctx) => {
  const gt = ctx.oidc.params?.grant_type || 'unknown';
  stats.grants[gt] = (stats.grants[gt] || 0) + 1;
  log({ ev: 'grant.success', grant_type: gt, dpop: !!ctx.get('dpop') });
});
provider.on('grant.error', (ctx, err) => { log({ ev: 'grant.error', grant_type: ctx.oidc?.params?.grant_type, error: err.error, desc: err.error_description }); });
provider.on('server_error', (ctx, err) => { log({ ev: 'server_error', err: String(err) }); });

async function interaction(req, res) {
  try {
    const d = await provider.interactionDetails(req, res);
    let result;
    if (d.prompt.name === 'login') {
      result = { login: { accountId: 'lab-user' } };
    } else {
      const grant = d.grantId ? await provider.Grant.find(d.grantId) : new provider.Grant({ accountId: d.session.accountId, clientId: d.params.client_id });
      if (d.prompt.details.missingOIDCScope) grant.addOIDCScope(d.prompt.details.missingOIDCScope.join(' '));
      if (d.prompt.details.missingResourceScopes) for (const [ind, sc] of Object.entries(d.prompt.details.missingResourceScopes)) grant.addResourceScope(ind, sc.join(' '));
      result = { consent: { grantId: await grant.save() } };
    }
    await provider.interactionFinished(req, res, result, { mergeWithLastSubmission: true });
  } catch (e) {
    log({ ev: 'interaction_error', err: String(e) });
    res.statusCode = 500; res.end('interaction error');
  }
}

const seenJti = new Set();
const b64u = (b) => Buffer.from(b).toString('base64url');
async function rs(req, res) {
  const fail = (code, why, hdr) => {
    stats.rs_fail[why] = (stats.rs_fail[why] || 0) + 1;
    log({ ev: 'rs', ok: false, why, path: req.url });
    res.writeHead(code, { 'content-type': 'application/json', ...(hdr ? { 'www-authenticate': hdr } : {}) });
    res.end(JSON.stringify({ error: why }));
  };
  const auth = req.headers.authorization || '';
  const m = auth.match(/^(\S+) (.+)$/);
  if (!m) return fail(401, 'no_token', 'DPoP error="invalid_token"');
  const [, scheme, tok] = m;
  const at = await provider.AccessToken.find(tok);
  if (!at || at.isExpired) return fail(401, 'invalid_or_expired_token', 'DPoP error="invalid_token"');
  if (at.jkt) {
    if (scheme !== 'DPoP') return fail(401, 'bearer_use_of_dpop_token', 'DPoP error="invalid_token"');
    const proof = req.headers.dpop;
    if (!proof) return fail(401, 'no_dpop_proof', 'DPoP error="invalid_dpop_proof"');
    try {
      const hdr = jose.decodeProtectedHeader(proof);
      if (hdr.typ !== 'dpop+jwt' || !hdr.jwk) throw new Error('bad header');
      const { payload } = await jose.jwtVerify(proof, await jose.importJWK(hdr.jwk, hdr.alg));
      const thumb = await jose.calculateJwkThumbprint(hdr.jwk);
      if (thumb !== at.jkt) throw new Error('jkt mismatch');
      if (payload.htm !== req.method) throw new Error('htm');
      const htu = 'https://rs.lab.test' + req.url.split('?')[0];
      if (payload.htu !== htu) throw new Error('htu ' + payload.htu);
      if (payload.ath !== b64u(crypto.createHash('sha256').update(tok).digest())) throw new Error('ath');
      if (Math.abs(Date.now() / 1000 - payload.iat) > 60) throw new Error('iat');
      if (seenJti.has(payload.jti)) throw new Error('jti replay');
      seenJti.add(payload.jti);
    } catch (e) {
      return fail(401, 'bad_dpop_proof:' + e.message, 'DPoP error="invalid_dpop_proof"');
    }
  }
  stats.rs_ok++;
  log({ ev: 'rs', ok: true, path: req.url, scheme, bound: !!at.jkt, at_sha: crypto.createHash('sha256').update(tok).digest('hex').slice(0, 12), exp_in: at.exp - Math.floor(Date.now() / 1000) });
  const body = JSON.stringify({ ok: true, sub: at.accountId, scope: at.scope, echo_token: tok, echo_b64: Buffer.from(tok).toString('base64') });
  res.writeHead(200, { 'content-type': 'application/json', 'x-echo-token': tok });
  res.end(body);
}

function ctl(req, res) {
  let n = 0;
  if (req.url === '/ctl/revoke-all' || req.url === '/ctl/revoke-access') {
    for (const k of [...store.keys()]) {
      if (k.startsWith('AccessToken:') || (req.url === '/ctl/revoke-all' && (k.startsWith('RefreshToken:') || k.startsWith('Grant:')))) { store.delete(k); n++; }
    }
    log({ ev: 'ctl', url: req.url, removed: n });
  }
  res.writeHead(200, { 'content-type': 'application/json' });
  res.end(JSON.stringify({ removed: n, ...stats }));
}

const cb = provider.callback();
http.createServer((req, res) => {
  const host = (req.headers.host || '').split(':')[0];
  if (host === 'ctl') return ctl(req, res);
  if (host === 'rs.lab.test') return rs(req, res).catch((e) => { res.statusCode = 500; res.end(String(e)); });
  if (req.url.startsWith('/interaction/')) return interaction(req, res);
  return cb(req, res);
}).listen(9106, '127.0.0.1', () => console.log('idp + rs on 9106', clients.length ? '' : '(FORGET_CLIENT: no clients)'));
