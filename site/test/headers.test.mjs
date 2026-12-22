// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0
//
// Every page gets exactly one Content-Security-Policy, and only /check may
// connect to GitHub.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const site = join(dirname(fileURLToPath(import.meta.url)), '..');
const rules = JSON.parse(readFileSync(join(site, 'vercel.json'), 'utf8')).headers;
const match = (src, path) => new RegExp(`^${src}$`).test(path);
const csps = (path) => rules.filter((r) => match(r.source, path)).flatMap((r) => r.headers.filter((h) => h.key === 'Content-Security-Policy').map((h) => h.value));

test('one security policy per page; only /check reaches GitHub', () => {
  for (const path of ['/', '/check', '/research', '/privacy', '/contact', '/security', '/conduct', '/docs', '/docs/scan', '/checklist', '/check/x', '/api/submit', '/index.md', '/scanner/scan.wasm']) {
    const got = csps(path);
    assert.equal(got.length, 1, path);
    const github = got[0].includes('api.github.com') || got[0].includes('raw.githubusercontent.com');
    assert.equal(github, path === '/check', path);
    assert.match(got[0], /default-src 'self'/, path);
    assert.match(got[0], /frame-ancestors 'none'/, path);
  }
});

test('the other security headers still cover every page', () => {
  for (const path of ['/', '/check', '/research']) {
    const keys = rules.filter((r) => match(r.source, path)).flatMap((r) => r.headers.map((h) => h.key));
    for (const k of ['X-Content-Type-Options', 'Referrer-Policy', 'X-Frame-Options', 'Permissions-Policy', 'Strict-Transport-Security']) assert.ok(keys.includes(k), `${path} ${k}`);
  }
});
