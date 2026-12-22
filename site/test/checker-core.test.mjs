// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  isUnclear, scriptFiles,
  parseInput, validRef, rawURL, blobURL, shareHash, readHash, pickInitial, actionFiles, localUses,
  apiError, MAX_FILE, MAX_WORKFLOWS,
  rawOutcome, capItems, summarize,
} from '../src/lib/checker-core.mjs';

test('parseInput reads the forms people paste', () => {
  const ok = (s, owner, repo, ref = '') => {
    const r = parseInput(s);
    assert.equal(r.error, undefined, s);
    assert.equal(r.owner, owner, s);
    assert.equal(r.repo, repo, s);
    assert.equal(r.ref, ref, s);
  };
  ok('octo/hello', 'octo', 'hello');
  ok('  octo/hello  ', 'octo', 'hello');
  ok('https://github.com/octo/hello', 'octo', 'hello');
  ok('http://www.github.com/octo/hello/', 'octo', 'hello');
  ok('github.com/octo/hello.git', 'octo', 'hello');
  ok('git@github.com:octo/hello.git', 'octo', 'hello');
  ok('https://github.com/octo/hello/issues/3', 'octo', 'hello');
  ok('https://github.com/octo/hello?tab=readme#top', 'octo', 'hello');
  ok('https://github.com/octo/hello/tree/dev', 'octo', 'hello', 'dev');
  ok('https://github.com/octo/hello/tree/feature/x/.github', 'octo', 'hello', 'feature/x/.github');
  ok('https://github.com/octo/hello/blob/v1.2/.github/workflows/a.yml', 'octo', 'hello', 'v1.2/.github/workflows/a.yml');
  ok('octo/hello.js', 'octo', 'hello.js');
  ok('Octo-Cat/x_y.z', 'Octo-Cat', 'x_y.z');
  for (const bad of ['', '   ', 'octo', 'https://github.com/octo', 'oc to/x', 'octo/..', 'octo/.', '-octo/x', 'octo-/x', 'a'.repeat(40) + '/x', 'octo/' + 'r'.repeat(101), 'x'.repeat(501), 'octo/hel lo', '<script>/x', 'octo/x"y']) {
    assert.ok(parseInput(bad).error, `should refuse ${JSON.stringify(bad)}`);
  }
  assert.ok(parseInput(null).error);
  assert.ok(parseInput(undefined).error);
});

test('parseInput keeps the error text short and plain', () => {
  const e = parseInput('o'.repeat(80) + '/x').error;
  assert.ok(e.length < 140, e);
});

test('validRef follows git ref rules', () => {
  for (const r of ['main', 'feature/x', 'v1.2.3', 'release-2026', 'a1b2c3d', 'x@y']) assert.ok(validRef(r), r);
  for (const r of ['', ' main', 'a b', 'a..b', 'a//b', '/a', 'a/', 'a.', 'a:b', 'a?b', 'a*b', 'a[b', 'a\\b', 'a~b', 'a^b', '@{u}x@{', 'x'.repeat(251), null, 3]) assert.ok(!validRef(r), String(r));
});

test('URLs encode each part', () => {
  assert.equal(rawURL('o', 'r', 'feature/x', '.github/workflows/a b.yml'), 'https://raw.githubusercontent.com/o/r/feature/x/.github/workflows/a%20b.yml');
  assert.equal(rawURL('o', 'r', 'a#b', 'x?.yml'), 'https://raw.githubusercontent.com/o/r/a%23b/x%3F.yml');
  assert.equal(blobURL('o', 'r', 'main', '.github/workflows/a.yml', 12), 'https://github.com/o/r/blob/main/.github/workflows/a.yml#L12');
  assert.equal(blobURL('o', 'r', 'main', 'a.yml', 0), 'https://github.com/o/r/blob/main/a.yml');
});

test('share links hold only the repository and branch, after the #', () => {
  const h = shareHash('octo', 'hello', '');
  assert.equal(h, '#repo=octo%2Fhello');
  assert.deepEqual(readHash(h), { input: 'octo/hello', ref: '' });
  const h2 = shareHash('octo', 'hello', 'feature/x&y=1');
  assert.deepEqual(readHash(h2), { input: 'octo/hello', ref: 'feature/x&y=1' });
  assert.equal(readHash(''), null);
  assert.equal(readHash('#top'), null);
  assert.equal(readHash('#repo='), null);
});

test('pickInitial picks workflows and agent settings, and skips huge files', () => {
  const entries = [
    { path: '.github/workflows/b.yml', type: 'blob', size: 10 },
    { path: '.github/workflows/a.yaml', type: 'blob', size: 10 },
    { path: '.github/workflows/c.md', type: 'blob', size: 10 },
    { path: '.github/workflows/readme.txt', type: 'blob', size: 10 },
    { path: '.github/workflows/sub/d.yml', type: 'blob', size: 10 },
    { path: '.github/workflows/huge.yml', type: 'blob', size: MAX_FILE + 1 },
    { path: '.github/workflows', type: 'tree' },
    { path: '.claude/settings.json', type: 'blob', size: 5 },
    { path: 'src/.claude/settings.json', type: 'blob', size: 5 },
    { path: 'x.yml', type: 'blob', size: 5 },
    null,
    { type: 'blob' },
  ];
  const r = pickInitial(entries);
  assert.deepEqual(r.fetch.map((f) => f.path), ['.github/workflows/a.yaml', '.github/workflows/b.yml', '.github/workflows/c.md', '.claude/settings.json']);
  assert.equal(r.skipped.length, 1);
  assert.match(r.skipped[0], /huge\.yml/);
  assert.equal(r.more, 0);
  const many = Array.from({ length: MAX_WORKFLOWS + 5 }, (_, i) => ({ path: `.github/workflows/w${String(i).padStart(4, '0')}.yml`, type: 'blob', size: 1 }));
  const m = pickInitial(many);
  assert.equal(m.fetch.length, MAX_WORKFLOWS);
  assert.equal(m.more, 5);
  assert.deepEqual(pickInitial([]), { fetch: [], skipped: [], more: 0 });
});

test('localUses finds local actions only', () => {
  const yml = `
steps:
  - uses: ./.github/actions/setup
  - uses: './tools/agent'
  - uses: "./x/y/"
  - uses: ./z@main
  - uses: actions/checkout@v4
  - uses: ./../outside
  - uses: ./a//b
  - uses: docker://alpine
  # uses: ./commented   (still listed; the scanner decides)
`;
  assert.deepEqual(localUses(yml).sort(), ['.github/actions/setup', 'commented', 'tools/agent', 'x/y', 'z'].sort());
  assert.deepEqual(localUses(''), []);
});

test('actionFiles prefers action.yml and needs the file to exist', () => {
  const entries = [
    { path: 'a/action.yml', type: 'blob', size: 1 },
    { path: 'a/action.yaml', type: 'blob', size: 1 },
    { path: 'b/action.yaml', type: 'blob', size: 1 },
    { path: 'c', type: 'tree' },
  ];
  assert.deepEqual(actionFiles(['a', 'b', 'c', 'd'], entries).map((f) => f.path), ['a/action.yml', 'b/action.yaml']);
});

test('apiError explains GitHub answers', () => {
  const res = (status, h = {}) => ({ status, headers: new Headers(h) });
  const rate = apiError(res(403, { 'x-ratelimit-remaining': '0', 'x-ratelimit-reset': '1800000000' }), 'o/r');
  assert.equal(rate.kind, 'rate');
  assert.equal(rate.resetAt.getTime(), 1800000000 * 1000);
  assert.equal(apiError(res(429, { 'retry-after': '60' }), 'o/r').kind, 'rate');
  assert.equal(apiError(res(403), 'o/r').kind, 'http');
  assert.equal(apiError(res(404), 'o/r').kind, 'missing');
  assert.match(apiError(res(404), 'o/r').message, /public repositories/);
  assert.equal(apiError(res(409), 'o/r').kind, 'empty');
  assert.equal(apiError(res(422), 'o/r').kind, 'ref');
  assert.equal(apiError(res(451), 'o/r').kind, 'blocked');
  assert.equal(apiError(res(500), 'o/r').kind, 'http');
});

test('isUnclear', () => {
  assert.equal(isUnclear({ certainty: 'unclear' }), true);
  assert.equal(isUnclear({ confidence: 'unclear' }), true);
  assert.equal(isUnclear({ unclear: true }), true);
  assert.equal(isUnclear({ unclear: 'yes' }), false);
  assert.equal(isUnclear({ certainty: 'likely' }), false);
  assert.equal(isUnclear({}), false);
  assert.equal(isUnclear(null), false);
});

test('scriptFiles finds the scripts steps run, like the scanner', () => {
  assert.deepEqual(scriptFiles('run: node .github/scripts/gate.js'), ['.github/scripts/gate.js']);
  assert.deepEqual(scriptFiles('run: python3 -u ./scripts/check_user.py --x'), ['scripts/check_user.py']);
  assert.deepEqual(scriptFiles('run: bash tools/a.sh && sh tools/a.sh'), ['tools/a.sh']);
  assert.deepEqual(scriptFiles("script: require('./.github/gate.cjs')(github)"), ['.github/gate.cjs']);
  assert.deepEqual(scriptFiles("script: require('${{ github.workspace }}/scripts/p.js')"), ['scripts/p.js']);
  // Outside the folders the scanner reads, or escaping the repository.
  assert.deepEqual(scriptFiles('run: node src/app.js'), []);
  assert.deepEqual(scriptFiles("script: require('./../x.js')"), []);
  assert.deepEqual(scriptFiles('run: node .github/../../etc.js'), []);
  assert.deepEqual(scriptFiles(''), []);
});

// ---- Incomplete checks never get a clean headline ----

const base = { name: 'example-org/example-tool', where: 'its default branch', nWorkflows: 3, checked: 3, unchecked: 0, listCut: false, main: 0, unclear: 0, counts: [], agents: 0 };
const CLEAN = /^(No AI agent steps found|None of the rules matched|.* has no workflow files)/;

function gapLeads(sum, label) {
  assert.equal(sum.incomplete, true, label);
  assert.match(sum.headline, /^Could not check /, label);
  assert.doesNotMatch(sum.headline, CLEAN, label);
  assert.match(sum.sub, /not a complete result/, label);
}

test('summarize: a complete check with nothing found is clean', () => {
  const s = summarize(base);
  assert.equal(s.incomplete, false);
  assert.equal(s.headline, 'No AI agent steps found in example-org/example-tool');
  const m = summarize({ ...base, agents: 2 });
  assert.equal(m.headline, 'None of the rules matched in example-org/example-tool');
  const none = summarize({ ...base, nWorkflows: 0, checked: 0 });
  assert.equal(none.headline, 'example-org/example-tool has no workflow files on its default branch.');
});

test('summarize: a file the scanner could not parse leads the headline', () => {
  // out.errors from the scanner, for example a YAML file that does not parse.
  const s = summarize({ ...base, checked: 2, unchecked: 1 });
  gapLeads(s, 'parse error');
  assert.equal(s.headline, 'Could not check 1 of 3 files in example-org/example-tool');
});

test('summarize: files over the size limits lead the headline', () => {
  // A file over 2 MiB, or past the 30 MiB total, is skipped.
  const big = pickInitial([{ path: '.github/workflows/huge.yml', type: 'blob', size: MAX_FILE + 1 }]);
  assert.equal(big.skipped.length, 1);
  gapLeads(summarize({ ...base, nWorkflows: 1, checked: 0, unchecked: big.skipped.length }), 'size limit');
  gapLeads(summarize({ ...base, checked: 1, unchecked: 2, agents: 1 }), 'total limit with agents');
});

test('summarize: files left out by a count limit lead the headline', () => {
  const entries = Array.from({ length: MAX_WORKFLOWS + 4 }, (_, i) => ({ path: `.github/workflows/w${String(i).padStart(4, '0')}.yml`, type: 'blob', size: 10 }));
  const picked = pickInitial(entries);
  assert.equal(picked.more, 4);
  const s = summarize({ ...base, nWorkflows: MAX_WORKFLOWS, checked: MAX_WORKFLOWS, unchecked: picked.more });
  gapLeads(s, 'workflow count limit');
  assert.equal(s.headline, `Could not check 4 of ${MAX_WORKFLOWS + 4} files in example-org/example-tool`);
  const items = Array.from({ length: 103 }, (_, i) => ({ path: `actions/a${i}/action.yml`, size: 1 }));
  const capped = capItems(items, 100, 'the page reads at most 100 local action files at each level');
  assert.equal(capped.keep.length, 100);
  assert.deepEqual(capped.skipped, [101, 102, 103].map((n) => `actions/a${n - 1}/action.yml: not checked, the page reads at most 100 local action files at each level`));
  gapLeads(summarize({ ...base, unchecked: capped.skipped.length }), 'action count limit');
});

test('summarize: a file GitHub did not serve leads the headline', () => {
  assert.equal(rawOutcome(404), 'missing');
  gapLeads(summarize({ ...base, checked: 2, unchecked: 1 }), '404');
});

test('summarize: a shortened file list from GitHub is never clean', () => {
  const s = summarize({ ...base, listCut: true });
  gapLeads(s, 'truncated tree');
  assert.equal(s.headline, 'Could not check every file in example-org/example-tool');
  assert.match(s.sub, /GitHub listed only part/);
});

test('summarize: a rate limit stops the check instead of giving a result', () => {
  assert.equal(rawOutcome(429), 'rate');
  assert.equal(rawOutcome(403), 'error');
  assert.equal(rawOutcome(500), 'error');
  assert.equal(rawOutcome(200), 'ok');
  const h = (o) => ({ get: (k) => o[k] ?? null });
  assert.equal(apiError({ status: 403, headers: h({ 'x-ratelimit-remaining': '0' }) }, 'x').kind, 'rate');
  assert.equal(apiError({ status: 429, headers: h({ 'retry-after': '60' }) }, 'x').kind, 'rate');
});

test('summarize: gaps are named even when something was found', () => {
  const p = summarize({ ...base, unchecked: 1, main: 2, counts: [['high', 2]] });
  assert.equal(p.headline, '2 likely problems in example-org/example-tool');
  assert.match(p.sub, /^2 high\. 1 file could not be checked, so there may be more\./);
  const u = summarize({ ...base, unchecked: 1, unclear: 1 });
  gapLeads(u, 'unclear with gap');
  assert.match(u.sub, /1 thing below could not be settled/);
});

test('summarize: no em dashes in any headline', () => {
  for (const o of [base, { ...base, unchecked: 2 }, { ...base, listCut: true }, { ...base, main: 1, counts: [['high', 1]], unchecked: 1 }]) {
    const s = summarize(o);
    assert.doesNotMatch(s.headline + s.sub, /\u2014/);
  }
});

test('summarize counts one file and no files in plain English', () => {
  const base = { name: 'o/r', where: 'main', nWorkflows: 1, checked: 1, unchecked: 0, listCut: false, main: 0, unclear: 0, counts: [], agents: 0 };
  const all = (s) => `${s.headline} ${s.sub}`;
  for (const o of [
    { ...base, unchecked: 1 },
    { ...base, unchecked: 1, agents: 1 },
    { ...base, unchecked: 1, unclear: 1 },
    { ...base, checked: 0, unchecked: 2 },
    { ...base },
    { ...base, checked: 3 },
  ]) {
    const t = all(summarize(o));
    assert.doesNotMatch(t, /\b1 files?\b[^.]*\bwere\b/, t);
    assert.doesNotMatch(t, /\b0 files?\b/, t);
    assert.doesNotMatch(t, /None of the 1\b/, t);
  }
  assert.match(all(summarize({ ...base, unchecked: 1 })), /The 1 file that was checked runs no AI agent/);
  assert.match(all(summarize({ ...base, checked: 0, unchecked: 2 })), /No file could be checked/);
  assert.match(all(summarize({ ...base, checked: 3 })), /None of the 3 workflow files checked/);
});

test('readCapped stops a body that passes the limit', async () => {
  const { readCapped } = await import('../src/lib/checker-core.mjs');
  const small = new Response('hello');
  assert.equal(await readCapped(small, 10), 'hello');
  // Content-Length over the limit: nothing is read.
  let pulled = 0;
  const lying = new Response(new ReadableStream({ pull(c) { pulled++; c.enqueue(new Uint8Array(8)); } }), { headers: { 'content-length': '999' } });
  assert.equal(await readCapped(lying, 10), null);
  assert.ok(pulled <= 1, `read ${pulled} chunks`);
  // No length: the stream is cut once it passes the limit.
  let chunks = 0;
  const endless = new Response(new ReadableStream({ pull(c) { chunks++; c.enqueue(new Uint8Array(4)); } }));
  assert.equal(await readCapped(endless, 10), null);
  assert.ok(chunks <= 4, `read ${chunks} chunks`);
  // Exactly at the limit is kept.
  assert.equal(await readCapped(new Response('x'.repeat(10)), 10), 'x'.repeat(10));
  // Multi-byte text is counted in bytes and decoded whole.
  assert.equal(await readCapped(new Response('é'.repeat(5)), 10), 'é'.repeat(5));
  assert.equal(await readCapped(new Response('é'.repeat(6)), 10), null);
});
