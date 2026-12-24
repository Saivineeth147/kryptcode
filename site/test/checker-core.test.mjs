// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  isUnclear, wantedFiles, addLocalFiles, notRead, plainPath, linkText,
  parseInput, validRef, rawURL, blobURL, shareHash, readHash, pickInitial,
  apiError, MAX_FILE, MAX_WORKFLOWS, MAX_ACTIONS,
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

test('wantedFiles keeps files that exist, or guesses when the listing is cut', () => {
  const entries = [
    { path: 'a/action.yml', type: 'blob', size: 7 },
    { path: 'action.yaml', type: 'blob' },
    { path: 'c/action.yml', type: 'tree' },
    { path: '.github/workflows/big.yml', type: 'blob', size: 1 },
    null,
  ];
  const missing = ['a/action.yml', 'a/action.yaml', 'action.yaml', 'c/action.yml', '.github/workflows/big.yml'];
  assert.deepEqual(wantedFiles(missing, entries, false), [{ path: 'a/action.yml', size: 7 }, { path: 'action.yaml', size: 0 }]);
  assert.deepEqual(wantedFiles(['x/action.yml'], [], true), [{ path: 'x/action.yml', size: 0, guess: true }]);
});

// addLocalFiles with a stand-in for the scanner: need says which files each file asks for.
async function added(need, repo, { truncated = false, skipped = [] } = {}) {
  const files = { w: '' };
  const seen = new Set(['w']);
  const asked = [];
  const entries = Object.entries(repo).map(([path, size]) => ({ path, type: 'blob', size }));
  await addLocalFiles({
    files, skipped, entries, truncated, seen,
    scan: (f) => ({ missing: Object.keys(f).flatMap((k) => need[k] || []).filter((p) => !(p in f)) }),
    fetchAll: async (items) => { for (const t of items) { asked.push(t.path); if (t.path in repo) files[t.path] = ''; } },
  });
  return { files: Object.keys(files).sort(), skipped, asked };
}

test('addLocalFiles follows what the scanner asks for and stops', async () => {
  const need = { w: ['a/action.yml', 'a/action.yaml', 'gone/action.yml'], 'a/action.yml': ['b/action.yml', 'scripts/x.sh'], 'b/action.yml': ['a/action.yml'] };
  const r = await added(need, { 'a/action.yml': 1, 'b/action.yml': 1, 'scripts/x.sh': 1, other: 1 });
  assert.deepEqual(r.files, ['a/action.yml', 'b/action.yml', 'scripts/x.sh', 'w']);
  assert.deepEqual(r.asked, ['a/action.yml', 'b/action.yml', 'scripts/x.sh']);
  assert.deepEqual(r.skipped, []);
});

test('addLocalFiles says what it did not read', async () => {
  const big = await added({ w: ['a/action.yml', 's.sh'] }, { 'a/action.yml': MAX_FILE + 1, 's.sh': 1 }, { skipped: ['s.sh: larger than 2 MiB, not checked'] });
  assert.deepEqual(big.asked, []);
  assert.deepEqual(big.skipped, ['s.sh: larger than 2 MiB, not checked', 'a/action.yml: larger than 2 MiB, not checked']);
  const names = Array.from({ length: MAX_ACTIONS + 2 }, (_, i) => `a${i}/action.yml`);
  const many = await added({ w: names }, Object.fromEntries(names.map((n) => [n, 1])));
  assert.equal(many.asked.length, MAX_ACTIONS);
  assert.equal(many.skipped.length, 2);
  assert.match(many.skipped[0], /at most 100 local action files/);
});

// ---- F-111: what the rules wanted and the page did not read ----

const absent = 'it is not in the repository';

test('notRead names files behind links and in submodules', () => {
  const entries = [
    { path: 'linked', type: 'blob', mode: '120000' },
    { path: 'third', type: 'tree', mode: '040000' },
    { path: 'third/sub', type: 'commit', mode: '160000' },
    { path: 'c/action.yaml', type: 'blob', mode: '120000' },
    { path: '.claude', type: 'blob', mode: '120000' },
    { path: 'scripts/x.js', type: 'blob', mode: '100644' },
    null,
  ];
  const want = (path) => ({ path, used_by: '.github/workflows/w.yml:7', why: absent });
  const out = { not_read: ['linked/a/action.yml', 'third/sub/action.yml', 'c/action.yml', 'gone/action.yml', 'big/action.yml'].map(want), missing: ['.claude/settings.json', '.gemini/settings.json'] };
  const by = ' (used by .github/workflows/w.yml:7)';
  assert.deepEqual(notRead(out, ['big/action.yaml: larger than 2 MiB, not checked'], entries, false), [
    `linked/a/action.yml: not checked, linked is a symbolic link${by}`,
    `third/sub/action.yml: not checked, third/sub is a submodule${by}`,
    `c/action.yml: not checked, it is a symbolic link${by}`,
    `gone/action.yml: not checked, ${absent}${by}`,
    '.claude/settings.json: not checked, .claude is a symbolic link',
  ]);
  assert.deepEqual(notRead({}, [], entries, false), []);
  assert.deepEqual(notRead({ not_read: [want('x/action.yml')] }, [], [], true), [`x/action.yml: not checked, it was not found by its name${by}`]);
  assert.deepEqual(notRead({ not_read: [{ path: 'o/r/.github/workflows/x.yml@v1', why: 'it is in another repository' }] }, [], [], true), ['o/r/.github/workflows/x.yml@v1: not checked, it is in another repository']);
  assert.match(notRead({ not_read: [want('a%2fb/action.yml')] }, [], [], false)[0], /does not ask for a path like that/);
  // A workflow over the limit is in the count of those left out; one that is not there has a line.
  const wf = [{ path: '.github/workflows/z.yml', type: 'blob' }];
  assert.deepEqual(notRead({ not_read: [want('.github/workflows/z.yml')] }, [], wf, false), []);
  assert.equal(notRead({ not_read: [want('.github/workflows/y.yml')] }, [], wf, false).length, 1);
});

test('pickInitial names linked workflows and folders, and reads no link', () => {
  const r = pickInitial([
    { path: '.github/workflows/a.yml', type: 'blob', mode: '120000', size: 9 },
    { path: '.github/workflows/b.yml', type: 'blob', mode: '100644', size: 9 },
    { path: '.claude/settings.json', type: 'blob', mode: '120000', size: 9 },
  ]);
  assert.deepEqual(r.fetch.map((f) => f.path), ['.github/workflows/b.yml']);
  assert.deepEqual(r.skipped, ['.github/workflows/a.yml: not checked, it is a symbolic link']);
  assert.deepEqual(pickInitial([{ path: '.github', type: 'commit', mode: '160000' }]).skipped, ['.github: not checked, it is a submodule']);
  assert.equal(pickInitial([{ path: '.github/workflows', type: 'blob', mode: '120000' }]).skipped.length, 1);
});

test('wantedFiles asks for plain paths only, and for no link', () => {
  const bad = ['../x', 'a/../b', '/etc/x', 'a//b', './a', 'a\\b', 'a\nb', 'a\x00b', 'a%2fb', 'a%2F..', '%2e%2e/a', 'a%5cb', 'a%252fb', ''];
  for (const p of bad) assert.equal(plainPath(p), false, JSON.stringify(p));
  for (const p of ['a/action.yml', 'my act/action.yml', '.github/scripts/x.js', 'a..b/c', '100%/x', 'é/x']) assert.equal(plainPath(p), true, p);
  const entries = bad.map((path) => ({ path, type: 'blob' }));
  assert.deepEqual(wantedFiles(bad, entries, false), []);
  assert.deepEqual(wantedFiles(bad, [], true), []);
  assert.deepEqual(wantedFiles(['a/action.yml'], [{ path: 'a/action.yml', type: 'blob', mode: '120000' }], false), []);
});

test('linkText knows a link from a file', () => {
  for (const t of ['../shared/action.yml', 'x']) assert.equal(linkText(t), true, t);
  for (const t of ['', 'runs: {}', '{}', '../x\n', '#x']) assert.equal(linkText(t), false, t);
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
