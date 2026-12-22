// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  isUnclear, scriptFiles,
  parseInput, validRef, rawURL, blobURL, shareHash, readHash, pickInitial, actionFiles, localUses,
  apiError, MAX_FILE, MAX_WORKFLOWS,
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
