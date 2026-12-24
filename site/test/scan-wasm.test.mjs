// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0
//
// The browser build of the scan rules must find what `kryptcode scan`
// finds. Loads public/scanner/scan.wasm the way the checker page does and
// compares it with the Go scanner on the same fixtures.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative, sep, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, cpSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';

const here = dirname(fileURLToPath(import.meta.url));
const site = join(here, '..');
const repo = join(site, '..');
const fixtures = join(repo, 'internal', 'scan', 'testdata');

function tree(dir) {
  const out = {};
  const walk = (d) => {
    for (const name of readdirSync(d)) {
      const p = join(d, name);
      const st = statSync(p);
      if (st.isDirectory()) walk(p);
      else if (st.isFile()) out[relative(dir, p).split(sep).join('/')] = readFileSync(p, 'utf8');
    }
  };
  walk(dir);
  return out;
}

let scanFn;
async function load() {
  if (scanFn) return scanFn;
  // wasm_exec.js expects browser-like globals; Node has them.
  const src = readFileSync(join(site, 'public', 'scanner', 'wasm_exec.js'), 'utf8');
  new Function(src)();
  const go = new globalThis.Go();
  const ready = new Promise((r) => { globalThis.onKryptcodeScanReady = r; });
  const { instance } = await WebAssembly.instantiate(readFileSync(join(site, 'public', 'scanner', 'scan.wasm')), go.importObject);
  go.run(instance);
  await ready;
  scanFn = globalThis.kryptcodeScan;
  return scanFn;
}

let bin;
function goScan(dir) {
  return goScanPath(join(fixtures, dir));
}

function goScanPath(path) {
  if (!bin) {
    bin = join(mkdtempSync(join(tmpdir(), 'kc-')), 'kryptcode');
    execFileSync('go', ['build', '-o', bin, './cmd/kryptcode'], { cwd: repo, stdio: 'ignore' });
  }
  // --min-severity info so nothing is hidden; the page shows every finding.
  const out = execFileSync(bin, ['scan', '--format', 'json', '--min-severity', 'info', '--fail-on', 'none', path], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
  return JSON.parse(out);
}

test('browser scan matches kryptcode scan on every fixture', async () => {
  const scan = await load();
  const dirs = readdirSync(fixtures).filter((d) => statSync(join(fixtures, d)).isDirectory());
  assert.ok(dirs.length > 20);
  for (const d of dirs) {
    const got = JSON.parse(scan(tree(join(fixtures, d))));
    assert.equal(got.error, undefined, d);
    const want = goScan(d);
    assert.deepEqual(got.findings, want.findings, d);
    assert.equal(got.agent_steps, want.agent_steps, d);
    assert.deepEqual(got.files, want.files, d);
  }
});

test('browser scan uses the repository name like kryptcode scan does', async () => {
  const scan = await load();
  const d = 'unclear-repo-guard';
  const files = tree(join(fixtures, d));
  // Without a name, the repository test stays open and the finding is unclear.
  const open = JSON.parse(scan(files));
  assert.deepEqual(open.findings, goScan(d).findings);
  assert.ok(open.findings.some((f) => f.certainty === 'unclear' && (f.unresolved || []).length > 0));
  // With a name, both the browser and the command line decide it the same way.
  for (const name of ['example-org/example-tool', 'someone-else/fork']) {
    const tmp = mkdtempSync(join(tmpdir(), 'kc-repo-'));
    cpSync(join(fixtures, d), tmp, { recursive: true });
    mkdirSync(join(tmp, '.git'));
    writeFileSync(join(tmp, '.git', 'config'), `[remote "origin"]\n\turl = https://github.com/${name}.git\n`);
    const got = JSON.parse(scan(files, name));
    assert.equal(got.error, undefined, name);
    assert.deepEqual(got.findings, goScanPath(tmp).findings, name);
    rmSync(tmp, { recursive: true, force: true });
  }
  // A malformed name is ignored rather than trusted.
  assert.deepEqual(JSON.parse(scan(files, 'a/b/c')).findings, open.findings);
  assert.deepEqual(JSON.parse(scan(files, 5)).findings, open.findings);
});

// What the page reads of a repository: the files it starts with, and then
// what the scanner asks for.
async function pageFiles(all, truncated) {
  const { pickInitial, addLocalFiles, notRead, SETTINGS_FILES } = await import('../src/lib/checker-core.mjs');
  const scan = await load();
  const entries = Object.entries(all).map(([path, t]) => ({ path, type: 'blob', size: Buffer.byteLength(t) }));
  const files = {};
  const skipped = [];
  const seen = new Set();
  const fetchAll = async (items) => {
    for (const t of items) {
      seen.add(t.path);
      if (t.path in all) files[t.path] = all[t.path];
    }
  };
  await fetchAll([...pickInitial(entries).fetch, ...SETTINGS_FILES.map((path) => ({ path }))]);
  await addLocalFiles({ scan: (f) => JSON.parse(scan(f)), files, skipped, entries: truncated ? [] : entries, truncated, seen, fetchAll });
  return { files, skipped, gaps: notRead(JSON.parse(scan(files)), skipped, truncated ? [] : entries, truncated) };
}

test('the page names what the rules wanted and it could not read', async () => {
  const head = 'on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n';
  const used = ' (used by .github/workflows/w.yml:6)';
  for (const [name, all, whole, cut] of [
    ['a node action', { '.github/workflows/w.yml': `${head}      - uses: ./a\n`, 'a/action.yaml': 'runs: {using: node20}\n' }, [], []],
    ['no action', { '.github/workflows/w.yml': `${head}      - uses: ./a\n` }, [`a/action.yml: not checked, it is not in the repository${used}`], [`a/action.yml: not checked, it was not found by its name${used}`]],
    ['the action in the main folder', { '.github/workflows/w.yml': `${head}      - uses: ./\n` }, [`action.yml: not checked, it is not in the repository${used}`], [`action.yml: not checked, it was not found by its name${used}`]],
    ['no settings', { '.github/workflows/w.yml': `${head}      - run: claude -p x\n` }, [], []],
    ['a path outside', { '.github/workflows/w.yml': `${head}      - uses: ./../a\n` }, [`../a: not checked, it is outside the repository${used}`], [`../a: not checked, it is outside the repository${used}`]],
  ]) {
    assert.deepEqual((await pageFiles(all, false)).gaps, whole, name);
    assert.deepEqual((await pageFiles(all, true)).gaps, cut, name);
  }
});

test('with the files the page fetches, every fixture gives what kryptcode scan gives', async () => {
  const scan = await load();
  for (const d of readdirSync(fixtures).filter((d) => statSync(join(fixtures, d)).isDirectory())) {
    const all = tree(join(fixtures, d));
    const want = goScan(d);
    for (const truncated of [false, true]) {
      const { files } = await pageFiles(all, truncated);
      const got = JSON.parse(scan(files));
      assert.deepEqual(got.findings, want.findings, d);
      assert.equal(got.agent_steps, want.agent_steps, d);
    }
  }
});

test('the page follows local actions however they are written', async () => {
  const scan = await load();
  const action = 'runs:\n  using: composite\n  steps:\n    - run: claude -p hi\n      shell: bash\n      env:\n        ANTHROPIC_API_KEY: ${{ inputs.key }}\n';
  const key = '{key: "${{ secrets.K }}"}';
  for (const [step, path] of [
    [`{uses: ./, with: ${key}}`, 'action.yml'],
    [`{uses: ./, with: ${key}}`, 'action.yaml'],
    [`{uses: ./act, with: ${key}}`, 'act/action.yml'],
    [`{uses: ./act/, with: ${key}}`, 'act/action.yml'],
    [`{uses: "./my act", with: ${key}}`, 'my act/action.yml'],
    [`{"uses": './act', with: ${key}}`, 'act/action.yml'],
    [`{uses: $/act, with: ${key}}`, 'act/action.yml'],
  ]) {
    const all = { '.github/workflows/w.yml': `on: issues\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - ${step}\n`, [path]: action };
    const { files } = await pageFiles(all, false);
    assert.ok(path in files, step);
    const out = JSON.parse(scan(files));
    assert.equal(out.agent_steps, 1, step);
    assert.ok(out.findings.some((f) => f.rule === 'outsider-starts-agent' && f.severity === 'high'), step);
  }
});

test('browser scan handles bad input without throwing', async () => {
  const scan = await load();
  assert.match(JSON.parse(scan()).error, /needs one object/);
  assert.match(JSON.parse(scan('x')).error, /needs one object/);
  const empty = JSON.parse(scan({}));
  assert.deepEqual(empty.findings, []);
  assert.deepEqual(empty.files ?? [], []);
  assert.ok(empty.rules.length >= 10);
  const odd = JSON.parse(scan({ '.github/workflows/a.yml': 'on: [\n', '../x.yml': 'on: push', '.github/workflows/b.yml': 5 }));
  assert.equal(odd.errors.length, 1);
});

test('a workflow that does not parse makes the headline lead with the gap', async () => {
  const { summarize } = await import('../src/lib/checker-core.mjs');
  const scan = await load();
  const out = JSON.parse(scan({
    '.github/workflows/ok.yml': 'on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n',
    '.github/workflows/broken.yml': 'on: [\n',
  }, 'example-org/example-tool'));
  assert.equal(out.errors.length, 1);
  assert.deepEqual(out.findings, []);
  const sum = summarize({ name: 'example-org/example-tool', where: 'its default branch', nWorkflows: 2, checked: out.files.length, unchecked: out.errors.length, listCut: false, main: 0, unclear: 0, counts: [], agents: out.agent_steps || 0 });
  assert.equal(sum.headline, 'Could not check 1 of 2 files in example-org/example-tool');
});
