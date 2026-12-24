// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0
//
// The parts of the repository checker that do not touch the page: reading
// what the visitor typed, choosing which files to fetch from GitHub, and
// talking to GitHub. Kept apart so they can be tested in Node.

export const API = 'https://api.github.com';
export const RAW = 'https://raw.githubusercontent.com';

// Same limit as the scanner (2 MiB per file).
export const MAX_FILE = 2 << 20;
export const MAX_WORKFLOWS = 300;
export const MAX_TOTAL = 30 << 20;
export const MAX_ACTIONS = 100;
export const MAX_SCRIPTS = 50;
export const SETTINGS_FILES = ['.claude/settings.json', '.gemini/settings.json', '.codex/config.toml'];

// readCapped reads a fetch Response body, stopping once it passes max
// bytes, so a huge file is never downloaded whole. Returns the text, or
// null when the body is larger than max. A Content-Length over max stops
// it before any of the body is read.
export async function readCapped(res, max = MAX_FILE) {
  const len = Number(res.headers?.get?.('content-length'));
  if (Number.isFinite(len) && len > max) {
    try { await res.body?.cancel(); } catch { /* already closed */ }
    return null;
  }
  if (!res.body || typeof res.body.getReader !== 'function') {
    const t = await res.text();
    return new TextEncoder().encode(t).length > max ? null : t;
  }
  const reader = res.body.getReader();
  const parts = [];
  let n = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    n += value.length;
    if (n > max) {
      try { await reader.cancel(); } catch { /* already closed */ }
      return null;
    }
    parts.push(value);
  }
  const buf = new Uint8Array(n);
  let off = 0;
  for (const p of parts) { buf.set(p, off); off += p.length; }
  return new TextDecoder().decode(buf);
}

const OWNER = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;
const NAME = /^[A-Za-z0-9._-]{1,100}$/;

// parseInput reads "owner/repo", a github.com link or a git remote.
// Returns { owner, repo, ref, refPath } or { error }. ref is a branch,
// tag or commit from a /tree/ or /blob/ link; refPath is everything after
// /tree/, kept to try shorter refs when a branch name has slashes.
export function parseInput(raw) {
  let s = String(raw ?? '').trim();
  if (!s) return { error: 'Type a repository, like owner/name.' };
  if (s.length > 500) return { error: 'That is too long for a repository name or link.' };
  s = s.replace(/^git@github\.com:/i, 'https://github.com/');
  s = s.replace(/^(?:git\+)?(?:https?:\/\/)?(?:www\.)?github\.com\//i, '');
  s = s.split(/[?#]/)[0];
  const parts = s.split('/').filter((p) => p !== '');
  if (parts.length < 2) return { error: 'Use the form owner/name, or paste the repository link from GitHub.' };
  const owner = parts[0];
  const repo = parts[1].replace(/\.git$/i, '');
  if (!OWNER.test(owner) || owner.endsWith('-')) {
    return { error: `"${clip(owner)}" is not a GitHub user or organization name.` };
  }
  if (!NAME.test(repo) || repo === '.' || repo === '..') {
    return { error: `"${clip(repo)}" is not a GitHub repository name.` };
  }
  let ref = '';
  let refPath = [];
  if (parts.length > 3 && (parts[2] === 'tree' || parts[2] === 'blob' || parts[2] === 'commit')) {
    refPath = parts.slice(3).map(safeDecode);
    ref = refPath.join('/');
  }
  return { owner, repo, ref, refPath };
}

function safeDecode(p) {
  try {
    return decodeURIComponent(p);
  } catch {
    return p;
  }
}

function clip(s) {
  s = String(s);
  return s.length > 60 ? s.slice(0, 57) + '...' : s;
}

// validRef rejects refs git itself would refuse, so they never reach a URL.
export function validRef(ref) {
  if (typeof ref !== 'string' || ref.length === 0 || ref.length > 250) return false;
  if (/[\x00-\x20\x7f~^:?*[\\]/.test(ref)) return false;
  if (ref.startsWith('/') || ref.endsWith('/') || ref.endsWith('.') || ref.includes('..') || ref.includes('//') || ref.includes('@{')) return false;
  return true;
}

// encPath encodes each segment of a slash path for a URL.
export function encPath(p) {
  return p.split('/').map(encodeURIComponent).join('/');
}

export function rawURL(owner, repo, ref, path) {
  return `${RAW}/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/${encPath(ref)}/${encPath(path)}`;
}

export function blobURL(owner, repo, ref, path, line) {
  return `https://github.com/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/blob/${encPath(ref)}/${encPath(path)}${line > 0 ? `#L${line}` : ''}`;
}

// shareHash and readHash carry only the repository (and branch, if one was
// chosen) in the part of the address that browsers never send to a server.
export function shareHash(owner, repo, ref) {
  const p = new URLSearchParams({ repo: `${owner}/${repo}` });
  if (ref) p.set('ref', ref);
  return '#' + p.toString();
}

export function readHash(hash) {
  const p = new URLSearchParams(String(hash || '').replace(/^#/, ''));
  const repo = p.get('repo');
  if (!repo) return null;
  return { input: repo, ref: p.get('ref') || '' };
}

export function isWorkflow(path) {
  return /^\.github\/workflows\/[^/]+\.(?:ya?ml|md)$/.test(path);
}

// pickInitial chooses the first files to fetch from a recursive tree
// listing: the workflows and the agent settings files. Returns
// { fetch: [{path,size}], skipped: [messages], more: n }.
export function pickInitial(entries) {
  const blobs = entries.filter(isFile);
  const skipped = [];
  for (const e of entries) {
    if (!e || typeof e.path !== 'string') continue;
    const what = specialKind(e);
    if (what && (isWorkflow(e.path) || e.path === '.github' || e.path === '.github/workflows')) skipped.push(`${e.path}: not checked, it is ${what}`);
  }
  let wfs = blobs.filter((e) => isWorkflow(e.path)).sort((a, b) => (a.path < b.path ? -1 : 1));
  let more = 0;
  if (wfs.length > MAX_WORKFLOWS) {
    more = wfs.length - MAX_WORKFLOWS;
    wfs = wfs.slice(0, MAX_WORKFLOWS);
  }
  const settings = blobs.filter((e) => SETTINGS_FILES.includes(e.path));
  const fetch = [];
  for (const e of [...wfs, ...settings]) {
    if (typeof e.size === 'number' && e.size > MAX_FILE) skipped.push(`${e.path}: larger than 2 MiB, not checked`);
    else fetch.push({ path: e.path, size: e.size || 0 });
  }
  return { fetch, skipped, more };
}

// specialKind names an entry of GitHub's file list that is no ordinary file
// or folder. GitHub serves a link's own text, not the file it leads to, and
// nothing for a submodule, which is another repository.
function specialKind(e) {
  if (e.type === 'commit' || e.type === 'submodule' || e.mode === '160000') return 'a submodule';
  if (e.mode === '120000' || e.type === 'symlink') return 'a symbolic link';
  return '';
}

const isFile = (e) => !!e && e.type === 'blob' && typeof e.path === 'string' && !specialKind(e);

// plainPath refuses paths that could mean another place once they are in an
// address. The scanner cleans paths before it asks, so none should come.
export function plainPath(p) {
  return typeof p === 'string' && p !== '' && !/[\\\x00-\x1f\x7f]/.test(p) && !/%(?:2e|2f|5c|25|[01][0-9a-f]|7f)/i.test(p)
    && p.split('/').every((s) => s !== '' && s !== '.' && s !== '..');
}

const isAction = (p) => /(?:^|\/)action\.ya?ml$/.test(p);

// wantedFiles turns the files the scanner asked for ("missing" in its
// result) into downloads. With a full listing, only files that exist; with
// a shortened one, every path is a guess, where a 404 is normal. Workflows
// are left out: pickInitial chose those. What is left out here and the rules
// still want is named by notRead.
export function wantedFiles(missing, entries, truncated) {
  missing = missing.filter((path) => plainPath(path) && !isWorkflow(path));
  if (truncated) return missing.map((path) => ({ path, size: 0, guess: true }));
  const have = new Map(entries.filter(isFile).map((e) => [e.path, e.size || 0]));
  return missing.filter((path) => have.has(path)).map((path) => ({ path, size: have.get(path) }));
}

// addLocalFiles downloads the local actions and scripts that the rules ask
// for, and what those use, until they ask for nothing new. The scanner
// itself says which, so the page reads what kryptcode scan would read.
//   scan(files): the scanner's result as an object; fetchAll(items): puts
//   the files it gets into files; seen: paths already tried.
export async function addLocalFiles({ scan, files, skipped, entries, truncated, seen, fetchAll, onStep = () => {} }) {
  // An action is looked up as action.yml and as action.yaml.
  const room = { action: truncated ? 2 * MAX_ACTIONS : MAX_ACTIONS, script: MAX_SCRIPTS };
  for (;;) {
    const out = scan(files);
    const items = wantedFiles(out.missing || [], entries, truncated)
      .filter((t) => !seen.has(t.path) && !skipped.some((x) => x.startsWith(`${t.path}: `)));
    if (items.length === 0) return;
    const keep = [];
    for (const kind of ['action', 'script']) {
      const why = kind === 'action' ? `the page reads at most ${MAX_ACTIONS} local action files` : `the page reads at most ${MAX_SCRIPTS} scripts`;
      const capped = capItems(items.filter((t) => isAction(t.path) === (kind === 'action')), room[kind], why);
      room[kind] -= capped.keep.length;
      skipped.push(...capped.skipped);
      keep.push(...capped.keep);
    }
    const fresh = keep.filter((t) => {
      if (t.size <= MAX_FILE) return true;
      skipped.push(`${t.path}: larger than 2 MiB, not checked`);
      return false;
    });
    onStep('Downloading the local actions and scripts workflows use...');
    await fetchAll(fresh);
    items.forEach((t) => seen.add(t.path));
  }
}

// notRead says which files the rules wanted in the last scan and did not
// get, and why, apart from those that skipped names already. out is the
// scanner's result: "not_read" lists local actions, called workflows and
// scripts. Settings files are optional, so one counts only when it is there
// and can't be read.
export function notRead(out, skipped, entries, truncated) {
  const named = (p) => skipped.some((x) => x.startsWith(`${p}: `));
  const listed = new Set(entries.filter(isFile).map((e) => e.path));
  const special = new Map(entries.filter((e) => e && specialKind(e)).map((e) => [e.path, specialKind(e)]));
  const behind = (path) => {
    const parts = path.split('/');
    for (let n = 1; n <= parts.length; n++) {
      const p = parts.slice(0, n).join('/');
      if (special.has(p)) return n === parts.length ? `it is ${special.get(p)}` : `${p} is ${special.get(p)}`;
    }
    return '';
  };
  const lines = [];
  for (const u of out.not_read || []) {
    // An action's file has two possible names.
    const names = isAction(u.path) ? [u.path, u.path.replace(/action\.ya?ml$/, 'action.yml'), u.path.replace(/action\.ya?ml$/, 'action.yaml')] : [u.path];
    if (names.some(named)) continue;
    // Workflows over the limit are counted together, not by name.
    if (isWorkflow(u.path) && listed.has(u.path)) continue;
    let why = names.map(behind).find(Boolean) || u.why;
    if (why === u.why && truncated && /not in the repository/.test(why)) why = 'it was not found by its name';
    else if (why === u.why && !/another repository|outside/.test(why) && !plainPath(u.path)) why = 'this page does not ask for a path like that';
    lines.push(`${u.path}: not checked, ${why}${u.used_by ? ` (used by ${u.used_by})` : ''}`);
  }
  for (const p of out.missing || []) {
    if (SETTINGS_FILES.includes(p) && !named(p) && behind(p)) lines.push(`${p}: not checked, ${behind(p)}`);
  }
  return lines;
}

// linkText spots the text of a symbolic link, one bare path, which GitHub
// serves in place of the file. Only needed when its list was cut short.
export function linkText(text) {
  return /^[^\s{}:=#"']{1,4000}$/.test(text);
}

// GitHubError carries what went wrong in words for the page.
export class GitHubError extends Error {
  constructor(kind, message, extra = {}) {
    super(message);
    this.kind = kind;
    Object.assign(this, extra);
  }
}

// apiError turns a failed GitHub API response into a GitHubError.
export function apiError(res, what) {
  const remaining = res.headers.get('x-ratelimit-remaining');
  const reset = Number(res.headers.get('x-ratelimit-reset'));
  if ((res.status === 403 || res.status === 429) && (remaining === '0' || res.headers.get('retry-after'))) {
    const at = Number.isFinite(reset) && reset > 0 ? new Date(reset * 1000) : null;
    return new GitHubError('rate', 'GitHub has paused requests from your network for a while.', { resetAt: at });
  }
  if (res.status === 404) return new GitHubError('missing', `${what} was not found. It may be private, renamed or deleted; this page can only read public repositories.`);
  if (res.status === 451) return new GitHubError('blocked', `GitHub does not show ${what} in your region.`);
  if (res.status === 409) return new GitHubError('empty', `${what} is empty.`);
  if (res.status === 422) return new GitHubError('ref', 'That branch, tag or commit was not found.');
  return new GitHubError('http', `GitHub answered ${res.status} for ${what}. Try again in a minute.`);
}

// A finding the rules could not settle. The scanner marks it with
// "certainty": "unclear"; "confidence": "unclear" and "unclear": true are
// accepted too, so the page works with either spelling.
export function isUnclear(f) {
  return !!f && (f.certainty === 'unclear' || f.confidence === 'unclear' || f.unclear === true);
}

// rawOutcome sorts a raw.githubusercontent.com answer: a 404 means the
// file is not there, a 429 means GitHub paused downloads, and any other
// failure stops the check. The page never shows a result for a check
// that stopped, so a rate limit can't turn into a clean headline.
export function rawOutcome(status) {
  if (status >= 200 && status < 300) return 'ok';
  if (status === 404) return 'missing';
  if (status === 429) return 'rate';
  return 'error';
}

// capItems keeps the first n items and says which ones a limit left out,
// so no file is dropped without the result saying so.
export function capItems(items, n, why) {
  const keep = items.slice(0, n);
  const skipped = items.slice(n).map((t) => `${t.path}: not checked, ${why}`);
  return { keep, skipped };
}

const plural = (n, one, many = one + 's') => `${n} ${n === 1 ? one : many}`;

// summarize writes the headline and the line under it. A check that could
// not read every file never gets a clean headline: when nothing was found,
// the headline leads with what was not checked.
//   checked: files the rules read; unchecked: files that could not be read,
//   parsed or were left out by a limit (each counts once); listCut: GitHub
//   shortened the repository's file list; main, unclear: finding counts;
//   counts: [[severity, n]...] for the likely problems; agents: agent steps.
export function summarize({ name, where, nWorkflows, checked, unchecked, listCut, main, unclear, counts, agents }) {
  const incomplete = unchecked > 0 || listCut;
  const total = checked + unchecked;
  const gap = unchecked > 0
    ? `${plural(unchecked, 'file')} could not be checked`
    : 'GitHub listed only part of this repository\'s files, so local actions and settings files were looked up by name and some may have been missed';
  if (nWorkflows === 0 && unchecked === 0) {
    return { incomplete: false, headline: `${name} has no workflow files on ${where}.`, sub: 'There is nothing in .github/workflows for these rules to check.' };
  }
  if (main > 0) {
    let sub = counts.map(([s, n]) => `${n} ${s}`).join(', ') + '.';
    if (incomplete) sub += ` ${gap}, so there may be more.`;
    sub += ' The rules read the workflow files only and can be wrong, so each one needs a human check before anyone acts on it. Each says where it is and how to fix it.';
    return { incomplete, headline: `${plural(main, 'likely problem')} in ${name}`, sub };
  }
  if (incomplete) {
    const headline = unchecked > 0
      ? `Could not check ${unchecked} of ${plural(total, 'file')} in ${name}`
      : `Could not check every file in ${name}`;
    const theChecked = checked === 1 ? 'the 1 file that was checked' : `the ${checked} files that were checked`;
    let found;
    if (checked === 0) found = 'No file could be checked, so the rules had nothing to read.';
    else if (unclear > 0) found = `In ${theChecked}, ${plural(unclear, 'thing')} below could not be settled by the rules.`;
    else if (agents === 0) found = checked === 1 ? 'The 1 file that was checked runs no AI agent these rules know.' : `None of ${theChecked} runs an AI agent these rules know.`;
    else found = `The rules found ${plural(agents, 'AI agent step')} in ${theChecked} and none of the patterns they look for.`;
    const why = unchecked > 0 ? 'The files not checked are listed under What was checked, and they could hold problems these rules would flag.' : `${gap}.`;
    return { incomplete, headline, sub: `This is not a complete result. ${found} ${why}` };
  }
  if (unclear > 0) {
    return { incomplete, headline: `${plural(unclear, 'thing')} in ${name} the rules could not settle`, sub: 'No likely problems, but the items below need someone who knows the repository to look.' };
  }
  if (agents === 0) {
    const which = checked === 1 ? 'The 1 workflow file checked runs no AI agent' : `None of the ${checked} workflow files checked runs an AI agent`;
    return { incomplete, headline: `No AI agent steps found in ${name}`, sub: `${which} these rules know, so there was nothing for them to flag.` };
  }
  return { incomplete, headline: `None of the rules matched in ${name}`, sub: `The rules found ${plural(agents, 'AI agent step')} and none of the patterns they look for. That does not prove the workflows are secure; it means these known problems were not found.` };
}
