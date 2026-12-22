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

// localUses lists the directories of local actions ("uses: ./dir") in a
// workflow or action file. The scanner decides what they mean; this only
// says which files to fetch.
export function localUses(text) {
  const out = new Set();
  const re = /\buses:\s*["']?\.\/([^\s"'@#]+)/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    const p = m[1].replace(/\/+$/, '');
    if (!p || p.split('/').some((s) => s === '..' || s === '')) continue;
    out.add(p);
  }
  return [...out];
}

// pickInitial chooses the first files to fetch from a recursive tree
// listing: the workflows and the agent settings files. Returns
// { fetch: [{path,size}], skipped: [messages], more: n }.
export function pickInitial(entries) {
  const blobs = entries.filter((e) => e && e.type === 'blob' && typeof e.path === 'string');
  const skipped = [];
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

// actionFiles finds the action.yml or action.yaml of each local action
// directory that exists in the tree listing.
export function actionFiles(dirs, entries) {
  const have = new Map(entries.filter((e) => e && e.type === 'blob').map((e) => [e.path, e]));
  const out = [];
  for (const d of dirs) {
    for (const name of ['action.yml', 'action.yaml']) {
      const e = have.get(`${d}/${name}`);
      if (e) {
        out.push({ path: e.path, size: e.size || 0 });
        break;
      }
    }
  }
  return out;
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

// Repository scripts a workflow runs, as kryptcode scan finds them
// (scriptFileRe and requireRe in internal/scan/rules.go): the page
// downloads them so a gate script that checks permission can be read.
const SCRIPT_RUN_RE = /(?:^|\s)(?:node|python3?|bash|sh|tsx|ts-node|deno run|bun)\s+(?:[\w-]+\s+)*?\.?\/?((?:\.github|scripts|tools)\/[\w./-]+\.(?:js|mjs|cjs|ts|py|sh))/g;
const SCRIPT_REQUIRE_RE = /require\(\s*['"]\$\{\{\s*github\.workspace\s*\}\}\/([^'"]+)['"]\s*\)|require\(\s*['"]\.\/([^'"]+)['"]\s*\)/g;

export function scriptFiles(text) {
  const out = new Set();
  const add = (p) => {
    if (!p) return;
    const clean = p.replace(/^\.\//, '');
    if (clean.startsWith('/') || clean.split('/').includes('..') || clean.length > 300) return;
    out.add(clean);
  };
  for (const m of String(text).matchAll(SCRIPT_RUN_RE)) add(m[1]);
  for (const m of String(text).matchAll(SCRIPT_REQUIRE_RE)) add(m[1] || m[2]);
  return [...out];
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
