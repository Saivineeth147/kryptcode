// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0
//
// The site's forms: fields, limits and the email each one becomes. Used by
// the pages (labels, limits) and by api/submit.js (checks, email text).

const line = (name, label, max, required = false, extra = {}) => ({ name, label, max, required, kind: 'line', ...extra });
const text = (name, label, max, required = false, extra = {}) => ({ name, label, max, required, kind: 'text', ...extra });
const email = (required = false, extra = {}) => ({ name: 'email', label: 'Your email', max: 254, required, kind: 'email', ...extra });

const oneLine = (s, n) => {
  const t = s.replace(/\s+/g, ' ').trim();
  return [...t].length > n ? [...t].slice(0, n - 1).join('') + '\u2026' : t;
};

export const FORMS = {
  security: {
    to: 'security@kryptcode.com',
    title: 'Security report',
    fields: [
      line('summary', 'Summary', 200, true, { hint: 'One line, for example: placeholder swap skipped for chunked bodies.' }),
      line('version', 'Affected version or component', 200, true, { hint: 'From kryptcode version, plus the part involved (proxy, OAuth broker, MCP rules, scan, Action).' }),
      text('steps', 'Steps to reproduce', 10000, true, { hint: 'Use fake secrets only. A small proof of concept helps.', rows: 8 }),
      text('impact', 'Impact', 5000, true, { hint: 'What an attacker can do, and what they need first.', rows: 4 }),
      email(false, { hint: 'Optional. We reply from security@kryptcode.com. Leave it empty to stay anonymous, but then we cannot ask follow-up questions or credit you.' }),
    ],
    subject: (v) => `[security] ${oneLine(v.summary, 120)}`,
    body: (v, at) =>
      [
        'Security report from the kryptcode.com form.',
        '',
        `Summary: ${v.summary}`,
        `Affected version or component: ${v.version}`,
        `Reply to: ${v.email || '(none given)'}`,
        `Received: ${at}`,
        '',
        '== Steps to reproduce ==',
        v.steps,
        '',
        '== Impact ==',
        v.impact,
        '',
      ].join('\n'),
  },
  contact: {
    to: 'hello@kryptcode.com',
    title: 'Message',
    fields: [
      line('name', 'Your name', 100, false, { hint: 'Optional.' }),
      email(true),
      line('topic', 'Topic', 40, true, { options: ['Question', 'Feedback', 'Partnership or press', 'Something else'] }),
      text('message', 'Message', 5000, true, { rows: 7 }),
    ],
    subject: (v) => `[website] ${v.topic}${v.name ? ` from ${oneLine(v.name, 60)}` : ''}`,
    body: (v, at) =>
      [
        'Message from the kryptcode.com contact form.',
        '',
        `Name: ${v.name || '(none given)'}`,
        `Reply to: ${v.email}`,
        `Topic: ${v.topic}`,
        `Received: ${at}`,
        '',
        v.message,
        '',
      ].join('\n'),
  },
  conduct: {
    to: 'conduct@kryptcode.com',
    title: 'Code of conduct report',
    fields: [
      text('what', 'What happened', 8000, true, { rows: 7 }),
      line('where', 'Where and when', 300, false, { hint: 'Optional. For example: an issue or pull request link, and the date.' }),
      line('who', 'Who was involved', 300, false, { hint: 'Optional, if you know.' }),
      email(false, { hint: 'Optional. Leave it empty to report anonymously, but then we cannot follow up with you.' }),
    ],
    subject: () => '[conduct] New code of conduct report',
    body: (v, at) =>
      [
        'Code of conduct report from the kryptcode.com form.',
        '',
        `Reply to: ${v.email || '(none given, anonymous)'}`,
        `Where and when: ${v.where || '(not given)'}`,
        `Who was involved: ${v.who || '(not given)'}`,
        `Received: ${at}`,
        '',
        '== What happened ==',
        v.what,
        '',
      ].join('\n'),
  },
};

// Bidi controls and other invisible format characters can make an email
// read differently from what was sent; C0/C1 controls other than tab and
// newline have no place in a form either.
const STRIP = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]/g;
const EMAIL = /^[^\s@<>()[\]\\,;:"]{1,64}@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$/;

export function clean(value, kind) {
  let s = String(value).normalize('NFC').replace(/\r\n?/g, '\n').replace(STRIP, '');
  if (kind === 'text') return s.replace(/[ \t]+$/gm, '').trim();
  return s.replace(/\s+/g, ' ').trim();
}

export function validate(form, input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return { ok: false, error: 'fields' };
  const values = {};
  for (const f of form.fields) {
    const v = Object.hasOwn(input, f.name) ? input[f.name] : '';
    if (typeof v !== 'string') return { ok: false, error: 'invalid', field: f.name };
    const s = clean(v, f.kind);
    if (!s) {
      if (f.required) return { ok: false, error: 'required', field: f.name };
      values[f.name] = '';
      continue;
    }
    if ([...s].length > f.max) return { ok: false, error: 'too_long', field: f.name };
    if (f.kind === 'email' && !EMAIL.test(s)) return { ok: false, error: 'email', field: f.name };
    if (f.options && !f.options.includes(s)) return { ok: false, error: 'invalid', field: f.name };
    values[f.name] = s;
  }
  for (const k of Object.keys(input)) {
    if (!form.fields.some((f) => f.name === k)) return { ok: false, error: 'unknown_field', field: k };
  }
  return { ok: true, values };
}
