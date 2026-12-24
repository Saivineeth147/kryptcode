// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

// Code in a docs table stays on one line, so a short token like --timeout
// never splits at its hyphen. Code that holds a space, or one token longer
// than LONG characters (a Go test name), gets class="can-wrap", which docs.css
// lets break, so long messages do not widen a table or run off a phone.
//
// Every table gets class="stack" and a data-label on each cell. On a phone
// docs.css shows each row as a block, every cell under its column name (two
// columns, class "two": the first cell as the term, the second under it),
// instead of a table that runs off the right edge. The role attributes keep
// them tables for screen readers when shown as blocks.

import { readdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const CELL = /<(td|th)(?:\s[^>]*)?>[\s\S]*?<\/\1>/g;
const CODE = /<code>([\s\S]*?)<\/code>/g;
const LONG = 30;

export function markWrappingCode(html) {
  return html.replace(CELL, (cell) =>
    cell.replace(CODE, (whole, inner) => {
      const text = inner.replace(/<[^>]*>/g, '').trim();
      return /\s/.test(text) || text.length > LONG ? `<code class="can-wrap">${inner}</code>` : whole;
    }),
  );
}

const TABLE = /<table(\s[^>]*)?>([\s\S]*?)<\/table>/g;
const THEAD = /<thead(\s[^>]*)?>([\s\S]*?)<\/thead>/;
const TBODY = /<tbody(\s[^>]*)?>([\s\S]*?)<\/tbody>/g;
const ROW = /<tr(\s[^>]*)?>([\s\S]*?)<\/tr>/g;
const TH = /<th(\s[^>]*)?>([\s\S]*?)<\/th>/g;
const TD = /<td(\s[^>]*)?>([\s\S]*?)<\/td>/g;

const text = (html) => html.replace(/<[^>]*>/g, '').replace(/\s+/g, ' ').trim();
const attr = (s) => s.replace(/&(?![a-zA-Z]+;|#\d+;|#x[0-9a-fA-F]+;)/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;');

export function stackWideTables(html) {
  return html.replace(TABLE, (whole, tattrs = '', body) => {
    const head = body.match(THEAD);
    if (!head) return whole;
    const labels = [...head[2].matchAll(TH)].map((m) => text(m[2]));
    if (labels.length < 2 || /\bclass=/.test(tattrs)) return whole;
    const thead = head[0]
      .replace(/^<thead/, '<thead role="rowgroup"')
      .replace(ROW, (r, a = '', inner) => `<tr${a} role="row">${inner}</tr>`)
      .replace(TH, (c, a = '', inner) => `<th${a} role="columnheader">${inner}</th>`);
    const rest = body.replace(THEAD, '').replace(TBODY, (b, battrs = '', rows) => {
      const out = rows.replace(ROW, (r, a = '', cells) => {
        let i = 0;
        const tds = cells.replace(TD, (c, ca = '', inner) => {
          const label = labels[i++] ?? '';
          const content = text(inner) === '' ? '' : inner;
          return `<td${ca} role="cell" data-label="${attr(label)}">${content}</td>`;
        });
        return `<tr${a} role="row">${tds}</tr>`;
      });
      return `<tbody${battrs} role="rowgroup">${out}</tbody>`;
    });
    const cls = labels.length === 2 ? 'stack two' : 'stack';
    return `<table${tattrs} class="${cls}" role="table">${thead}${rest}</table>`;
  });
}

export default function tableCodeWrap() {
  return {
    name: 'table-code-wrap',
    hooks: {
      'astro:build:done': async ({ dir, logger }) => {
        const docs = join(fileURLToPath(dir), 'docs');
        let changed = 0;
        for (const name of await readdir(docs, { recursive: true })) {
          if (!name.endsWith('.html')) continue;
          const file = join(docs, name);
          const html = await readFile(file, 'utf8');
          const out = stackWideTables(markWrappingCode(html));
          if (out !== html) {
            await writeFile(file, out);
            changed++;
          }
        }
        logger.info(`docs tables changed: ${changed} pages`);
      },
    },
  };
}
