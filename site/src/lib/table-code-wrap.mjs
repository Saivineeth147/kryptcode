// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

// Code in a docs table stays on one line, so a short token like --timeout
// never splits at its hyphen. Code that holds a space gets class="can-wrap",
// which docs.css lets break at spaces, so long messages do not widen a table.

import { readdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const CELL = /<(td|th)(?:\s[^>]*)?>[\s\S]*?<\/\1>/g;
const CODE = /<code>([\s\S]*?)<\/code>/g;

export function markWrappingCode(html) {
  return html.replace(CELL, (cell) =>
    cell.replace(CODE, (whole, inner) => {
      const text = inner.replace(/<[^>]*>/g, '').trim();
      return /\s/.test(text) ? `<code class="can-wrap">${inner}</code>` : whole;
    }),
  );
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
          const out = markWrappingCode(html);
          if (out !== html) {
            await writeFile(file, out);
            changed++;
          }
        }
        logger.info(`table code that wraps: ${changed} pages`);
      },
    },
  };
}
