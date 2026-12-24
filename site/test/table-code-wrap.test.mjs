// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { markWrappingCode } from '../src/lib/table-code-wrap.mjs';

test('code with a space in a table cell gets the wrap class', () => {
  assert.equal(
    markWrappingCode('<td><code>is open to others</code> (Windows)</td>'),
    '<td><code class="can-wrap">is open to others</code> (Windows)</td>',
  );
  assert.equal(
    markWrappingCode('<th scope="col"><code>a b</code></th>'),
    '<th scope="col"><code class="can-wrap">a b</code></th>',
  );
});

test('a single token stays as it is', () => {
  for (const s of [
    '<td><code>--timeout</code></td>',
    '<td><code> kryptcode </code></td>',
    '<td><code>C:\\keys</code></td>',
  ]) assert.equal(markWrappingCode(s), s);
});

test('code outside table cells is left alone', () => {
  const s = '<p><code>kryptcode exec --agent NAME</code></p><thead><tr></tr></thead>';
  assert.equal(markWrappingCode(s), s);
});

test('every code in a cell is judged on its own', () => {
  assert.equal(
    markWrappingCode('<td><code>run</code> or <code>exec --lock</code></td>'),
    '<td><code>run</code> or <code class="can-wrap">exec --lock</code></td>',
  );
});

test('markup inside the code does not count as a space', () => {
  const s = '<td><code><span class="x">--json</span></code></td>';
  assert.equal(markWrappingCode(s), s);
});
