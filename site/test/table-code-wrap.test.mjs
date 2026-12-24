// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { markWrappingCode, stackWideTables } from '../src/lib/table-code-wrap.mjs';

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


const t3 = '<table><thead><tr><th>Flag</th><th>Default</th><th>Meaning</th></tr></thead>' +
  '<tbody><tr><td><code>--a</code></td><td></td><td>Says "hi" &amp; <em>more</em></td></tr></tbody></table>';

test('tables with three columns get labels and roles', () => {
  const out = stackWideTables(t3);
  assert.match(out, /^<table class="stack" role="table"><thead role="rowgroup"><tr role="row"><th role="columnheader">Flag<\/th>/);
  assert.match(out, /<tbody role="rowgroup"><tr role="row"><td role="cell" data-label="Flag"><code>--a<\/code><\/td>/);
  assert.match(out, /<td role="cell" data-label="Default"><\/td>/);
  assert.match(out, /<td role="cell" data-label="Meaning">Says "hi" &amp; <em>more<\/em><\/td>/);
});

test('blank cells become empty so they can be hidden', () => {
  const out = stackWideTables(t3.replace('<td></td>', '<td>  \n </td>'));
  assert.match(out, /data-label="Default"><\/td>/);
});

test('labels are escaped for the attribute', () => {
  const t = t3.replace('<th>Default</th>', '<th>A "b" &amp; <code>c</code> & d</th>');
  assert.match(stackWideTables(t), /data-label="A &quot;b&quot; &amp; c &amp; d"/);
});

test('two-column tables get class two', () => {
  const two = '<table><thead><tr><th>A</th><th>B</th></tr></thead><tbody><tr><td>1</td><td>2</td></tr></tbody></table>';
  assert.match(stackWideTables(two), /^<table class="stack two" role="table">/);
  assert.match(stackWideTables(two), /<td role="cell" data-label="B">2<\/td>/);
});

test('one-column tables, tables with a class and tables without a head are left alone', () => {
  const one = '<table><thead><tr><th>A</th></tr></thead><tbody><tr><td>1</td></tr></tbody></table>';
  assert.equal(stackWideTables(one), one);
  const classed = t3.replace('<table>', '<table class="x">');
  assert.equal(stackWideTables(classed), classed);
  const headless = '<table><tbody><tr><td>1</td><td>2</td><td>3</td></tr></tbody></table>';
  assert.equal(stackWideTables(headless), headless);
});

test('cell attributes stay, and each row counts from its first cell', () => {
  const t = t3.replace('</tbody>', '<tr><td style="text-align:right">x</td><td>y</td><td>z</td></tr></tbody>');
  const out = stackWideTables(t);
  assert.match(out, /<td style="text-align:right" role="cell" data-label="Flag">x<\/td><td role="cell" data-label="Default">y<\/td>/);
});

test('a single token longer than 30 characters may wrap, 30 or fewer stay whole', () => {
  const long = 'TestUnreadableResponseEncodingFailsClosed';
  assert.equal(markWrappingCode(`<td><code>${long}</code></td>`), `<td><code class="can-wrap">${long}</code></td>`);
  const edge = 'x'.repeat(30);
  assert.equal(markWrappingCode(`<td><code>${edge}</code></td>`), `<td><code>${edge}</code></td>`);
});
