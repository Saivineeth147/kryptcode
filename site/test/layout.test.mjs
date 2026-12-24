// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const quickstart = readFileSync(new URL('../src/components/Quickstart.astro', import.meta.url), 'utf8');

// A grid column without minmax(0, ...) grows to its widest line, and the
// install command then pushes the quick start past a phone's width.
test('quick start columns cannot grow past the screen', () => {
  const base = quickstart.match(/\.qs \{[^}]*\}/);
  assert.ok(base, 'no .qs rule');
  assert.match(base[0], /grid-template-columns:\s*minmax\(0, 1fr\)/);
  assert.match(quickstart, /\.steps li \{[^}]*grid-template-columns:\s*30px minmax\(0, 1fr\)/);
  assert.doesNotMatch(quickstart, /grid-template-columns:\s*[^;]*(?<!minmax\(0, )1fr/);
});

const refusals = readFileSync(new URL('../src/components/Refusals.astro', import.meta.url), 'utf8');

// The refusals table is 560px wide, so on a phone its result column sat
// off screen. Below 600px each row stacks instead.
test('refusals table stacks on phones and keeps its table roles', () => {
  const phone = refusals.match(/@media \(max-width: 600px\) \{([\s\S]*?)\n  \}\n/);
  assert.ok(phone, 'no phone rule');
  assert.match(phone[1], /table \{\s*min-width: 0;/);
  assert.match(phone[1], /tr \{[^}]*display: block;/);
  assert.match(phone[1], /td,\s*td:first-child \{[^}]*display: block;/);
  for (const role of ['table', 'rowgroup', 'row', 'columnheader', 'cell']) {
    assert.match(refusals, new RegExp(`role="${role}"`), role);
  }
});
