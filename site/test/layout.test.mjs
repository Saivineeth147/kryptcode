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
