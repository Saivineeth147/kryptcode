#!/usr/bin/env node
// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0
//
// Starts the kryptcode program that npm installed for this system.
'use strict';
const { spawn } = require('node:child_process');

const name = `@kryptcode/${process.platform}-${process.arch}`;
let program;
try {
  program = require.resolve(`${name}/bin/kryptcode${process.platform === 'win32' ? '.exe' : ''}`);
} catch {
  console.error(`kryptcode: the package ${name} is missing. Either this system has no release, or npm was told to skip optional packages (--omit=optional). Other ways to install: https://kryptcode.com/docs/install`);
  process.exit(1);
}

const child = spawn(program, process.argv.slice(2), { stdio: 'inherit' });
// Ctrl-C reaches the program by itself, since it shares the terminal. Pass on
// what does not, and stay until the program has ended.
process.on('SIGINT', () => {});
for (const s of ['SIGTERM', 'SIGHUP']) process.on(s, () => child.kill(s));
child.on('error', (e) => {
  console.error(`kryptcode: cannot start ${program}: ${e.message}`);
  process.exit(1);
});
child.on('exit', (code, signal) => {
  if (signal) {
    process.removeAllListeners(signal);
    process.kill(process.pid, signal);
  } else {
    process.exit(code ?? 1);
  }
});
