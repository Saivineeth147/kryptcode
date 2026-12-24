// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

// Makes internal/policy/suffixes.txt from the Public Suffix List:
//   curl -o list.dat https://publicsuffix.org/list/public_suffix_list.dat && node scripts/suffixes.mjs list.dat
import { readFileSync, writeFileSync } from "node:fs";
import { domainToASCII } from "node:url";

const text = readFileSync(process.argv[2], "utf8");
const version = text.match(/^\/\/ VERSION: (.*)$/m)?.[1];
let section = "";
const rules = { ICANN: [], PRIVATE: [] };
for (const line of text.split("\n").map((l) => l.trim())) {
  section = line.match(/===BEGIN (ICANN|PRIVATE) DOMAINS===/)?.[1] ?? section;
  if (!line || line.startsWith("//")) continue;
  const [, mark, name] = line.split(/\s/)[0].match(/^(!|\*\.)?(.*)$/);
  // Names without a dot are refused without a list.
  if (mark || name.includes(".")) rules[section].push((mark ?? "") + domainToASCII(name));
}
if (rules.ICANN.length < 5000 || rules.PRIVATE.length < 2000) throw new Error("the list looks cut off");
writeFileSync(
  new URL("../internal/policy/suffixes.txt", import.meta.url),
  `// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Shortened from the Public Suffix List, https://publicsuffix.org/list/,
// version ${version ?? "unknown"}, by scripts/suffixes.mjs.
${rules.ICANN.sort().join("\n")}
// PRIVATE
${rules.PRIVATE.sort().join("\n")}
`,
);
