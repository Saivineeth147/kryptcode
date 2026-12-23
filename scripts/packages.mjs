// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0
//
// Writes the Homebrew formula, Scoop manifest, winget manifests and npm
// packages for one published release:
//
//   node scripts/packages.mjs v0.4.1          # into dist/packages
//   node scripts/packages.mjs v0.4.1 --scoop site/public/scoop/kryptcode.json
//
// It only writes files. docs/maintainers/PACKAGES.md says how to publish them.
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const REPO = 'https://github.com/Saivineeth147/kryptcode';
const HOME = 'https://kryptcode.com';
const SUMMARY = 'Secrets and permissions gateway for AI coding agents';
const ABOUT = 'KryptCode is a local gateway for AI coding agents. Agents hold placeholders instead of real API keys. KryptCode adds the real key on the way out, only for the hosts you allow, refuses everything else, and logs every request.';

// Node's names for a system and Go's.
const platforms = [
  { os: 'darwin', cpu: 'arm64', go: 'darwin_arm64' },
  { os: 'darwin', cpu: 'x64', go: 'darwin_amd64' },
  { os: 'linux', cpu: 'arm64', go: 'linux_arm64' },
  { os: 'linux', cpu: 'x64', go: 'linux_amd64' },
  { os: 'win32', cpu: 'arm64', go: 'windows_arm64' },
  { os: 'win32', cpu: 'x64', go: 'windows_amd64' },
];

const args = process.argv.slice(2);
const tag = args.shift() ?? '';
if (!/^v\d+\.\d+\.\d+$/.test(tag)) fail('usage: node scripts/packages.mjs vX.Y.Z [--scoop FILE]');
const scoopFile = args[0] === '--scoop' ? args[1] : undefined;
if (args.length && !scoopFile) fail(`unknown argument ${args[0]}`);
const version = tag.slice(1);
const base = `${REPO}/releases/download/${tag}`;

function fail(message) {
  console.error(`packages: ${message}`);
  process.exit(1);
}

// curl, because it follows the system's proxy and certificate settings.
function download(name) {
  try {
    return execFileSync('curl', ['-fsSL', '--proto', '=https', '--retry', '3', `${base}/${name}`], { maxBuffer: 1 << 28, stdio: ['ignore', 'pipe', 'inherit'] });
  } catch {
    return fail(`cannot download ${base}/${name}; is ${tag} published?`);
  }
}

const sums = new Map(
  download('checksums.txt').toString().trim().split('\n').map((l) => l.trim().split(/\s+/).reverse()),
);
const archive = (p) => `kryptcode_${version}_${p.go}.${p.os === 'win32' ? 'zip' : 'tar.gz'}`;
const sum = (p) => {
  const s = sums.get(archive(p));
  return /^[0-9a-f]{64}$/.test(s ?? '') ? s : fail(`checksums.txt has no entry for ${archive(p)}`);
};
const find = (go) => platforms.find((p) => p.go === go);
const url = (go) => `${base}/${archive(find(go))}`;
const hash = (go) => sum(find(go));

function write(path, text) {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, text);
  console.log(`wrote ${path}`);
}

function homebrew() {
  const block = (go) => `      url "${url(go)}"\n      sha256 "${hash(go)}"\n`;
  return `class Kryptcode < Formula
  desc "${SUMMARY}"
  homepage "${HOME}"
  version "${version}"
  license "Apache-2.0"

  on_macos do
    on_arm do
${block('darwin_arm64')}    end
    on_intel do
${block('darwin_amd64')}    end
  end

  on_linux do
    on_arm do
${block('linux_arm64')}    end
    on_intel do
${block('linux_amd64')}    end
  end

  def install
    bin.install "kryptcode"
    generate_completions_from_executable(bin/"kryptcode", "completion")
  end

  def caveats
    <<~EOS
      To set it up:
        kryptcode init
      Then follow ${HOME}/docs/quickstart
    EOS
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/kryptcode version")
    system bin/"kryptcode", "init", "--config", testpath/"kryptcode.yaml"
    assert_path_exists testpath/"ca.pem"
  end
end
`;
}

function scoop() {
  const at = (go) => ({ url: url(go), hash: hash(go) });
  const next = (go) => ({ url: `${REPO}/releases/download/v$version/kryptcode_$version_${go}.zip` });
  return `${JSON.stringify({
    version,
    description: SUMMARY,
    homepage: HOME,
    license: 'Apache-2.0',
    notes: ['To set it up: kryptcode init', `Then follow ${HOME}/docs/quickstart`],
    architecture: { '64bit': at('windows_amd64'), arm64: at('windows_arm64') },
    bin: 'kryptcode.exe',
    checkver: { github: REPO },
    autoupdate: {
      architecture: { '64bit': next('windows_amd64'), arm64: next('windows_arm64') },
      hash: { url: '$baseurl/checksums.txt' },
    },
  }, null, 4)}\n`;
}

function winget() {
  const id = 'KryptCode.KryptCode';
  const head = (type) => `# yaml-language-server: $schema=https://aka.ms/winget-manifest.${type}.1.10.0.schema.json\n\nPackageIdentifier: ${id}\nPackageVersion: ${version}\n`;
  const tail = (type) => `ManifestType: ${type}\nManifestVersion: 1.10.0\n`;
  const installer = (cpu, go) => `- Architecture: ${cpu}\n  InstallerUrl: ${url(go)}\n  InstallerSha256: ${hash(go).toUpperCase()}\n`;
  return {
    [`${id}.yaml`]: `${head('version')}DefaultLocale: en-US\n${tail('version')}`,
    [`${id}.installer.yaml`]: `${head('installer')}InstallerType: zip
NestedInstallerType: portable
NestedInstallerFiles:
- RelativeFilePath: kryptcode.exe
  PortableCommandAlias: kryptcode
Commands:
- kryptcode
Installers:
${installer('x64', 'windows_amd64')}${installer('arm64', 'windows_arm64')}${tail('installer')}`,
    [`${id}.locale.en-US.yaml`]: `${head('defaultLocale')}PackageLocale: en-US
Publisher: KryptCode
PublisherUrl: ${HOME}
PublisherSupportUrl: ${REPO}/issues
Author: Sai Vineeth Arumalla
PackageName: KryptCode
PackageUrl: ${HOME}
License: Apache-2.0
LicenseUrl: ${REPO}/blob/${tag}/LICENSE
ShortDescription: ${SUMMARY}
Description: ${ABOUT}
Moniker: kryptcode
Tags:
- ai-agents
- cli
- mcp
- oauth
- proxy
- secrets
- security
ReleaseNotesUrl: ${REPO}/releases/tag/${tag}
Documentations:
- DocumentLabel: Quick start
  DocumentUrl: ${HOME}/docs/quickstart
${tail('defaultLocale')}`,
  };
}

// One small package per system holds the program; "kryptcode" depends on all
// of them as optional, so npm installs only the one that fits. No install
// scripts, which npm 12 blocks by default.
function npm(out) {
  const common = {
    version,
    license: 'Apache-2.0',
    author: 'Sai Vineeth Arumalla',
    homepage: HOME,
    repository: { type: 'git', url: `git+${REPO}.git` },
  };
  const work = mkdtempSync(join(tmpdir(), 'kryptcode-npm-'));
  try {
    for (const p of platforms) {
      const file = archive(p);
      const data = download(file);
      if (createHash('sha256').update(data).digest('hex') !== sum(p)) fail(`checksum mismatch for ${file}`);
      const name = `@kryptcode/${p.os}-${p.cpu}`;
      const dir = join(out, 'platforms', `${p.os}-${p.cpu}`);
      const exe = p.os === 'win32' ? 'kryptcode.exe' : 'kryptcode';
      writeFileSync(join(work, file), data);
      mkdirSync(join(dir, 'bin'), { recursive: true });
      const members = [exe, 'LICENSE', 'NOTICE'];
      if (p.os === 'win32') execFileSync('unzip', ['-qo', join(work, file), ...members, '-d', dir]);
      else execFileSync('tar', ['-xzf', join(work, file), '-C', dir, ...members]);
      cpSync(join(dir, exe), join(dir, 'bin', exe));
      rmSync(join(dir, exe));
      write(join(dir, 'package.json'), `${JSON.stringify({
        name, ...common,
        description: `The kryptcode program for ${p.os} ${p.cpu}. Install "kryptcode" instead of this package.`,
        os: [p.os], cpu: [p.cpu], files: ['bin', 'NOTICE'], preferUnplugged: true,
        publishConfig: { access: 'public' },
      }, null, 2)}\n`);
      write(join(dir, 'README.md'), `# ${name}\n\nThe [KryptCode](${HOME}) program for ${p.os} ${p.cpu}, from release ${tag}. Install the \`kryptcode\` package instead; it picks the right one.\n`);
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }

  // The main package is the TypeScript library plus the kryptcode command.
  const sdk = join(root, 'sdk/typescript');
  const manifest = JSON.parse(readFileSync(join(sdk, 'package.json'), 'utf8'));
  if (manifest.version !== version) fail(`sdk/typescript is ${manifest.version}, not ${version}; check out ${tag}`);
  execFileSync('npm', ['ci', '--no-audit', '--no-fund'], { cwd: sdk, stdio: ['ignore', 'ignore', 'inherit'] });
  execFileSync('npm', ['run', 'build'], { cwd: sdk, stdio: ['ignore', 'ignore', 'inherit'] });
  const main = join(out, 'kryptcode');
  mkdirSync(join(main, 'bin'), { recursive: true });
  cpSync(join(sdk, 'dist'), join(main, 'dist'), { recursive: true });
  cpSync(join(root, 'scripts/npm-bin.cjs'), join(main, 'bin/kryptcode.cjs'));
  cpSync(join(root, 'LICENSE'), join(main, 'LICENSE'));
  const { scripts, devDependencies, files, ...keep } = manifest;
  write(join(main, 'package.json'), `${JSON.stringify({
    ...keep,
    description: SUMMARY,
    bin: { kryptcode: 'bin/kryptcode.cjs' },
    files: [...files, 'bin'],
    optionalDependencies: Object.fromEntries(platforms.map((p) => [`@kryptcode/${p.os}-${p.cpu}`, version])),
  }, null, 2)}\n`);
  const library = readFileSync(join(sdk, 'README.md'), 'utf8')
    .replace(/^# .+\n/, '')
    .replace(/npm install https:\S+/, 'npm install kryptcode')
    .replace(/The library is not on npm yet[^\n]*\n\n/, '')
    .replaceAll('](../../', `](${REPO}/blob/${tag}/`);
  write(join(main, 'README.md'), `# KryptCode

${ABOUT}

\`\`\`sh
npm install -g kryptcode
kryptcode init
\`\`\`

Then follow the [quick start](${HOME}/docs/quickstart). The package holds the \`kryptcode\` command for macOS, Linux and Windows, and a TypeScript library.

# The TypeScript library
${library}`);
}

if (scoopFile) {
  write(scoopFile, scoop());
} else {
  const out = join(root, 'dist/packages');
  rmSync(out, { recursive: true, force: true });
  write(join(out, 'homebrew/Formula/kryptcode.rb'), homebrew());
  write(join(out, 'scoop/kryptcode.json'), scoop());
  for (const [name, text] of Object.entries(winget())) write(join(out, 'winget/manifests/k/KryptCode/KryptCode', version, name), text);
  npm(join(out, 'npm'));
}
