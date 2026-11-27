import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const packageJson = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));

function walk(directory) {
  const output = [];
  for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
    if (entry.name === '.git' || entry.name === 'node_modules' || entry.name === '.DS_Store') continue;
    const full = path.join(directory, entry.name);
    if (entry.isDirectory()) output.push(...walk(full));
    else if (entry.isFile()) output.push(full);
  }
  return output;
}

const files = walk(root).sort();
const emDash = String.fromCodePoint(0x2014);
const enDash = String.fromCodePoint(0x2013);
const homePrefix = '/' + 'Users' + '/';

test('repository contains files to scan', () => {
  assert.ok(files.length >= 25, String(files.length));
});

for (const file of files) {
  const relative = path.relative(root, file).replaceAll(path.sep, '/');
  test('hygiene scan ' + relative, () => {
    const text = fs.readFileSync(file, 'utf8');
    assert.equal(text.includes(emDash), false, 'em dash found');
    assert.equal(text.includes(enDash), false, 'en dash found');
    assert.equal(text.includes(homePrefix), false, 'local absolute home path found');
    assert.equal(text.includes('@' + 'gmail' + '.com'), false, 'personal mailbox pattern found');
    assert.equal(text.includes('pro' + 'roblox'), false, 'personal mailbox fragment found');
    assert.equal(text.includes('50' + '19 '), false, 'street address fragment found');
  });
}

test('package has zero runtime dependencies', () => {
  assert.deepEqual(packageJson.dependencies, {});
});

test('package has zero development dependencies', () => {
  assert.deepEqual(packageJson.devDependencies, {});
});

test('package is unscoped and correctly named', () => {
  assert.equal(packageJson.name, 'mimecage');
  assert.equal(packageJson.name.startsWith('@'), false);
});

test('package requires Node 18 or newer', () => {
  assert.equal(packageJson.engines.node, '>=18.0.0');
});

test('package is dual module with declarations', () => {
  assert.equal(packageJson.type, 'module');
  assert.equal(packageJson.main, './cjs/index.cjs');
  assert.equal(packageJson.module, './src/index.mjs');
  assert.equal(packageJson.types, './types/index.d.ts');
  assert.equal(packageJson.exports['.'].import, './src/index.mjs');
  assert.equal(packageJson.exports['.'].require, './cjs/index.cjs');
  assert.equal(packageJson.exports['.'].types, './types/index.d.ts');
});

test('package exposes cli binary', () => {
  assert.equal(packageJson.bin.mimecage, 'bin/mimecage.mjs');
  const mode = fs.statSync(path.join(root, 'bin', 'mimecage.mjs')).mode;
  if (process.platform !== 'win32') assert.notEqual(mode & 0o111, 0);
});

test('package marks itself side effect free', () => {
  assert.equal(packageJson.sideEffects, false);
});

test('packaged file list contains runtime artifacts and docs', () => {
  for (const entry of ['bin', 'src', 'cjs', 'types', 'examples', 'README.md', 'SECURITY.md', 'CONTRIBUTING.md', 'CHANGELOG.md', 'LICENSE']) {
    assert.ok(packageJson.files.includes(entry), entry);
  }
});

test('npm lifecycle scripts match packaging contract', () => {
  assert.equal(packageJson.scripts.test, 'node scripts/run-tests.mjs');
  assert.equal(packageJson.scripts['check:cjs'], 'node scripts/build-cjs.mjs --check');
  assert.equal(packageJson.scripts['check:types'], 'node scripts/check-types.mjs');
  assert.equal(packageJson.scripts.smoke, 'node scripts/cli-smoke.mjs');
  assert.equal(packageJson.scripts.prepack, 'node scripts/build-cjs.mjs --check');
});

for (const doc of ['README.md', 'SECURITY.md', 'CONTRIBUTING.md', 'CODE_OF_CONDUCT.md', 'CHANGELOG.md', 'LICENSE']) {
  test('required repository document exists ' + doc, () => {
    assert.equal(fs.statSync(path.join(root, doc)).isFile(), true);
  });
}

test('README documents all major commands and defenses', () => {
  const readme = fs.readFileSync(path.join(root, 'README.md'), 'utf8');
  for (const text of ['auditUpload', 'sniffBytes', 'buildContentDisposition', 'auditContentDisposition', 'UTF-7', 'GIFAR', 'nosniff', 'maxFindings']) {
    assert.ok(readme.includes(text), text);
  }
});

test('CI matrix covers two operating systems and four Node versions', () => {
  const ci = fs.readFileSync(path.join(root, '.github', 'workflows', 'ci.yml'), 'utf8');
  assert.ok(ci.includes('os: [ubuntu-24.04, windows-latest]'));
  assert.ok(ci.includes('node: [18, 20, 22, 24]'));
  assert.ok(ci.includes('npm test'));
  assert.ok(ci.includes('npm pack --dry-run'));
});

test('source does not import runtime dependencies', () => {
  const sourceFiles = fs.readdirSync(path.join(root, 'src')).filter((name) => name.endsWith('.mjs'));
  for (const name of sourceFiles) {
    const text = fs.readFileSync(path.join(root, 'src', name), 'utf8');
    assert.equal(/^import[^\n]*from\s+['"](?!\.\/)/um.test(text), false, name + ' imports a nonlocal module');
  }
});

test('cli stdin handling does not trim input', () => {
  const text = fs.readFileSync(path.join(root, 'bin', 'mimecage.mjs'), 'utf8');
  assert.equal(text.includes('.trim('), false);
});

test('typescript declaration avoids unsafe type escape hatches', () => {
  const text = fs.readFileSync(path.join(root, 'types', 'index.d.ts'), 'utf8');
  assert.equal(/\bany\b/u.test(text), false);
});

test('generated cjs is present and marked generated', () => {
  const text = fs.readFileSync(path.join(root, 'cjs', 'index.cjs'), 'utf8');
  assert.ok(text.includes('Generated by scripts/build-cjs.mjs'));
});

test('repository has no accidental lockfile or install tree', () => {
  assert.equal(fs.existsSync(path.join(root, 'node_modules')), false);
  assert.equal(fs.existsSync(path.join(root, 'package-lock.json')), false);
});
