import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { FIXTURES, ascii, concatBytes } from './helpers.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const cli = path.join(root, 'bin', 'mimecage.mjs');
const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'mimecage-cli-test-'));
fs.writeFileSync(path.join(scratch, 'pixel.png'), FIXTURES.png);
fs.writeFileSync(path.join(scratch, 'evil.html'), FIXTURES.html);
fs.writeFileSync(path.join(scratch, 'notes.txt'), FIXTURES.text);
fs.writeFileSync(path.join(scratch, 'polyglot.png'), concatBytes(FIXTURES.png, ascii('<script>alert(1)</script>')));

after(() => {
  fs.rmSync(scratch, { recursive: true, force: true });
});

function run(args, input = '') {
  return spawnSync(process.execPath, [cli, ...args], {
    cwd: root,
    input,
    encoding: 'utf8',
    timeout: 10000
  });
}

function runBytes(args, input) {
  return spawnSync(process.execPath, [cli, ...args], {
    cwd: root,
    input: Buffer.from(input),
    encoding: 'utf8',
    timeout: 10000
  });
}

test('version command exits zero', () => {
  const result = run(['--version']);
  assert.equal(result.status, 0);
  assert.match(result.stdout, /^mimecage 1\.0\.0\n$/u);
});

test('short version command exits zero', () => {
  assert.equal(run(['-v']).status, 0);
});

test('help command exits zero and lists all commands', () => {
  const result = run(['--help']);
  assert.equal(result.status, 0);
  for (const command of ['sniff', 'audit-upload', 'audit-content-type', 'audit-disposition', 'safe-disposition']) {
    assert.ok(result.stdout.includes(command), command);
  }
});

test('missing command exits two', () => {
  const result = run([]);
  assert.equal(result.status, 2);
  assert.ok(result.stderr.includes('missing command'));
});

test('unknown command exits two', () => {
  const result = run(['wat']);
  assert.equal(result.status, 2);
  assert.ok(result.stderr.includes('unknown command'));
});

test('unknown option exits two', () => {
  const result = run(['sniff', '--wat']);
  assert.equal(result.status, 2);
  assert.ok(result.stderr.includes('unknown option'));
});

test('missing option value exits two', () => {
  assert.equal(run(['audit-upload', '--content-type']).status, 2);
});

test('sniff file detects png and exits zero', () => {
  const result = run(['sniff', path.join(scratch, 'pixel.png')]);
  assert.equal(result.status, 0);
  assert.ok(result.stdout.includes('type png'));
  assert.ok(result.stdout.includes('mime image/png'));
});

test('sniff stdin detects png and exits zero', () => {
  const result = runBytes(['sniff'], FIXTURES.png);
  assert.equal(result.status, 0);
  assert.ok(result.stdout.includes('type png'));
});

test('sniff dash reads stdin', () => {
  const result = runBytes(['sniff', '-'], FIXTURES.jpeg);
  assert.equal(result.status, 0);
  assert.ok(result.stdout.includes('type jpeg'));
});

test('sniff json output is parseable', () => {
  const result = runBytes(['sniff', '--json'], FIXTURES.pdf);
  assert.equal(result.status, 0);
  const output = JSON.parse(result.stdout);
  assert.equal(output.type, 'pdf');
  assert.equal(output.mime, 'application/pdf');
});

test('sniff unknown bytes exits one', () => {
  const result = runBytes(['sniff'], new Uint8Array([0, 1, 2, 3]));
  assert.equal(result.status, 1);
});

test('sniff plain text exits zero', () => {
  const result = run(['sniff', path.join(scratch, 'notes.txt')]);
  assert.equal(result.status, 0);
  assert.ok(result.stdout.includes('type text'));
});

test('sniff reports polyglot detection', () => {
  const result = run(['sniff', path.join(scratch, 'polyglot.png')]);
  assert.equal(result.status, 0);
  assert.ok(result.stdout.includes('polyglot detected'));
});

test('sniff json reports embedded polyglot type', () => {
  const result = run(['sniff', path.join(scratch, 'polyglot.png'), '--json']);
  const output = JSON.parse(result.stdout);
  assert.equal(output.polyglot.detected, true);
  assert.equal(output.polyglot.findings[0].type, 'html-script');
});

test('sniff missing file exits two', () => {
  assert.equal(run(['sniff', path.join(scratch, 'missing.bin')]).status, 2);
});

test('audit upload valid png exits zero', () => {
  const result = run(['audit-upload', path.join(scratch, 'pixel.png'), '--content-type', 'image/png']);
  assert.equal(result.status, 0, result.stderr + result.stdout);
  assert.ok(result.stdout.startsWith('allow\n'));
});

test('audit upload valid png json exits zero', () => {
  const result = run(['audit-upload', path.join(scratch, 'pixel.png'), '--content-type', 'image/png', '--json']);
  assert.equal(result.status, 0);
  assert.equal(JSON.parse(result.stdout).ok, true);
});

test('audit upload mismatched html exits one', () => {
  const result = run(['audit-upload', path.join(scratch, 'evil.html'), '--content-type', 'image/png', '--filename', 'fake.png', '--json']);
  assert.equal(result.status, 1);
  const output = JSON.parse(result.stdout);
  assert.equal(output.ok, false);
  assert.ok(output.findings.some((item) => item.code === 'MIMECAGE_MIME_MISMATCH'));
});

test('audit upload missing content type exits one', () => {
  const result = run(['audit-upload', path.join(scratch, 'pixel.png')]);
  assert.equal(result.status, 1);
  assert.ok(result.stdout.includes('MIMECAGE_CONTENT_TYPE_MISSING'));
});

test('audit upload double extension exits one', () => {
  const result = run(['audit-upload', path.join(scratch, 'pixel.png'), '--content-type', 'image/png', '--filename', 'invoice.pdf.exe']);
  assert.equal(result.status, 1);
  assert.ok(result.stdout.includes('MIMECAGE_DOUBLE_EXTENSION'));
});

test('audit upload policy avatar accepts png', () => {
  const result = run(['audit-upload', path.join(scratch, 'pixel.png'), '--content-type', 'image/png', '--policy', 'avatar']);
  assert.equal(result.status, 0);
});

test('audit upload policy document rejects png', () => {
  const result = run(['audit-upload', path.join(scratch, 'pixel.png'), '--content-type', 'image/png', '--policy', 'document']);
  assert.equal(result.status, 1);
});

test('audit upload unknown policy exits two', () => {
  const result = run(['audit-upload', path.join(scratch, 'pixel.png'), '--content-type', 'image/png', '--policy', 'missing']);
  assert.equal(result.status, 2);
});

test('audit upload stdin works with explicit filename', () => {
  const result = runBytes(['audit-upload', '--content-type', 'image/png', '--filename', 'x.png'], FIXTURES.png);
  assert.equal(result.status, 0);
});

test('audit content type valid exits zero', () => {
  const result = run(['audit-content-type', 'image/png']);
  assert.equal(result.status, 0);
  assert.ok(result.stdout.startsWith('allow\n'));
});

test('audit content type active html exits one', () => {
  const result = run(['audit-content-type', 'text/html']);
  assert.equal(result.status, 1);
  assert.ok(result.stdout.includes('MIMECAGE_ACTIVE_TYPE'));
});

test('audit content type duplicate parameter exits one', () => {
  const result = run(['audit-content-type', 'text/plain; charset=utf-8; charset=utf-7']);
  assert.equal(result.status, 1);
});

test('audit content type utf7 exits one', () => {
  const result = run(['audit-content-type', 'text/plain; charset=utf-7']);
  assert.equal(result.status, 1);
  assert.ok(result.stdout.includes('MIMECAGE_CONTENT_TYPE_CHARSET_DANGEROUS'));
});

test('audit content type json is parseable', () => {
  const result = run(['audit-content-type', 'image/png', '--json']);
  assert.equal(result.status, 0);
  assert.equal(JSON.parse(result.stdout).normalized, 'image/png');
});

test('audit content type stdin does not trim hostile trailing newline', () => {
  const result = run(['audit-content-type'], 'image/png\n');
  assert.equal(result.status, 1);
});

test('audit content type stdin does not trim hostile leading space', () => {
  const result = run(['audit-content-type'], ' image/png');
  assert.equal(result.status, 1);
});

test('audit content type stdin accepts exact value', () => {
  const result = run(['audit-content-type'], 'image/png');
  assert.equal(result.status, 0);
});

test('audit disposition safe attachment exits zero', () => {
  const result = run(['audit-disposition', 'attachment; filename="report.pdf"']);
  assert.equal(result.status, 0);
});

test('audit disposition inline exits one', () => {
  const result = run(['audit-disposition', 'inline; filename="report.pdf"']);
  assert.equal(result.status, 1);
  assert.ok(result.stdout.includes('MIMECAGE_DISPOSITION_ATTACHMENT_REQUIRED'));
});

test('audit disposition crlf exits one', () => {
  const result = run(['audit-disposition'], 'attachment; filename="a.txt"\r\nX-Evil: yes');
  assert.equal(result.status, 1);
  assert.ok(result.stdout.includes('MIMECAGE_DISPOSITION_INJECTION'));
});

test('audit disposition divergence exits one', () => {
  const result = run(['audit-disposition', "attachment; filename=\"safe.txt\"; filename*=UTF-8''evil.html"]);
  assert.equal(result.status, 1);
  assert.ok(result.stdout.includes('MIMECAGE_DISPOSITION_FILENAME_DIVERGENCE'));
});

test('audit disposition json is parseable', () => {
  const result = run(['audit-disposition', 'attachment; filename="report.pdf"', '--json']);
  assert.equal(result.status, 0);
  assert.equal(JSON.parse(result.stdout).disposition.filename, 'report.pdf');
});

test('safe disposition simple filename is exact', () => {
  const result = run(['safe-disposition', '--filename', 'report.pdf']);
  assert.equal(result.status, 0);
  assert.equal(result.stdout, 'attachment; filename="report.pdf"; filename*=UTF-8\'\'report.pdf\n');
});

test('safe disposition positional filename works', () => {
  const result = run(['safe-disposition', 'report.pdf']);
  assert.equal(result.status, 0);
});

test('safe disposition requires a filename', () => {
  assert.equal(run(['safe-disposition']).status, 2);
});

test('safe disposition unicode output remains ascii', () => {
  const result = run(['safe-disposition', '--filename', '漢字-😀.txt']);
  assert.equal(result.status, 0);
  assert.equal(/[\u0080-\uffff]/u.test(result.stdout), false);
});

test('safe disposition removes rtlo control', () => {
  const result = run(['safe-disposition', '--filename', 'evil\u202eexe.jpg']);
  assert.equal(result.status, 0);
  assert.equal(result.stdout.includes('\u202e'), false);
});

test('safe disposition removes path separators and traversal', () => {
  const result = run(['safe-disposition', '--filename', '../../evil.exe']);
  assert.equal(result.status, 0);
  assert.equal(result.stdout.includes('..'), false);
  assert.equal(result.stdout.includes('/'), false);
});

test('safe disposition json is parseable', () => {
  const result = run(['safe-disposition', '--filename', 'report.pdf', '--json']);
  assert.equal(result.status, 0);
  assert.equal(JSON.parse(result.stdout).contentDisposition.startsWith('attachment; '), true);
});

test('json output neutralizes rtlo in echoed filename evidence', () => {
  const evil = 'evil\u202eexe.png';
  const result = run(['audit-upload', path.join(scratch, 'pixel.png'), '--content-type', 'image/png', '--filename', evil, '--json']);
  assert.equal(result.status, 1);
  assert.equal(result.stdout.includes('\u202e'), false);
  assert.ok(result.stdout.includes('\\u202e'));
});

test('json output neutralizes ansi escape in echoed filename evidence', () => {
  const evil = 'evil\u001b[31m.png';
  const result = run(['audit-upload', path.join(scratch, 'pixel.png'), '--content-type', 'image/png', '--filename', evil, '--json']);
  assert.equal(result.status, 1);
  assert.equal(result.stdout.includes('\u001b'), false);
  assert.ok(result.stdout.includes('\\x1b'));
});

test('human error output neutralizes control option text', () => {
  const result = run(['sniff', '--bad\u001boption']);
  assert.equal(result.status, 2);
  assert.equal(result.stderr.includes('\u001b'), false);
  assert.ok(result.stderr.includes('\\x1b'));
});

test('cli rejects invalid utf8 stdin text', () => {
  const result = runBytes(['audit-content-type'], new Uint8Array([0xff, 0xff]));
  assert.equal(result.status, 2);
});

test('audit commands never exit two for hostile but parseable input', () => {
  const result = run(['audit-content-type', 'text/html']);
  assert.equal(result.status, 1);
});

test('sniff does not treat a trailing newline as part of a text value', () => {
  const result = runBytes(['sniff'], ascii('hello\n'));
  assert.equal(result.status, 0);
  assert.ok(result.stdout.includes('type text'));
});

test('audit disposition honors content type option for inline active analysis', () => {
  const result = run(['audit-disposition', 'inline; filename="x.txt"', '--content-type', 'text/html']);
  assert.equal(result.status, 1);
  assert.ok(result.stdout.includes('MIMECAGE_DISPOSITION_INLINE_ACTIVE'));
});
