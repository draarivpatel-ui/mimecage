import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const cli = path.join(root, 'bin', 'mimecage.mjs');
const png = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

function run(args, input = '') {
  return spawnSync(process.execPath, [cli, ...args], { cwd: root, input, encoding: 'utf8', timeout: 10000 });
}

assert.equal(run(['--version']).stdout, 'mimecage 1.0.0\n');
assert.equal(run(['audit-content-type', 'image/png']).status, 0);
assert.equal(run(['audit-content-type', '-'], 'image/png').status, 0);
assert.equal(run(['audit-content-type', 'text/html']).status, 1);
assert.equal(run(['audit-disposition', 'attachment; filename="report.pdf"']).status, 0);
assert.equal(run(['audit-disposition', 'inline; filename="report.pdf"']).status, 1);
assert.equal(run(['sniff'], png).status, 0);
assert.equal(run(['audit-upload', '--content-type', 'image/png', '--filename', 'x.png'], png).status, 0);
assert.equal(run(['safe-disposition', '--filename', 'report.pdf']).stdout, 'attachment; filename="report.pdf"; filename*=UTF-8\'\'report.pdf\n');
assert.equal(JSON.parse(run(['sniff', '--json'], png).stdout).type, 'png');
process.stdout.write('mimecage CLI smoke passed\n');
