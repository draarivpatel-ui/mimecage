import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import * as esm from '../src/index.mjs';
import { FIXTURES } from './helpers.mjs';

const require = createRequire(import.meta.url);
const cjs = require('../cjs/index.cjs');

const publicNames = [
  'ACTIVE_EXTENSIONS',
  'ACTIVE_MIME_TYPES',
  'CODE',
  'DANGEROUS_CHARSETS',
  'EXECUTABLE_EXTENSIONS',
  'EXECUTABLE_MIME_TYPES',
  'MAGIC_SIGNATURES',
  'MIMECAGE_DEFAULT_POLICY',
  'MIMECAGE_ERROR_CODES',
  'MIMECAGE_SEVERITY',
  'MIMECAGE_VERSION',
  'MIME_POLICIES',
  'MimeCageError',
  'auditContentDisposition',
  'auditContentType',
  'auditUpload',
  'buildContentDisposition',
  'createMimePolicy',
  'decodeRFC5987Value',
  'encodeRFC5987Value',
  'extensionChain',
  'formatContentType',
  'getPolicy',
  'inspectFilename',
  'isSafeUpload',
  'neutralizeTerminal',
  'parseContentDisposition',
  'parseContentType',
  'sanitizeFilename',
  'sniffBytes'
];

test('esm exposes every public name', () => {
  for (const name of publicNames) assert.notEqual(esm[name], undefined, name);
});

test('cjs exposes every public name', () => {
  for (const name of publicNames) assert.notEqual(cjs[name], undefined, name);
});

test('esm default export exposes the same api', () => {
  for (const name of publicNames) assert.notEqual(esm.default[name], undefined, name);
});

test('cjs default compatibility object exposes the same api', () => {
  for (const name of publicNames) assert.notEqual(cjs.default[name], undefined, name);
});

for (const name of publicNames) {
  test('export type parity ' + name, () => {
    assert.equal(typeof cjs[name], typeof esm[name], name);
  });
}

const behaviorCases = [
  ['parse content type', (api) => api.parseContentType('image/png; charset=utf-8').mediaType, 'image/png'],
  ['format content type', (api) => api.formatContentType(api.parseContentType('image/png; charset=utf-8')), 'image/png; charset=utf-8'],
  ['sniff png', (api) => api.sniffBytes(FIXTURES.png).type, 'png'],
  ['sniff zip subtype', (api) => api.sniffBytes(FIXTURES.docx).type, 'docx'],
  ['safe upload', (api) => api.isSafeUpload({ bytes: FIXTURES.png, contentType: 'image/png', filename: 'x.png' }, 'avatar'), true],
  ['unsafe upload', (api) => api.isSafeUpload({ bytes: FIXTURES.html, contentType: 'image/png', filename: 'x.png' }, 'avatar'), false],
  ['content type audit', (api) => api.auditContentType('image/png', 'strict').ok, true],
  ['content type denial', (api) => api.auditContentType('text/html', 'strict').ok, false],
  ['extension chain', (api) => api.extensionChain('a.tar.gz').join(','), 'tar,gz'],
  ['sanitize filename', (api) => api.sanitizeFilename('../../evil.exe').unicode, '_evil.exe'],
  ['terminal neutralize', (api) => api.neutralizeTerminal('x\ny'), 'x\\ny'],
  ['rfc encode', (api) => api.encodeRFC5987Value('a b.txt'), 'a%20b.txt'],
  ['rfc decode', (api) => api.decodeRFC5987Value("UTF-8''a%20b.txt").value, 'a b.txt'],
  ['build disposition', (api) => api.buildContentDisposition('report.pdf'), 'attachment; filename="report.pdf"; filename*=UTF-8\'\'report.pdf'],
  ['parse disposition', (api) => api.parseContentDisposition('attachment; filename="report.pdf"').filename, 'report.pdf'],
  ['audit disposition', (api) => api.auditContentDisposition('attachment; filename="report.pdf"').ok, true],
  ['policy name', (api) => api.getPolicy('download').name, 'download'],
  ['custom policy', (api) => api.createMimePolicy('strict', { maxBytes: 99 }).maxBytes, 99]
];

for (const [name, fn, expected] of behaviorCases) {
  test('behavior parity ' + name, () => {
    assert.deepEqual(fn(esm), expected);
    assert.deepEqual(fn(cjs), expected);
  });
}

test('error identity and fields are consistent across builds', () => {
  for (const api of [esm, cjs]) {
    try {
      api.parseContentType('text/html; charset=utf-7');
      assert.fail('expected parse failure');
    } catch (error) {
      assert.equal(error instanceof api.MimeCageError, true);
      assert.equal(error.code, api.CODE.CONTENT_TYPE_CHARSET_DANGEROUS);
    }
  }
});

test('constants parity', () => {
  assert.equal(esm.MIMECAGE_VERSION, cjs.MIMECAGE_VERSION);
  assert.deepEqual(Object.keys(esm.CODE).sort(), Object.keys(cjs.CODE).sort());
  assert.equal(esm.MAGIC_SIGNATURES.length, cjs.MAGIC_SIGNATURES.length);
});

test('reports are frozen in both builds', () => {
  assert.equal(Object.isFrozen(esm.auditContentType('image/png', 'strict')), true);
  assert.equal(Object.isFrozen(cjs.auditContentType('image/png', 'strict')), true);
});

test('cjs generated marker is present only in cjs object', () => {
  assert.equal(cjs.default, cjs);
  assert.notEqual(esm.default, esm);
});
