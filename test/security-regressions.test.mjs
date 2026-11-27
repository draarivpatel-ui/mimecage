import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CODE,
  MimeCageError,
  auditContentDisposition,
  auditContentType,
  auditUpload,
  buildContentDisposition,
  createMimePolicy,
  inspectFilename,
  parseContentType,
  sanitizeFilename,
  sniffBytes
} from '../src/index.mjs';
import { ascii, concatBytes, utf8 } from './helpers.mjs';

function utf16(text, endian) {
  const raw = Buffer.from(text, 'utf16le');
  const output = new Uint8Array(raw.length + 2);
  if (endian === 'le') {
    output.set([0xff, 0xfe], 0);
    output.set(raw, 2);
  } else {
    output.set([0xfe, 0xff], 0);
    for (let index = 0; index < raw.length; index += 2) {
      output[2 + index] = raw[index + 1];
      output[3 + index] = raw[index];
    }
  }
  return output;
}

function utf16NoBom(text, endian) {
  return utf16(text, endian).subarray(2);
}

function zipWith(marker) {
  return concatBytes([0x50, 0x4b, 0x03, 0x04], new Uint8Array(16), marker);
}

function findingCodes(result) {
  return result.findings.map((item) => item.code);
}

test('regression: wildcard media types are invalid in real Content-Type values', () => {
  for (const value of ['*/*', 'image/*', 'TEXT/*']) {
    assert.throws(() => parseContentType(value), (error) => error instanceof MimeCageError && error.code === CODE.CONTENT_TYPE_INVALID);
  }
});

test('regression: wildcard policy patterns match exact media types', () => {
  const policy = createMimePolicy({ denyTypes: ['image/*'], blockActiveContent: false, blockExecutables: false });
  assert.equal(auditContentType('image/png', policy).ok, false);
  assert.equal(auditContentType('text/plain', policy).ok, true);
});

test('regression: multipart, message, and RDF carriers are active content', () => {
  for (const value of ['multipart/mixed; boundary=x', 'message/rfc822', 'application/rdf+xml']) {
    assert.equal(auditContentType(value, 'download').ok, false, value);
  }
});

test('regression: unsafe declared MIME types are blocked without an explicit deny list', () => {
  const policy = createMimePolicy({ denyTypes: [], blockExecutables: true, blockActiveContent: true });
  assert.equal(auditContentType('application/x-msdownload', policy).ok, false);
  assert.equal(auditContentType('text/html', policy).ok, false);
  assert.equal(auditContentType('image/png', policy).ok, true);
});

test('regression: prototype-like parameter names remain own object properties', () => {
  const parsed = parseContentType('text/plain; toString=x; constructor=y');
  assert.equal(Object.prototype.hasOwnProperty.call(parsed.parameters, 'tostring'), true);
  assert.equal(Object.prototype.hasOwnProperty.call(parsed.parameters, 'constructor'), true);
  assert.equal(parsed.parameters.tostring, 'x');
});

test('regression: percent-encoded traversal and control filenames are detected', () => {
  const cases = [
    '%2e%2e%2fsecret.png',
    '%2E%2E%2Fsecret.png',
    '%2e%2e%5cevil.exe',
    'c%3a%5cevil.exe',
    '%5c%5cserver%5cshare.png',
    'payload%00.exe',
    '%252e%252e%252fsecret.png'
  ];
  for (const name of cases) {
    const codes = inspectFilename(name).findings.map((item) => item.code);
    assert.equal(codes.some((code) => code === CODE.FILENAME_PATH || code === CODE.PATH_TRAVERSAL || code === CODE.FILENAME_CONTROL), true, name);
  }
});

test('regression: sanitizer removes percent-encoded traversal and dangerous double extensions', () => {
  const traversal = sanitizeFilename('%2e%2e%2fsecret.png');
  assert.equal(inspectFilename(traversal.unicode).findings.length, 0);
  const double = sanitizeFilename('photo.jpg.html');
  assert.equal(double.unicode, 'photo_jpg.html');
  assert.equal(findingCodes(inspectFilename(double.unicode)).includes(CODE.DOUBLE_EXTENSION), false);
});

test('regression: generated Content-Disposition values pass the strict audit', () => {
  for (const name of ['photo.jpg.html', 'archive.tar.exe', '%2e%2e%2fsecret.png']) {
    const header = buildContentDisposition(name, { type: 'attachment' });
    assert.equal(auditContentDisposition(header).ok, true, header);
  }
});

test('regression: filename and filename* divergence is semantic, not only extensional', () => {
  const header = "attachment; filename=\"report.pdf\"; filename*=UTF-8''evil.pdf";
  assert.equal(findingCodes(auditContentDisposition(header)).includes(CODE.DISPOSITION_FILENAME_DIVERGENCE), true);
});

test('regression: inline PDF is treated as active download content', () => {
  const result = auditContentDisposition('inline; filename="report.pdf"', 'download', { contentType: 'application/pdf' });
  assert.equal(result.ok, false);
  assert.equal(findingCodes(result).includes(CODE.DISPOSITION_INLINE_ACTIVE), true);
});

test('regression: UTF-16 HTML, SVG, and script markup are not misclassified as text', () => {
  assert.equal(sniffBytes(utf16('<html><body>x</body></html>', 'le')).type, 'html');
  assert.equal(sniffBytes(utf16('<svg xmlns="http://www.w3.org/2000/svg"></svg>', 'be')).type, 'svg');
  assert.equal(sniffBytes(utf16('<script>alert(1)</script>', 'le')).type, 'html');
});

test('regression: comments and whitespace before markup do not hide HTML or SVG', () => {
  assert.equal(sniffBytes(utf8('<!-- x --><html><body>x</body></html>')).type, 'html');
  assert.equal(sniffBytes(utf8('\n <!-- x --> <svg xmlns="http://www.w3.org/2000/svg"></svg>')).type, 'svg');
});

test('regression: JSP, batch, and PowerShell script starts are recognized', () => {
  assert.equal(sniffBytes(utf8('<%@ page language="java" %>')).type, 'jsp');
  assert.equal(sniffBytes(utf8('<%= request.getParameter("x") %>')).type, 'jsp');
  assert.equal(sniffBytes(utf8('@echo off\r\necho hi')).type, 'batch');
  assert.equal(sniffBytes(utf8('ECHO OFF')).type, 'batch');
  assert.equal(sniffBytes(utf8('powershell -Command Get-Process')).type, 'powershell');
  assert.equal(sniffBytes(utf8('pwsh -NoProfile')).type, 'powershell');
  assert.equal(sniffBytes(utf8('Invoke-Expression x')).type, 'powershell');
});

test('regression: Mach-O fat and byte-swapped magic are disambiguated from Java classes', () => {
  assert.equal(sniffBytes(new Uint8Array([0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2])).type, 'macho');
  assert.equal(sniffBytes(new Uint8Array([0xca, 0xfe, 0xba, 0xbf, 0, 0, 0, 0])).type, 'macho');
  assert.equal(sniffBytes(new Uint8Array([0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 0x3d])).type, 'java-class');
});

test('regression: RIFF AVI and ISO BMFF brand disambiguation are recognized', () => {
  assert.equal(sniffBytes(concatBytes('RIFF', [4, 0, 0, 0], 'AVI ')).type, 'avi');
  assert.equal(sniffBytes(concatBytes([0, 0, 0, 0x18], 'ftypqt  ')).type, 'mov');
  assert.equal(sniffBytes(concatBytes([0, 0, 0, 0], 'ftypisom')).type, 'unknown');
});

test('regression: ODT and EPUB ZIP containers are disambiguated', () => {
  assert.equal(sniffBytes(zipWith('application/vnd.oasis.opendocument.text')).type, 'odt');
  assert.equal(sniffBytes(zipWith('META-INF/container.xml application/epub+zip')).type, 'epub');
});

test('regression: PDF JavaScript names are surfaced as polyglot findings', () => {
  for (const name of ['/JavaScript', '/JS']) {
    const result = sniffBytes(utf8('%PDF-1.7\n1 0 obj << ' + name + ' (x) >>'));
    assert.equal(result.polyglot.findings.some((item) => item.type === 'pdf-javascript'), true, name);
  }
});

test('regression: UTF-16 embedded markup in image carriers is detected', () => {
  const png = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const jpeg = new Uint8Array([0xff, 0xd8, 0xff, 0xe0]);
  const le = sniffBytes(concatBytes(png, new Uint8Array(32), utf16NoBom('<script>alert(1)</script>', 'le')));
  const be = sniffBytes(concatBytes(jpeg, new Uint8Array(32), utf16NoBom('<svg xmlns="http://www.w3.org/2000/svg"></svg>', 'be')));
  assert.equal(le.polyglot.detected, true);
  assert.equal(be.polyglot.detected, true);
});

test('regression: middle-of-file active payloads are scanned by default', () => {
  const bytes = new Uint8Array(512 * 1024);
  bytes.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0);
  bytes.set(ascii('<script>alert(1)</script>'), 256 * 1024);
  const result = sniffBytes(bytes);
  assert.equal(result.polyglot.detected, true);
  assert.equal(result.polyglot.findings.some((item) => item.type === 'html-script'), true);
});

test('regression: declared image/jpg aliases sniffed JPEG bytes', () => {
  const bytes = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0, 0x10, 0x4a, 0x46, 0x49, 0x46]);
  const result = auditUpload({ contentType: 'image/jpg', filename: 'photo.jpg', bytes }, 'download');
  assert.equal(findingCodes(result).includes(CODE.MIME_MISMATCH), false);
});
