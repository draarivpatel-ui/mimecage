import test from 'node:test';
import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';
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
import { FIXTURES, ascii, concatBytes, utf8 } from './helpers.mjs';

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

test('regression: img and event-handler fragments are primary markup', () => {
  const cases = [
    '<img src=x onerror=alert(1)>',
    '<img onerror>',
    '<video src=x>',
    '<form action="https://example.invalid"><input name=x></form>',
    '<x-search onmouseover=alert(1)>x</x-search>',
    '<!-- x --> <IMG SRC=x ONERROR=alert(1)>'
  ];
  for (const input of cases) {
    assert.equal(sniffBytes(utf8(input)).type, 'html', input);
  }
});

test('regression: UTF-16 img fragments are primary markup', () => {
  assert.equal(sniffBytes(utf16('<img src=x onerror=alert(1)>', 'le')).type, 'html');
  assert.equal(sniffBytes(utf16('<img src=x onerror=alert(1)>', 'be')).type, 'html');
});

test('regression: unknown angle-bracket text without an event handler remains text', () => {
  assert.equal(sniffBytes(utf8('compare <image and <3 in prose')).type, 'text');
});

test('regression: PNG plus img onerror is a polyglot and avatar rejects it', () => {
  const bytes = concatBytes(
    new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    ascii('A'.repeat(32)),
    ascii('<img src=x onerror=alert(1)>')
  );
  const sniff = sniffBytes(bytes);
  assert.equal(sniff.type, 'png');
  assert.equal(sniff.polyglot.detected, true);
  assert.equal(sniff.polyglot.findings.some((item) => item.type === 'html-tag'), true, JSON.stringify(sniff.polyglot.findings));

  const report = auditUpload({ bytes, contentType: 'image/png', filename: 'avatar.png' }, 'avatar');
  assert.equal(report.ok, false);
  assert.equal(report.findings.some((item) => item.code === CODE.POLYGLOT), true);
});

test('regression: UTF-16 img fragments inside image carriers are polyglots', () => {
  for (const endian of ['le', 'be']) {
    const bytes = concatBytes(FIXTURES.png, new Uint8Array(32), utf16NoBom('<img src=x onerror=alert(1)>', endian));
    const result = sniffBytes(bytes);
    assert.equal(result.polyglot.detected, true, endian);
    assert.equal(result.polyglot.findings.some((item) => item.type === 'html-tag'), true, endian);
  }
});

test('regression round2: quoted attribute delimiters do not truncate custom tag scanning', () => {
  const input = '<x-foo title=">" onerror=alert(1)>x</x-foo>';
  assert.equal(sniffBytes(utf8(input)).type, 'html');

  const bytes = concatBytes(FIXTURES.png, new Uint8Array(32), ascii(input));
  const sniff = sniffBytes(bytes);
  assert.equal(sniff.polyglot.detected, true);
  assert.equal(sniff.polyglot.findings.some((item) => item.type === 'html-tag'), true, JSON.stringify(sniff.polyglot.findings));
});

test('regression round2: UTF-16 non-ASCII units do not end custom tag scanning', () => {
  const input = '<x-foo data-note="caf\u00e9" onerror=alert(1)>x</x-foo>';
  for (const endian of ['le', 'be']) {
    assert.equal(sniffBytes(utf16(input, endian)).type, 'html', endian);
    const bytes = concatBytes(FIXTURES.png, new Uint8Array(32), utf16NoBom(input, endian));
    const sniff = sniffBytes(bytes);
    assert.equal(sniff.polyglot.detected, true, endian);
    assert.equal(sniff.polyglot.findings.some((item) => item.type === 'html-tag'), true, endian + ' ' + JSON.stringify(sniff.polyglot.findings));
  }
});

test('regression round2: inconclusive opening scans preserve later tag boundaries', () => {
  const input = '<x-foo data-note="unterminated <img src=x onerror=alert(1)>';
  const bytes = concatBytes(FIXTURES.png, new Uint8Array(32), ascii(input));
  const sniff = sniffBytes(bytes);
  assert.equal(sniff.polyglot.detected, true);
  assert.equal(sniff.polyglot.findings.some((item) => item.type === 'html-tag'), true, JSON.stringify(sniff.polyglot.findings));
});

test('regression round2: capped inconclusive openings preserve later tag boundaries', () => {
  const input = '<x-foo data-note="' + 'a'.repeat(100) + '<img src=x onerror=alert(1)>' + 'b'.repeat(1100);
  const bytes = concatBytes(FIXTURES.png, new Uint8Array(32), ascii(input));
  const sniff = sniffBytes(bytes);
  assert.equal(sniff.polyglot.detected, true);
  assert.equal(sniff.polyglot.findings.some((item) => item.type === 'html-tag'), true, JSON.stringify(sniff.polyglot.findings));
});

test('regression round2: benign inert tags in image metadata are not polyglot evidence', () => {
  const bytes = concatBytes(FIXTURES.png, ascii('metadata <b>photo</b> and <i>caption</i>'));
  const sniff = sniffBytes(bytes);
  assert.equal(sniff.type, 'png');
  assert.equal(sniff.polyglot.detected, false, JSON.stringify(sniff.polyglot.findings));
  const report = auditUpload({ bytes, contentType: 'image/png', filename: 'avatar.png' }, 'avatar');
  assert.equal(report.ok, true, JSON.stringify(report.findings));
});

test('regression round2: active img markup in image metadata remains polyglot evidence', () => {
  const bytes = concatBytes(FIXTURES.png, ascii('metadata <img src=x onerror=alert(1)>'));
  const sniff = sniffBytes(bytes);
  assert.equal(sniff.type, 'png');
  assert.equal(sniff.polyglot.detected, true);
  assert.equal(sniff.polyglot.findings.some((item) => item.type === 'html-tag'), true, JSON.stringify(sniff.polyglot.findings));
  const report = auditUpload({ bytes, contentType: 'image/png', filename: 'avatar.png' }, 'avatar');
  assert.equal(report.ok, false);
  assert.equal(report.findings.some((item) => item.code === CODE.POLYGLOT), true);
});

test('regression round2: incomplete html text in metadata is not document evidence', () => {
  const bytes = concatBytes(FIXTURES.png, ascii('metadata <html is discussed as a tag name'));
  const sniff = sniffBytes(bytes);
  assert.equal(sniff.type, 'png');
  assert.equal(sniff.polyglot.detected, false, JSON.stringify(sniff.polyglot.findings));
});

test('regression round2: complete html openings in metadata remain document evidence', () => {
  const bytes = concatBytes(FIXTURES.png, ascii('metadata <html><body>photo</body></html>'));
  const sniff = sniffBytes(bytes);
  assert.equal(sniff.type, 'png');
  assert.equal(sniff.polyglot.findings.some((item) => item.type === 'html-tag'), true, JSON.stringify(sniff.polyglot.findings));
});

test('regression round2: incomplete doctype text in metadata is not document evidence', () => {
  const bytes = concatBytes(FIXTURES.png, ascii('metadata <!doctype is discussed as a marker'));
  const sniff = sniffBytes(bytes);
  assert.equal(sniff.type, 'png');
  assert.equal(sniff.polyglot.detected, false, JSON.stringify(sniff.polyglot.findings));
});

test('regression round2: complete UTF-16 doctype markers in metadata remain document evidence', () => {
  for (const endian of ['le', 'be']) {
    const bytes = concatBytes(FIXTURES.png, new Uint8Array(32), utf16NoBom('<!doctype html>', endian));
    const sniff = sniffBytes(bytes);
    const doctype = sniff.polyglot.findings.find((item) => item.type === 'doctype');
    assert.notEqual(doctype, undefined, endian + ' ' + JSON.stringify(sniff.polyglot.findings));
    const alignedOffset = FIXTURES.png.length + 32;
    const expectedOffset = endian === 'le' ? alignedOffset - 1 : alignedOffset;
    assert.equal(doctype && doctype.offset, expectedOffset, endian + ' ' + JSON.stringify(sniff.polyglot.findings));
  }
});

test('regression round8: UTF-16BE doctype followed by byte zero keeps the aligned earliest offset', () => {
  for (const padding of [31, 32]) {
    const bytes = concatBytes(FIXTURES.png, new Uint8Array(padding), utf16NoBom('<!doctype html>', 'be'), [0]);
    const sniff = sniffBytes(bytes);
    const doctype = sniff.polyglot.findings.find((item) => item.type === 'doctype');
    const label = 'padding ' + padding + ' ' + JSON.stringify(sniff.polyglot.findings);
    assert.equal(sniff.polyglot.detected, true, label);
    assert.notEqual(doctype, undefined, label);
    assert.equal(doctype && doctype.offset, FIXTURES.png.length + padding, label);
  }
});

test('regression round3: unquoted nested object and form openings are never skipped', () => {
  const cases = [
    '<x<object data="image.png">>',
    '<foo<form action="/upload">>',
    '<foo <object data="image.png">>',
    '<foo <form action="/upload">>'
  ];
  for (const input of cases) {
    const bytes = concatBytes(FIXTURES.png, new Uint8Array(32), ascii(input));
    const sniff = sniffBytes(bytes);
    assert.equal(sniff.polyglot.detected, true, input);
    assert.equal(sniff.polyglot.findings.some((item) => item.type === 'html-tag'), true, input + ' ' + JSON.stringify(sniff.polyglot.findings));
  }
});

test('regression round3: URI-looking text in a title attribute is inert image metadata', () => {
  const cases = [
    '<a title="javascript:demo">photo</a>',
    '<a title="vbscript:demo">photo</a>',
    '<a title="data:text/html,active-content">photo</a>'
  ];
  for (const input of cases) {
    const bytes = concatBytes(FIXTURES.png, ascii('metadata '), ascii(input));
    const sniff = sniffBytes(bytes);
    assert.equal(sniff.polyglot.detected, false, input + ' ' + JSON.stringify(sniff.polyglot.findings));
  }
});

test('regression round3: bare or nonexact data prefixes are not active URI evidence', () => {
  const cases = [
    '<a title="data:plain-metadata">photo</a>',
    '<a title="data:text/html-not-really,x">photo</a>',
    '<a href="data:plain-metadata">photo</a>',
    '<a href="data:text/html-not-really,x">photo</a>'
  ];
  for (const input of cases) {
    const bytes = concatBytes(FIXTURES.png, ascii('metadata '), ascii(input));
    const sniff = sniffBytes(bytes);
    assert.equal(sniff.polyglot.detected, false, input + ' ' + JSON.stringify(sniff.polyglot.findings));
  }
});

test('regression round3: exact active schemes in URL attributes remain polyglot evidence', () => {
  const cases = [
    '<a href="vbscript:msgbox(1)">x</a>',
    '<a href="data:text/html;base64,eA==">x</a>',
    '<a href="data:image/svg+xml;base64,eA==">x</a>',
    '<object data="data:text/html,x"></object>'
  ];
  for (const input of cases) {
    const bytes = concatBytes(FIXTURES.png, ascii('metadata '), ascii(input));
    const sniff = sniffBytes(bytes);
    assert.equal(sniff.polyglot.detected, true, input);
    assert.equal(sniff.polyglot.findings.some((item) => item.type === 'html-tag'), true, input + ' ' + JSON.stringify(sniff.polyglot.findings));
  }
});

test('regression round3: a later unrelated tag close does not complete a doctype prefix', () => {
  const bytes = concatBytes(FIXTURES.png, ascii('metadata <!doctype html is discussed <b>bold</b>'));
  const sniff = sniffBytes(bytes);
  assert.equal(sniff.polyglot.detected, false, JSON.stringify(sniff.polyglot.findings));
});

test('regression round3: markup inside a closed quoted value is not a nested opening', () => {
  const bytes = concatBytes(FIXTURES.png, ascii('metadata <x-foo data-note="<img src=x onerror=alert(1)">done</x-foo>'));
  const sniff = sniffBytes(bytes);
  assert.equal(sniff.polyglot.detected, false, JSON.stringify(sniff.polyglot.findings));
});

test('regression round4: incomplete primary doctype markers are not html documents', () => {
  const cases = [
    '<!doctype',
    '<!doctype ',
    '<!doctype html',
    '<!doctype html ',
    '<!doctype htmlx>',
    '<!doctype html!<b>bold</b>'
  ];
  for (const input of cases) {
    assert.equal(sniffBytes(utf8(input)).type, 'text', input);
  }
});

test('regression round4: malformed html openings cannot borrow a later tag close', () => {
  const bytes = concatBytes(FIXTURES.png, ascii('metadata <html <b title="ok">'));
  const sniff = sniffBytes(bytes);
  assert.equal(sniff.polyglot.detected, false, JSON.stringify(sniff.polyglot.findings));

  const activeText = 'metadata <html <img src=x onerror=alert(1)>';
  const activeBytes = concatBytes(FIXTURES.png, ascii(activeText));
  const activeSniff = sniffBytes(activeBytes);
  const htmlTag = activeSniff.polyglot.findings.find((item) => item.type === 'html-tag');
  assert.equal(activeSniff.polyglot.detected, true);
  assert.notEqual(htmlTag, undefined, JSON.stringify(activeSniff.polyglot.findings));
  assert.equal(htmlTag && htmlTag.offset, FIXTURES.png.length + activeText.indexOf('<img'));
});

test('regression round4: srcdoc scheme text is not URL attribute evidence', () => {
  const bytes = concatBytes(FIXTURES.png, ascii('metadata <span srcdoc="javascript:note">photo</span>'));
  const sniff = sniffBytes(bytes);
  assert.equal(sniff.polyglot.detected, false, JSON.stringify(sniff.polyglot.findings));
});

test('regression round5: incomplete html openings are not primary html documents', () => {
  const incomplete = [
    '<html',
    '<html ',
    '<html data-x',
    '<html onload=alert(1)',
    '<html!>',
    '<html=>',
    '<html?>'
  ];
  for (const input of incomplete) {
    assert.equal(sniffBytes(utf8(input)).type, 'text', input);
  }

  const complete = [
    '<html>',
    '<html/>',
    '<html lang="en">',
    '<html data-x="1">'
  ];
  for (const input of complete) {
    assert.equal(sniffBytes(utf8(input)).type, 'html', input);
  }
});

test('regression round5: UTF-16 unquoted nested openings are still detected', () => {
  const input = '<html <img src=x onerror=alert(1)>';
  for (const endian of ['le', 'be']) {
    for (const padding of [31, 32]) {
      const bytes = concatBytes(FIXTURES.png, new Uint8Array(padding), utf16NoBom(input, endian));
      const sniff = sniffBytes(bytes);
      const label = endian + ' padding ' + padding;
      assert.equal(sniff.polyglot.detected, true, label + ' ' + JSON.stringify(sniff.polyglot.findings));
      const htmlTag = sniff.polyglot.findings.find((item) => item.type === 'html-tag');
      assert.notEqual(htmlTag, undefined, label + ' ' + JSON.stringify(sniff.polyglot.findings));
      if (endian === 'be') {
        const expectedOffset = FIXTURES.png.length + padding + input.indexOf('<img') * 2;
        assert.equal(htmlTag && htmlTag.offset, expectedOffset, label + ' ' + JSON.stringify(sniff.polyglot.findings));
      }
    }
  }
});

test('regression round5: non-opening angle text in unquoted values does not hide outer active evidence', () => {
  const input = '<img foo=<3 onerror=alert(1)>';
  const bytes = concatBytes(FIXTURES.png, ascii('metadata '), ascii(input));
  const sniff = sniffBytes(bytes);
  assert.equal(sniff.polyglot.detected, true, JSON.stringify(sniff.polyglot.findings));
  assert.equal(sniff.polyglot.findings.some((item) => item.type === 'html-tag'), true, JSON.stringify(sniff.polyglot.findings));
});

test('regression round5: repeated unquoted nested openings stay bounded and keep the inner offset', () => {
  const active = '<img src=x onerror=alert(1)>';
  const text = 'metadata ' + '<a x='.repeat(250000) + active;
  const bytes = concatBytes(FIXTURES.png, ascii(text));
  const started = performance.now();
  const sniff = sniffBytes(bytes);
  const elapsed = performance.now() - started;
  const htmlTag = sniff.polyglot.findings.find((item) => item.type === 'html-tag');
  assert.equal(sniff.polyglot.detected, true, JSON.stringify(sniff.polyglot.findings));
  assert.notEqual(htmlTag, undefined, JSON.stringify(sniff.polyglot.findings));
  assert.equal(htmlTag && htmlTag.offset, FIXTURES.png.length + text.indexOf(active));
  assert.ok(elapsed < 2000, 'nested markup scan took ' + elapsed.toFixed(1) + ' ms');
});

test('regression round6: unquoted data URL evidence survives nested angle text', () => {
  const cases = [
    '<a href=data:text/html;foo<x>,alert(1)>',
    '<img src=data:text/html;foo<bar,payload>'
  ];
  for (const input of cases) {
    const text = 'metadata ' + input;
    const bytes = concatBytes(FIXTURES.png, ascii(text));
    const sniff = sniffBytes(bytes);
    const htmlTag = sniff.polyglot.findings.find((item) => item.type === 'html-tag');
    assert.equal(sniff.polyglot.detected, true, input + ' ' + JSON.stringify(sniff.polyglot.findings));
    assert.notEqual(htmlTag, undefined, input + ' ' + JSON.stringify(sniff.polyglot.findings));
    assert.equal(htmlTag && htmlTag.offset, FIXTURES.png.length + text.indexOf('<'), input + ' ' + JSON.stringify(sniff.polyglot.findings));
  }
});

test('regression round6: nested tag handlers are not attributed to outer data URL scans', () => {
  const input = '<a href=data:text/plain<x onerror=alert(1)>';
  const text = 'metadata ' + input;
  const bytes = concatBytes(FIXTURES.png, ascii(text));
  const sniff = sniffBytes(bytes);
  const htmlTag = sniff.polyglot.findings.find((item) => item.type === 'html-tag');
  assert.equal(sniff.polyglot.detected, true, JSON.stringify(sniff.polyglot.findings));
  assert.notEqual(htmlTag, undefined, JSON.stringify(sniff.polyglot.findings));
  assert.equal(htmlTag && htmlTag.offset, FIXTURES.png.length + text.indexOf('<x'), JSON.stringify(sniff.polyglot.findings));
});

test('regression round6: data URL continuation lookups stay bounded on repeated nested openings', () => {
  const text = 'metadata ' + '<a href=data:text/html;foo<x,'.repeat(50000);
  const bytes = concatBytes(FIXTURES.png, ascii(text));
  const started = performance.now();
  const sniff = sniffBytes(bytes);
  const elapsed = performance.now() - started;
  const htmlTag = sniff.polyglot.findings.find((item) => item.type === 'html-tag');
  assert.equal(sniff.polyglot.detected, true, JSON.stringify(sniff.polyglot.findings));
  assert.notEqual(htmlTag, undefined, JSON.stringify(sniff.polyglot.findings));
  assert.equal(htmlTag && htmlTag.offset, FIXTURES.png.length + text.indexOf('<a'), JSON.stringify(sniff.polyglot.findings));
  assert.ok(elapsed < 2000, 'data URL nested markup scan took ' + elapsed.toFixed(1) + ' ms');
});

test('regression round6: delayed data URL commas do not multiply continuation scans', () => {
  const text = 'metadata ' + '<a/href=data:text/html;foo<x'.repeat(50000) + ',';
  const bytes = concatBytes(FIXTURES.png, ascii(text));
  const started = performance.now();
  const sniff = sniffBytes(bytes);
  const elapsed = performance.now() - started;
  const htmlTag = sniff.polyglot.findings.find((item) => item.type === 'html-tag');
  assert.equal(sniff.polyglot.detected, true, JSON.stringify(sniff.polyglot.findings));
  assert.notEqual(htmlTag, undefined, JSON.stringify(sniff.polyglot.findings));
  assert.ok(elapsed < 2000, 'delayed data URL markup scan took ' + elapsed.toFixed(1) + ' ms');
});

test('regression round7: incomplete byte-zero html does not hide reportable inner markup', () => {
  const input = '<html onload=1 <img src=x onerror=alert(1)>';
  const sniff = sniffBytes(utf8(input));
  const htmlTag = sniff.polyglot.findings.find((item) => item.type === 'html-tag');
  assert.equal(sniff.type, 'text');
  assert.equal(sniff.polyglot.detected, true, JSON.stringify(sniff.polyglot.findings));
  assert.notEqual(htmlTag, undefined, JSON.stringify(sniff.polyglot.findings));
  assert.equal(htmlTag && htmlTag.offset, input.indexOf('<img'), JSON.stringify(sniff.polyglot.findings));
});

test('regression round7: inner handler commas are not outer data URL evidence', () => {
  const innerCases = [
    '<a href=data:text/html<img/onerror=x,y>',
    '<a href=data:text/html;foo<img/onerror=x,y>'
  ];
  for (const input of innerCases) {
    const text = 'metadata ' + input;
    const bytes = concatBytes(FIXTURES.png, ascii(text));
    const sniff = sniffBytes(bytes);
    const htmlTag = sniff.polyglot.findings.find((item) => item.type === 'html-tag');
    assert.equal(sniff.polyglot.detected, true, input + ' ' + JSON.stringify(sniff.polyglot.findings));
    assert.notEqual(htmlTag, undefined, input + ' ' + JSON.stringify(sniff.polyglot.findings));
    assert.equal(htmlTag && htmlTag.offset, FIXTURES.png.length + text.indexOf('<img'), input + ' ' + JSON.stringify(sniff.polyglot.findings));
  }

  const outerInput = '<a href=data:text/html;foo<bar,payload>';
  const outerText = 'metadata ' + outerInput;
  const outerBytes = concatBytes(FIXTURES.png, ascii(outerText));
  const outerSniff = sniffBytes(outerBytes);
  const outerTag = outerSniff.polyglot.findings.find((item) => item.type === 'html-tag');
  assert.equal(outerSniff.polyglot.detected, true, JSON.stringify(outerSniff.polyglot.findings));
  assert.notEqual(outerTag, undefined, JSON.stringify(outerSniff.polyglot.findings));
  assert.equal(outerTag && outerTag.offset, FIXTURES.png.length + outerText.indexOf('<a'), JSON.stringify(outerSniff.polyglot.findings));
});

test('regression round7: angle-interrupted data media types must exact-match active types', () => {
  const cases = [
    '<a href=data:text/html<x,y>',
    '<a href=data:text/html<3<x,y>'
  ];
  for (const input of cases) {
    const text = 'metadata ' + input;
    const bytes = concatBytes(FIXTURES.png, ascii(text));
    const sniff = sniffBytes(bytes);
    assert.equal(sniff.polyglot.detected, false, input + ' ' + JSON.stringify(sniff.polyglot.findings));
  }
});

test('regression round8: unterminated quoted data URL evidence stops at the recovered inner opening', () => {
  const input = '<a href="data:text/html;<img/onerror=a,b>';
  const text = 'metadata ' + input;
  const bytes = concatBytes(FIXTURES.png, ascii(text));
  const sniff = sniffBytes(bytes);
  const htmlTag = sniff.polyglot.findings.find((item) => item.type === 'html-tag');
  assert.equal(sniff.polyglot.detected, true, JSON.stringify(sniff.polyglot.findings));
  assert.notEqual(htmlTag, undefined, JSON.stringify(sniff.polyglot.findings));
  assert.equal(htmlTag && htmlTag.offset, FIXTURES.png.length + text.indexOf('<img'), JSON.stringify(sniff.polyglot.findings));
});
