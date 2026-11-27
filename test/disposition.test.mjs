import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CODE,
  MimeCageError,
  auditContentDisposition,
  buildContentDisposition,
  createMimePolicy,
  decodeRFC5987Value,
  encodeRFC5987Value,
  parseContentDisposition
} from '../src/index.mjs';
import { assertDeepFrozen, assertHasCode, codes } from './helpers.mjs';

function assertMimeCageCode(fn, code) {
  assert.throws(fn, (error) => error instanceof MimeCageError && error.code === code);
}

const builderCases = [
  'report.pdf',
  'résumé.pdf',
  'hello world.txt',
  '../../evil.exe',
  '..\\..\\evil.exe',
  'CON.txt',
  'com1.exe',
  'NUL',
  'evil\u202eexe.jpg',
  'evil\u202bexe.jpg',
  'evil\nname.txt',
  'evil\rname.txt',
  'evil\0name.txt',
  '"quoted".txt',
  "apostrophe'name.txt",
  'back\\slash.txt',
  'semi;colon.txt',
  'a<b>c|d.txt',
  '漢字.txt',
  'emoji-😀.txt',
  '...hidden.txt',
  'trailing.',
  'trailing ',
  'a'.repeat(180) + '.txt',
  'file..txt',
  'normal-file_name.v1.txt',
  'space  double.txt',
  'colon:name.txt',
  'question?.txt',
  'star*.txt'
];

for (const filename of builderCases) {
  test('builder emits injection-proof roundtrip filename ' + JSON.stringify(filename.slice(0, 32)), () => {
    const header = buildContentDisposition(filename);
    assert.equal(header.includes('\r'), false);
    assert.equal(header.includes('\n'), false);
    assert.equal(header.includes('\0'), false);
    assert.equal(header.includes('\u202e'), false);
    const parsed = parseContentDisposition(header);
    assert.equal(parsed.type, 'attachment');
    assert.equal(typeof parsed.filename, 'string');
    assert.equal(typeof parsed.filenameStar, 'string');
    assert.equal(parsed.filename.includes('/'), false);
    assert.equal(parsed.filename.includes('\\'), false);
    assert.equal(parsed.filenameStar.includes('/'), false);
    assert.equal(parsed.filenameStar.includes('\\'), false);
    assert.equal(parsed.filenameStar.includes('..'), false);
    assert.equal(header.length <= 512, true);
    const audit = auditContentDisposition(header);
    assert.equal(audit.ok, true, filename + ' ' + codes(audit).join(','));
  });
}

test('builder preserves a simple ascii filename exactly', () => {
  const parsed = parseContentDisposition(buildContentDisposition('report.pdf'));
  assert.equal(parsed.filename, 'report.pdf');
  assert.equal(parsed.filenameStar, 'report.pdf');
});

test('builder ascii fallback and unicode star differ safely for unicode names', () => {
  const parsed = parseContentDisposition(buildContentDisposition('résumé.pdf'));
  assert.equal(parsed.filename.endsWith('.pdf'), true);
  assert.equal(parsed.filenameStar, 'résumé.pdf');
  assert.equal(/[\u0080-\uffff]/u.test(parsed.filename), false);
});

test('builder turns spaces into hyphens only in legacy fallback', () => {
  const parsed = parseContentDisposition(buildContentDisposition('hello world.txt'));
  assert.equal(parsed.filename, 'hello-world.txt');
  assert.equal(parsed.filenameStar, 'hello world.txt');
});

test('builder guards Windows device names', () => {
  for (const name of ['CON.txt', 'PRN.pdf', 'AUX.png', 'NUL.jpg', 'COM1.txt', 'LPT9.txt']) {
    const parsed = parseContentDisposition(buildContentDisposition(name));
    assert.equal(/^file-/u.test(parsed.filename), true, name);
  }
});

test('builder inline type is available only by explicit option', () => {
  const header = buildContentDisposition('image.png', { type: 'inline' });
  assert.equal(header.startsWith('inline; '), true);
});

test('builder rejects a non-token disposition type', () => {
  assertMimeCageCode(() => buildContentDisposition('x.txt', { type: 'evil type' }), CODE.DISPOSITION_TYPE_INVALID);
});

test('builder rejects an undersized filename cap', () => {
  assertMimeCageCode(() => buildContentDisposition('x.txt', { maxFilenameBytes: 3 }), CODE.INVALID_INPUT);
});

test('builder enforces its header length cap', () => {
  const header = buildContentDisposition('é'.repeat(200) + '.txt', { maxHeaderLength: 256 });
  assert.equal(header.length <= 256, true);
});

const encodingCases = [
  ['abcXYZ019', 'abcXYZ019'],
  ['hello world.txt', 'hello%20world.txt'],
  ['100%.txt', '100%25.txt'],
  ['a/b.txt', 'a%2Fb.txt'],
  ['a\\b.txt', 'a%5Cb.txt'],
  ["it's.txt", 'it%27s.txt'],
  ['quote".txt', 'quote%22.txt'],
  ['unicode-é.txt', 'unicode-%C3%A9.txt'],
  ['euro-€.txt', 'euro-%E2%82%AC.txt'],
  ['emoji-😀.txt', 'emoji-%F0%9F%98%80.txt'],
  ['!#$&+-.^_`|~', '!#$&+-.^_`|~'],
  ['semi;colon', 'semi%3Bcolon'],
  ['paren()', 'paren%28%29'],
  ['brackets[]', 'brackets%5B%5D'],
  ['at@example', 'at%40example']
];

for (const [input, encoded] of encodingCases) {
  test('RFC 5987 encodes ' + JSON.stringify(input), () => {
    assert.equal(encodeRFC5987Value(input), encoded);
    assert.equal(decodeRFC5987Value("UTF-8''" + encoded).value, input);
  });
}

test('RFC 5987 decode preserves a language tag', () => {
  const decoded = decodeRFC5987Value("UTF-8'en-US'report.pdf");
  assert.equal(decoded.language, 'en-US');
  assert.equal(decoded.value, 'report.pdf');
});

const malformedRfc5987 = [
  '',
  'utf-8',
  "UTF-8'report.pdf",
  "UTF-8''",
  "iso-8859-1''report.pdf",
  "UTF-8''%",
  "UTF-8''%2",
  "UTF-8''%zz",
  "UTF-8''%ff",
  "UTF-8''hello world.txt",
  "UTF-8''hello/world.txt",
  "UTF-8''hello\\world.txt",
  "UTF-8''hello%00.txt",
  "UTF-8''hello%e2%80%a8.txt",
  "UTF-8'bad_tag'report.pdf",
  "utf8''report.pdf",
  "UTF-8''a(b).txt"
];

for (const input of malformedRfc5987) {
  test('reject malformed RFC 5987 ' + JSON.stringify(input), () => {
    assertMimeCageCode(() => decodeRFC5987Value(input), CODE.RFC5987_INVALID);
  });
}

const validDispositionHeaders = [
  'attachment',
  'attachment; filename="a.txt"',
  'attachment; filename=a.txt',
  'inline; filename="image.png"',
  'Content-Disposition: attachment; filename="a.txt"',
  'content-disposition: attachment; filename="a.txt"',
  'attachment; filename="hello world.txt"',
  'attachment; filename="semi;colon.txt"',
  'attachment; filename="escaped\\"quote.txt"',
  'attachment; filename="escaped\\\\slash.txt"',
  'attachment; filename*=UTF-8\'\'report.pdf',
  'attachment; filename*=UTF-8\'\'hello%20world.txt',
  'attachment; filename="a.txt"; filename*=UTF-8\'\'a.txt',
  'attachment; creation-date="Wed, 01 Jan 2020 00:00:00 GMT"; filename="a.txt"',
  'attachment; filename="a.txt"; x-token=value',
  'x-token; filename="a.txt"'
];

for (const header of validDispositionHeaders) {
  test('parse valid Content-Disposition ' + header.slice(0, 44), () => {
    const parsed = parseContentDisposition(header);
    assert.equal(typeof parsed.type, 'string');
    assertDeepFrozen(parsed);
  });
}

test('parse decodes filename star', () => {
  const parsed = parseContentDisposition("attachment; filename*=UTF-8''r%C3%A9sum%C3%A9.pdf");
  assert.equal(parsed.filenameStar, 'résumé.pdf');
});

test('parse keeps legacy and extended filenames separate', () => {
  const parsed = parseContentDisposition("attachment; filename=\"legacy.txt\"; filename*=UTF-8''modern.txt");
  assert.equal(parsed.filename, 'legacy.txt');
  assert.equal(parsed.filenameStar, 'modern.txt');
});

const malformedDispositions = [
  '',
  'attachment;',
  'attachment; ',
  'attachment; filename',
  'attachment; filename=',
  'attachment; filename =a.txt',
  'attachment; filename= a.txt',
  'attachment; filename="unterminated',
  'attachment; filename="trailing\\',
  'attachment; filename=a.txt,',
  'attachment; filename=a.txt extra',
  'attachment; filename="a.txt"x',
  'attachment; filename="a.txt"; filename="b.txt"',
  'attachment; FILENAME="a.txt"; filename="b.txt"',
  'attachment; filename*="unterminated',
  'attachment; filename*=UTF-8\'\'%ff.txt',
  'attachment; filename*=iso-8859-1\'\'a.txt',
  'attachment; filename*=UTF-8\'\'hello world.txt',
  'attachment; filename="bad\rname.txt"',
  'attachment; filename="bad\nname.txt"',
  'attachment; filename="bad\0name.txt"',
  'attachment; filename="bad\tname.txt"',
  'attachment; filename="bad\u202ename.txt"',
  'attachment; filename="badé.txt"',
  '\r\nattachment; filename="a.txt"',
  'attachment; filename="a.txt"\r\nX-Evil: yes',
  'attachment; filename="a.txt"\0',
  '; filename="a.txt"',
  '=attachment; filename="a.txt"'
];

for (const header of malformedDispositions) {
  test('reject malformed Content-Disposition ' + JSON.stringify(header.slice(0, 44)), () => {
    assert.throws(() => parseContentDisposition(header), MimeCageError);
  });
}

test('disposition length cap is enforced', () => {
  assertMimeCageCode(() => parseContentDisposition('attachment; filename="' + 'a'.repeat(200) + '.txt"', { maxLength: 128 }), CODE.DISPOSITION_TOO_LONG);
});

test('full header field name is accepted', () => {
  const parsed = parseContentDisposition('Content-Disposition: attachment; filename="a.txt"');
  assert.equal(parsed.type, 'attachment');
});

test('full header with no space after colon is accepted', () => {
  const parsed = parseContentDisposition('Content-Disposition:attachment; filename="a.txt"');
  assert.equal(parsed.type, 'attachment');
});

test('safe attachment passes download audit', () => {
  const report = auditContentDisposition('attachment; filename="report.pdf"');
  assert.equal(report.ok, true, codes(report).join(','));
});

test('download audit requires attachment', () => {
  const report = auditContentDisposition('inline; filename="report.pdf"');
  assert.equal(report.ok, false);
  assertHasCode(report, CODE.DISPOSITION_ATTACHMENT_REQUIRED);
});

const inlineActiveCases = [
  ['text/html', 'x.html'],
  ['application/xhtml+xml', 'x.xhtml'],
  ['image/svg+xml', 'x.svg'],
  ['text/xml', 'x.xml'],
  ['application/javascript', 'x.js'],
  ['text/javascript', 'x.js'],
  ['application/x-shockwave-flash', 'x.swf'],
  [null, 'x.html'],
  [null, 'x.exe'],
  ['image/png', 'x.svg']
];

for (const [contentType, filename] of inlineActiveCases) {
  test('inline active content blocked for ' + String(contentType) + ' ' + filename, () => {
    const policy = createMimePolicy('download', { requireAttachment: false, allowInline: true, requireNosniff: false });
    const header = 'inline; filename="' + filename + '"';
    const report = auditContentDisposition(header, policy, contentType === null ? {} : { contentType });
    assert.equal(report.ok, false);
    assertHasCode(report, CODE.DISPOSITION_INLINE_ACTIVE);
  });
}

test('inline safe image can pass when explicitly allowed', () => {
  const policy = createMimePolicy('download', { requireAttachment: false, allowInline: true, requireNosniff: false });
  const report = auditContentDisposition('inline; filename="image.png"', policy, { contentType: 'image/png' });
  assert.equal(report.ok, true, codes(report).join(','));
});

const divergenceCases = [
  ['safe.txt', 'evil.html'],
  ['safe.txt', 'evil.exe'],
  ['safe.pdf', 'evil.svg'],
  ['safe.png', 'evil.js'],
  ['safe.txt', 'evil.bat'],
  ['safe.txt', 'evil'],
  ['safe', 'evil.txt'],
  ['safe.TXT', 'evil.html'],
  ['safe.txt', 'evil.HTML'],
  ['safe.txt', 'evil.txt.exe']
];

for (const [legacy, modern] of divergenceCases) {
  test('filename divergence detected ' + legacy + ' versus ' + modern, () => {
    const header = 'attachment; filename="' + legacy + '"; filename*=UTF-8\'\'' + encodeRFC5987Value(modern);
    const report = auditContentDisposition(header);
    assert.equal(report.ok, false);
    assertHasCode(report, CODE.DISPOSITION_FILENAME_DIVERGENCE);
  });
}

test('same extensions do not trigger divergence for unicode fallback', () => {
  const report = auditContentDisposition(buildContentDisposition('résumé.pdf'));
  assert.equal(report.ok, true, codes(report).join(','));
});

const hostileDispositionNames = [
  ['unix path', '../../etc/passwd', CODE.FILENAME_PATH],
  ['windows path', '..\\..\\evil.exe', CODE.FILENAME_PATH],
  ['traversal', '..\\..\\evil.exe', CODE.PATH_TRAVERSAL],
  ['rtlo', 'evil\u202eexe.jpg', CODE.FILENAME_BIDI],
  ['trailing dot', 'evil.exe.', CODE.FILENAME_TRAILING],
  ['reserved device', 'CON.txt', CODE.FILENAME_RESERVED_DEVICE],
  ['double extension', 'invoice.pdf.exe', CODE.DOUBLE_EXTENSION]
];

for (const [name, filename, code] of hostileDispositionNames) {
  test('audit detects hostile legacy filename ' + name, () => {
    const report = auditContentDisposition('attachment; filename="' + filename.replaceAll('\\', '\\\\').replaceAll('"', '\\"') + '"');
    assert.equal(report.ok, false);
    assert.ok(codes(report).includes(code) || (code === CODE.FILENAME_BIDI && codes(report).includes(CODE.DISPOSITION_BIDI)), codes(report).join(','));
  });
}

for (const [name, filename, code] of hostileDispositionNames) {
  test('audit detects hostile extended filename ' + name, () => {
    const report = auditContentDisposition("attachment; filename*=UTF-8''" + encodeRFC5987Value(filename));
    assert.equal(report.ok, false);
    assert.ok(codes(report).includes(code) || (code === CODE.FILENAME_BIDI && codes(report).includes(CODE.RFC5987_INVALID)), codes(report).join(','));
  });
}

test('audit malformed rfc5987 returns a finding rather than throwing', () => {
  const report = auditContentDisposition("attachment; filename*=UTF-8''%ff.txt");
  assert.equal(report.ok, false);
  assertHasCode(report, CODE.RFC5987_INVALID);
});

test('audit duplicate filename parameters returns a finding', () => {
  const report = auditContentDisposition('attachment; filename="a.txt"; filename="b.txt"');
  assert.equal(report.ok, false);
  assertHasCode(report, CODE.DISPOSITION_PARAMETER_DUPLICATE);
});

test('audit crlf returns injection finding', () => {
  const report = auditContentDisposition('attachment; filename="a.txt"\r\nX-Evil: yes');
  assert.equal(report.ok, false);
  assertHasCode(report, CODE.DISPOSITION_INJECTION);
});

test('audit report is deeply frozen', () => {
  assertDeepFrozen(auditContentDisposition('attachment; filename="a.txt"'));
});

test('build output has both compatibility forms', () => {
  const header = buildContentDisposition('report.pdf');
  assert.ok(header.includes('filename="report.pdf"'));
  assert.ok(header.includes("filename*=UTF-8''report.pdf"));
});

test('generated header never contains raw unicode in header value', () => {
  const header = buildContentDisposition('漢字-😀.txt');
  assert.equal(/[\u0080-\uffff]/u.test(header), false);
});

test('generated unicode filename round trips through filename star', () => {
  const parsed = parseContentDisposition(buildContentDisposition('漢字-😀.txt'));
  assert.equal(parsed.filenameStar, '漢字-😀.txt');
});

test('explicit empty legacy filename is rejected by audit', () => {
  const report = auditContentDisposition('attachment; filename=""');
  assert.equal(report.ok, false);
  assertHasCode(report, CODE.FILENAME_EMPTY);
});

test('alternate data stream colon is rejected by audit', () => {
  const report = auditContentDisposition('attachment; filename="a.txt:Zone.Identifier"');
  assert.equal(report.ok, false);
  assertHasCode(report, CODE.FILENAME_PATH);
});


for (const parameter of ['filename*0', 'filename*0*', 'filename*1', 'filename*1*', 'filename0', 'filename1*']) {
  test('filename continuation smuggling rejected ' + parameter, () => {
    const report = auditContentDisposition('attachment; filename="safe.txt"; ' + parameter + '=evil');
    assert.equal(report.ok, false);
    assertHasCode(report, CODE.DISPOSITION_FILENAME_CONTINUATION);
  });
}
