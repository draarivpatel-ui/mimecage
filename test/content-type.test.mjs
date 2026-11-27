import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ACTIVE_MIME_TYPES,
  CODE,
  EXECUTABLE_MIME_TYPES,
  MimeCageError,
  auditContentType,
  createMimePolicy,
  formatContentType,
  parseContentType
} from '../src/index.mjs';
import { assertDeepFrozen, assertHasCode, codes } from './helpers.mjs';

function assertMimeCageCode(fn, code) {
  assert.throws(fn, (error) => error instanceof MimeCageError && error.code === code);
}

const validCases = [
  ['image/png', 'image', 'png', {}],
  ['text/plain', 'text', 'plain', {}],
  ['application/pdf', 'application', 'pdf', {}],
  ['image/jpeg; charset=utf-8', 'image', 'jpeg', { charset: 'utf-8' }],
  ['image/jpeg;charset=utf-8', 'image', 'jpeg', { charset: 'utf-8' }],
  ['image/jpeg ; charset=utf-8', 'image', 'jpeg', { charset: 'utf-8' }],
  ['image/jpeg;  charset=utf-8', 'image', 'jpeg', { charset: 'utf-8' }],
  ['TEXT/PLAIN; CHARSET=UTF-8', 'text', 'plain', { charset: 'UTF-8' }],
  ['application/vnd.example+json', 'application', 'vnd.example+json', {}],
  ['application/x-test; a=b; c=d', 'application', 'x-test', { a: 'b', c: 'd' }],
  ['application/x-test; a="b c"', 'application', 'x-test', { a: 'b c' }],
  ['application/x-test; a="b;c"', 'application', 'x-test', { a: 'b;c' }],
  ['application/x-test; a="b\\"c"', 'application', 'x-test', { a: 'b"c' }],
  ['application/x-test; a="b\\\\c"', 'application', 'x-test', { a: 'b\\c' }],
  ['application/x-test; a="!#$%&\'()*+,-./:;<=>?@[\\]^_`{|}~ "', 'application', 'x-test', {}],
  ['multipart/form-data; boundary=abc123', 'multipart', 'form-data', { boundary: 'abc123' }],
  ['multipart/form-data; boundary="abc123"', 'multipart', 'form-data', { boundary: 'abc123' }],
  ['multipart/form-data; boundary="abc def"', 'multipart', 'form-data', { boundary: 'abc def' }],
  ['multipart/mixed; boundary=frontier', 'multipart', 'mixed', { boundary: 'frontier' }],
  ['multipart/form-data; boundary="0aA_-./:=?()+"', 'multipart', 'form-data', { boundary: '0aA_-./:=?()+' }],
  ['image/svg+xml; charset=utf-8', 'image', 'svg+xml', { charset: 'utf-8' }],
  ['application/xhtml+xml', 'application', 'xhtml+xml', {}],
  ['text/x-c++src', 'text', 'x-c++src', {}],
  ['application/vnd.api+json; version=2', 'application', 'vnd.api+json', { version: '2' }],
  ['audio/mpeg', 'audio', 'mpeg', {}],
  ['video/mp4; codecs="avc1.42E01E"', 'video', 'mp4', { codecs: 'avc1.42E01E' }],
  ['application/octet-stream', 'application', 'octet-stream', {}],
  ['message/rfc822', 'message', 'rfc822', {}],
  ['font/woff2', 'font', 'woff2', {}],
  ['model/gltf-binary', 'model', 'gltf-binary', {}]
];

for (const [input, type, subtype] of validCases) {
  test('parse valid Content-Type ' + input, () => {
    const parsed = parseContentType(input);
    assert.equal(parsed.type, type);
    assert.equal(parsed.subtype, subtype);
    assert.equal(parsed.mediaType, type + '/' + subtype);
    assertDeepFrozen(parsed);
  });
}

test('parse stores parameter order exactly', () => {
  const parsed = parseContentType('application/x-test; z=1; a=2; m=3');
  assert.deepEqual(parsed.parameterOrder, ['z', 'a', 'm']);
});

test('parse exposes boundary convenience field', () => {
  const parsed = parseContentType('multipart/form-data; boundary=abc');
  assert.equal(parsed.boundary, 'abc');
});

test('format produces canonical lowercase parameter names and spacing', () => {
  const parsed = parseContentType('IMAGE/PNG; Charset=UTF-8; X-A=b');
  assert.equal(formatContentType(parsed), 'image/png; charset=UTF-8; x-a=b');
});

test('format quotes parameter whitespace', () => {
  const parsed = parseContentType('application/x-test; a="b c"');
  assert.equal(formatContentType(parsed), 'application/x-test; a="b c"');
});

test('format round trips multipart boundaries', () => {
  const parsed = parseContentType('multipart/form-data; boundary="abc def"');
  assert.equal(formatContentType(parsed), 'multipart/form-data; boundary="abc def"');
});

const invalidStructureCases = [
  '',
  'text',
  '/html',
  'text/',
  'text html',
  'text//html',
  'text/html/extra',
  ' text/html',
  'text/html ',
  'text /html',
  'text/ html',
  'text/html; ',
  'text/html;',
  'text/html;;a=b',
  'text/html; =b',
  'text/html; a',
  'text/html; a=',
  'text/html; a =b',
  'text/html; a= b',
  'text/html; a==b',
  'text/html; a="unterminated',
  'text/html; a="trailing\\',
  'text/html; a="bad\x01"',
  'text/html; a=one,two',
  'text/html; a=one two',
  'text/html; a=one]',
  'text/html; a="one"b',
  'text/html; a@=b',
  'text/html; a b=c',
  'text/ht ml',
  'tex t/html',
  'text/html, text/plain',
  'content-type: text/html'
];

for (const input of invalidStructureCases) {
  test('reject malformed Content-Type structure ' + JSON.stringify(input), () => {
    assert.throws(() => parseContentType(input), MimeCageError);
  });
}

const injectionCases = [
  ['carriage return', 'text/html\r'],
  ['line feed', 'text/html\n'],
  ['crlf splitting', 'text/html\r\nx-evil: yes'],
  ['nul', 'text/html\0'],
  ['horizontal tab', 'text/html;\tcharset=utf-8'],
  ['c1 control', 'text/html; charset=utf-8\u0085'],
  ['delete control', 'text/html; charset=utf-8\u007f'],
  ['bell control', 'text/html; charset=utf-8\u0007'],
  ['escape control', 'text/html; charset=utf-8\u001b'],
  ['right to left override', 'text/html\u202e'],
  ['left to right isolate', 'text/html\u2066'],
  ['pop directional isolate', 'text/html\u2069'],
  ['nonbreaking space', 'text/html\u00a0'],
  ['em space', 'text/html\u2003'],
  ['narrow no break space', 'text/html\u202f'],
  ['mongolian vowel separator', 'text/html\u180e']
];

for (const [name, input] of injectionCases) {
  test('reject Content-Type injection or hidden whitespace ' + name, () => {
    assert.throws(() => parseContentType(input), MimeCageError);
  });
}

test('cr lf injection uses injection code', () => {
  assertMimeCageCode(() => parseContentType('text/html\r\nx: y'), CODE.CONTENT_TYPE_INJECTION);
});

test('nul uses injection code', () => {
  assertMimeCageCode(() => parseContentType('text/html\0'), CODE.CONTENT_TYPE_INJECTION);
});

test('tab uses control code', () => {
  assertMimeCageCode(() => parseContentType('text/html\t'), CODE.CONTENT_TYPE_CONTROL);
});

test('bidi uses bidi code', () => {
  assertMimeCageCode(() => parseContentType('text/html\u202e'), CODE.CONTENT_TYPE_BIDI);
});

test('unicode whitespace uses whitespace code', () => {
  assertMimeCageCode(() => parseContentType('text/html\u00a0'), CODE.CONTENT_TYPE_WHITESPACE);
});

const duplicateCases = [
  'text/plain; charset=utf-8; charset=utf-8',
  'text/plain; charset=utf-8; charset=UTF-8',
  'text/plain; charset=utf-8; Charset=utf-8',
  'text/plain; a=1; a=2',
  'text/plain; a=1; A=2',
  'text/plain; x=1; y=2; x=3',
  'multipart/form-data; boundary=a; boundary=b',
  'image/png; filename=a; filename=b',
  'application/pdf; x=1; x="1"',
  'text/csv; charset=utf-8; charset=utf-8; charset=utf-8'
];

for (const input of duplicateCases) {
  test('reject duplicate parameter ' + input, () => {
    assertMimeCageCode(() => parseContentType(input), CODE.CONTENT_TYPE_PARAMETER_DUPLICATE);
  });
}

const dangerousCharsets = [
  'utf-7',
  'UTF-7',
  'utf7',
  'unicode-1-1-utf-7',
  'x-unicode-2-0-utf-7',
  'iso-2022-jp',
  'ISO-2022-JP',
  'iso-2022-jp-1',
  'iso-2022-jp-2',
  'hz-gb-2312',
  'hz-gb2312'
];

for (const charset of dangerousCharsets) {
  test('reject dangerous XSS charset ' + charset, () => {
    assertMimeCageCode(() => parseContentType('text/html; charset=' + charset), CODE.CONTENT_TYPE_CHARSET_DANGEROUS);
  });
}

test('reject dangerous charset even when quoted', () => {
  assertMimeCageCode(() => parseContentType('text/html; charset="utf-7"'), CODE.CONTENT_TYPE_CHARSET_DANGEROUS);
});

const invalidBoundaries = [
  '',
  ' ',
  'a ',
  ' a',
  'a@b',
  'a#b',
  'a$b',
  'a%b',
 'a&b',
  'a*b',
  'a\\b',
  'a[b',
  'a]b',
  'a{b',
  'a}b',
  'a|b',
  'a~b',
  'a^b',
  'a`b',
  'a<b',
  'a>b',
  'é',
  'x'.repeat(71)
];

for (const boundary of invalidBoundaries) {
  test('reject invalid multipart boundary ' + JSON.stringify(boundary), () => {
    const encoded = boundary.replaceAll('\\', '\\\\').replaceAll('"', '\\"');
    assert.throws(() => parseContentType('multipart/form-data; boundary="' + encoded + '"'), MimeCageError);
  });
}

test('reject missing multipart form boundary', () => {
  assertMimeCageCode(() => parseContentType('multipart/form-data'), CODE.MULTIPART_BOUNDARY_MISSING);
});

test('accept exactly 70 character boundary', () => {
  const parsed = parseContentType('multipart/form-data; boundary=' + 'x'.repeat(70));
  assert.equal(parsed.boundary.length, 70);
});

test('boundary is capped at 70 characters', () => {
  assertMimeCageCode(() => parseContentType('multipart/form-data; boundary=' + 'x'.repeat(71)), CODE.MULTIPART_BOUNDARY_INVALID);
});

for (const type of ACTIVE_MIME_TYPES) {
  test('strict audit denies active type ' + type, () => {
    const report = auditContentType(type, 'strict');
    assert.equal(report.ok, false);
    assertHasCode(report, CODE.ACTIVE_TYPE);
  });
}

for (const type of EXECUTABLE_MIME_TYPES) {
  test('strict audit denies executable type ' + type, () => {
    const report = auditContentType(type, 'strict');
    assert.equal(report.ok, false);
    assertHasCode(report, CODE.EXECUTABLE_TYPE);
  });
}

for (const preset of ['strict', 'avatar', 'document', 'download']) {
  for (const type of ['text/html', 'application/xhtml+xml', 'image/svg+xml', 'text/xml', 'application/javascript', 'text/javascript', 'application/x-shockwave-flash']) {
    test('preset ' + preset + ' denies upload active MIME ' + type, () => {
      const report = auditContentType(type, preset, { nosniff: true });
      assert.equal(report.ok, false);
    });
  }
}

const strictAllowed = [
  'image/png',
  'image/jpeg',
  'image/gif',
  'image/webp',
  'image/avif',
  'image/bmp',
  'image/x-icon',
  'image/tiff',
  'application/pdf',
  'text/plain'
];

for (const type of strictAllowed) {
  test('strict audit allows declared safe type ' + type, () => {
    const report = auditContentType(type, 'strict');
    assert.equal(report.ok, true, codes(report).join(','));
  });
}

const strictRejected = ['application/zip', 'audio/mpeg', 'video/mp4', 'text/csv', 'application/json'];
for (const type of strictRejected) {
  test('strict audit rejects non-allowlisted type ' + type, () => {
    const report = auditContentType(type, 'strict');
    assert.equal(report.ok, false);
    assertHasCode(report, CODE.TYPE_NOT_ALLOWED);
  });
}

test('download audit requires nosniff when requested by policy', () => {
  const report = auditContentType('application/pdf', 'download');
  assert.equal(report.ok, false);
  assertHasCode(report, CODE.NOSNIFF_REQUIRED);
});

test('download audit accepts nosniff evidence', () => {
  const report = auditContentType('application/pdf', 'download', { nosniff: true });
  assert.equal(report.ok, true, codes(report).join(','));
});

test('audit converts parser exceptions into findings', () => {
  const report = auditContentType('text/html; charset=utf-7', 'download', { nosniff: true });
  assert.equal(report.ok, false);
  assertHasCode(report, CODE.CONTENT_TYPE_CHARSET_DANGEROUS);
});

test('audit report is deeply frozen', () => {
  assertDeepFrozen(auditContentType('image/png', 'strict'));
});

test('audit never freezes caller owned parse object', () => {
  const input = { type: 'image', subtype: 'png', parameters: { charset: 'utf-8' }, parameterOrder: ['charset'] };
  formatContentType(input);
  assert.equal(Object.isFrozen(input), false);
  assert.equal(Object.isFrozen(input.parameters), false);
});

test('prototype-like parameter names do not pollute objects', () => {
  const parsed = parseContentType('application/x-test; constructor=one; __proto__=two');
  assert.equal(parsed.parameters.constructor, 'one');
  assert.equal(parsed.parameters.__proto__, 'two');
  assert.equal({}.polluted, undefined);
});

test('wildcard policy allows a family only when configured', () => {
  const policy = createMimePolicy('download', { allowedTypes: ['image/*'], requireNosniff: false });
  assert.equal(auditContentType('image/png', policy).ok, true);
  assert.equal(auditContentType('text/plain', policy).ok, false);
});

test('header length cap rejects long values', () => {
  assertMimeCageCode(() => parseContentType('image/png; a=' + 'x'.repeat(2000), { maxLength: 1024 }), CODE.CONTENT_TYPE_TOO_LONG);
});

test('custom small header length cap is enforced', () => {
  assertMimeCageCode(() => parseContentType('image/png; charset=utf-8', { maxLength: 20 }), CODE.CONTENT_TYPE_TOO_LONG);
});

test('parameter count cap is enforced', () => {
  const parts = ['application/x-test'];
  for (let index = 0; index < 33; index += 1) parts.push('a' + index + '=b');
  assertMimeCageCode(() => parseContentType(parts.join('; ')), CODE.CONTENT_TYPE_INVALID);
});

test('input must be a string', () => {
  assertMimeCageCode(() => parseContentType(null), CODE.INVALID_INPUT);
});

test('format rejects malformed type input', () => {
  assertMimeCageCode(() => formatContentType({ type: 'bad type', subtype: 'png', parameters: {}, parameterOrder: [] }), CODE.CONTENT_TYPE_TYPE_INVALID);
});

test('format rejects duplicate normalized parameter names', () => {
  assertMimeCageCode(() => formatContentType({
    type: 'image',
    subtype: 'png',
    parameters: { A: '1', a: '2' },
    parameterOrder: ['A', 'a']
  }), CODE.CONTENT_TYPE_PARAMETER_DUPLICATE);
});

test('format rejects non-string parameter values', () => {
  assertMimeCageCode(() => formatContentType({
    type: 'image',
    subtype: 'png',
    parameters: { a: 1 },
    parameterOrder: ['a']
  }), CODE.CONTENT_TYPE_PARAMETER_VALUE_INVALID);
});

test('audit inputPreview neutralizes control text', () => {
  const report = auditContentType('image/png\n', 'strict');
  assert.equal(report.inputPreview.includes('\n'), false);
  assert.ok(report.inputPreview.includes('\\n'));
});
