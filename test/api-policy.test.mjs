import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ACTIVE_EXTENSIONS,
  ACTIVE_MIME_TYPES,
  CODE,
  DANGEROUS_CHARSETS,
  EXECUTABLE_EXTENSIONS,
  EXECUTABLE_MIME_TYPES,
  MAGIC_SIGNATURES,
  MIMECAGE_DEFAULT_POLICY,
  MIMECAGE_ERROR_CODES,
  MIMECAGE_SEVERITY,
  MIMECAGE_VERSION,
  MIME_POLICIES,
  MimeCageError,
  createMimePolicy,
  extensionChain,
  getPolicy,
  inspectFilename,
  neutralizeTerminal,
  sanitizeFilename
} from '../src/index.mjs';

function assertPolicyError(fn) {
  assert.throws(fn, (error) => error instanceof MimeCageError && error.code === CODE.INVALID_POLICY);
}

test('version is semantic release text', () => {
  assert.match(MIMECAGE_VERSION, /^\d+\.\d+\.\d+$/u);
});

test('error codes object is frozen and namespaced', () => {
  assert.equal(Object.isFrozen(MIMECAGE_ERROR_CODES), true);
  for (const value of Object.values(MIMECAGE_ERROR_CODES)) assert.equal(value.startsWith('MIMECAGE_'), true);
});

test('CODE aliases the public error code table', () => {
  assert.equal(CODE, MIMECAGE_ERROR_CODES);
});

test('severity constants are stable', () => {
  assert.deepEqual(MIMECAGE_SEVERITY, Object.freeze({ ERROR: 'error', WARNING: 'warning', INFO: 'info' }));
});

test('dangerous charset table includes all required XSS charsets', () => {
  for (const charset of ['utf-7', 'iso-2022-jp', 'hz-gb-2312']) assert.ok(DANGEROUS_CHARSETS.includes(charset));
});

test('active MIME table includes required XSS types', () => {
  for (const type of ['text/html', 'application/xhtml+xml', 'image/svg+xml', 'text/xml', 'application/javascript', 'text/javascript', 'application/x-shockwave-flash']) {
    assert.ok(ACTIVE_MIME_TYPES.includes(type), type);
  }
});

test('executable extension table includes common executable extensions', () => {
  for (const extension of ['exe', 'dll', 'bat', 'cmd', 'ps1', 'vbs', 'sh', 'php', 'jar', 'apk', 'wasm', 'class']) {
    assert.ok(EXECUTABLE_EXTENSIONS.includes(extension), extension);
  }
});

test('active extension table includes active markup and script extensions', () => {
  for (const extension of ['html', 'htm', 'svg', 'xhtml', 'js', 'mjs', 'swf', 'xml']) assert.ok(ACTIVE_EXTENSIONS.includes(extension), extension);
});

test('signature table exposes unique types and mime values', () => {
  assert.ok(MAGIC_SIGNATURES.length >= 30);
  assert.equal(new Set(MAGIC_SIGNATURES.map((item) => item.type)).size, MAGIC_SIGNATURES.length);
});

for (const name of ['strict', 'avatar', 'document', 'download']) {
  test('preset ' + name + ' exists and is deeply frozen', () => {
    const policy = getPolicy(name);
    assert.equal(policy.name, name);
    assert.equal(Object.isFrozen(policy), true);
    if (policy.allowedTypes !== null) assert.equal(Object.isFrozen(policy.allowedTypes), true);
    assert.equal(Object.isFrozen(policy.denyTypes), true);
  });
}

test('MIME_POLICIES table is frozen', () => {
  assert.equal(Object.isFrozen(MIME_POLICIES), true);
  assert.deepEqual(Object.keys(MIME_POLICIES).sort(), ['avatar', 'document', 'download', 'strict']);
});

test('default policy is strict', () => {
  assert.equal(MIMECAGE_DEFAULT_POLICY.name, 'strict');
});

test('strict preset requires magic, extension, and polyglot defenses', () => {
  const policy = getPolicy('strict');
  assert.equal(policy.requireMagicMatch, true);
  assert.equal(policy.requireExtensionMatch, true);
  assert.equal(policy.blockPolyglot, true);
  assert.equal(policy.blockExecutables, true);
  assert.equal(policy.blockActiveContent, true);
});

test('avatar preset permits exactly the required image family', () => {
  assert.deepEqual(getPolicy('avatar').allowedTypes, ['image/png', 'image/jpeg', 'image/webp', 'image/gif']);
});

test('document preset permits the required document family', () => {
  for (const type of ['application/pdf', 'text/plain', 'text/csv', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet']) {
    assert.ok(getPolicy('document').allowedTypes.includes(type), type);
  }
});

test('download preset requires attachment and nosniff', () => {
  const policy = getPolicy('download');
  assert.equal(policy.requireAttachment, true);
  assert.equal(policy.requireNosniff, true);
  assert.equal(policy.allowInline, false);
});

test('unknown preset is rejected', () => {
  assertPolicyError(() => getPolicy('missing'));
});

test('non-string preset is rejected', () => {
  assertPolicyError(() => getPolicy(null));
});

test('create policy can override numeric limits', () => {
  const policy = createMimePolicy('strict', { maxBytes: 1234, maxFindings: 0, polyglotWindowBytes: 512 });
  assert.equal(policy.maxBytes, 1234);
  assert.equal(policy.maxFindings, 0);
  assert.equal(policy.polyglotWindowBytes, 512);
});

test('create policy can override arrays immutably', () => {
  const input = ['image/png'];
  const policy = createMimePolicy('strict', { allowedTypes: input });
  assert.deepEqual(policy.allowedTypes, ['image/png']);
  assert.equal(Object.isFrozen(policy.allowedTypes), true);
  assert.notEqual(policy.allowedTypes, input);
});

test('create policy does not freeze caller override object', () => {
  const input = { maxBytes: 1024 };
  createMimePolicy('strict', input);
  assert.equal(Object.isFrozen(input), false);
});

test('create policy can use object-only form', () => {
  const policy = createMimePolicy({ maxBytes: 2048 });
  assert.equal(policy.maxBytes, 2048);
  assert.equal(policy.requireMagicMatch, true);
});

const invalidPolicies = [
  ['unknown key', { nope: true }],
  ['allowedTypes string', { allowedTypes: 'image/png' }],
  ['allowedTypes number', { allowedTypes: 4 }],
  ['denyTypes string', { denyTypes: 'text/html' }],
  ['bad mime', { allowedTypes: ['not-a-mime'] }],
  ['control mime', { allowedTypes: ['image/png\n'] }],
  ['bool maxBytes', { maxBytes: true }],
  ['zero maxBytes', { maxBytes: 0 }],
  ['negative maxBytes', { maxBytes: -1 }],
  ['fractional maxBytes', { maxBytes: 1.5 }],
  ['small maxHeaderLength', { maxHeaderLength: 3 }],
  ['large maxHeaderLength', { maxHeaderLength: 999999 }],
  ['negative maxFindings', { maxFindings: -1 }],
  ['fractional maxFindings', { maxFindings: 0.5 }],
  ['small filename cap', { maxFilenameBytes: 4 }],
  ['small polyglot window', { polyglotWindowBytes: 4 }],
  ['nonboolean magic', { requireMagicMatch: 'yes' }],
  ['nonboolean polyglot', { blockPolyglot: 1 }],
  ['nonboolean attachment', { requireAttachment: null }],
  ['overlong name', { name: 'x'.repeat(100) }],
  ['control name', { name: 'bad\nname' }]
];

for (const [name, input] of invalidPolicies) {
  test('invalid policy rejected ' + name, () => {
    assertPolicyError(() => createMimePolicy('strict', input));
  });
}

for (const key of ['__proto__', 'constructor', 'prototype']) {
  test('prototype pollution key rejected at top level ' + key, () => {
    const input = {};
    Object.defineProperty(input, key, { value: {}, enumerable: true });
    assertPolicyError(() => createMimePolicy('strict', input));
  });
}

test('nested prototype pollution key is rejected', () => {
  const nested = {};
  Object.defineProperty(nested, '__proto__', { value: { polluted: true }, enumerable: true });
  assertPolicyError(() => createMimePolicy('strict', { denyTypes: [nested] }));
  assert.equal({}.polluted, undefined);
});

test('MimeCageError carries typed fields', () => {
  const error = new MimeCageError(CODE.INVALID_INPUT, 'message', { key: 'value' }, 12);
  assert.equal(error.name, 'MimeCageError');
  assert.equal(error.code, CODE.INVALID_INPUT);
  assert.deepEqual(error.detail, { key: 'value' });
  assert.equal(error.offset, 12);
  assert.equal(error.toJSON().code, CODE.INVALID_INPUT);
});

test('MimeCageError omits non-integer offset', () => {
  const error = new MimeCageError(CODE.INVALID_INPUT, 'message');
  assert.equal(Number.isSafeInteger(error.offset), false);
});

const neutralizeCases = [
  ['plain', 'plain'],
  ['line\nfeed', 'line\\nfeed'],
  ['carriage\rreturn', 'carriage\\rreturn'],
  ['tab\ttext', 'tab\\ttext'],
  ['escape\u001b[31mred', 'escape\\x1b[31mred'],
  ['bell\u0007', 'bell\\x07'],
  ['c1\u0085', 'c1\\x85'],
  ['rtlo\u202e', 'rtlo\\u202e'],
  ['line separator\u2028', 'line separator\\u2028'],
  ['paragraph separator\u2029', 'paragraph separator\\u2029'],
  ['unicode é漢字', 'unicode é漢字']
];

for (const [input, expected] of neutralizeCases) {
  test('terminal neutralization ' + JSON.stringify(input), () => {
    assert.equal(neutralizeTerminal(input), expected);
  });
}

test('terminal neutralization accepts non-string values', () => {
  assert.equal(neutralizeTerminal(42), '42');
  assert.equal(neutralizeTerminal(null), 'null');
});

const chainCases = [
  ['file.txt', ['txt']],
  ['file.tar.gz', ['tar', 'gz']],
  ['invoice.pdf.exe', ['pdf', 'exe']],
  ['.hidden', []],
  ['no-extension', []],
  ['a/b/file.txt', ['txt']],
  ['a\\b\\file.txt', ['txt']],
  ['file.', []],
  ['file..exe', ['exe']]
];

for (const [filename, expected] of chainCases) {
  test('extension chain ' + filename, () => {
    assert.deepEqual(extensionChain(filename), expected);
  });
}

test('inspectFilename returns mutable internal findings rather than a frozen audit report', () => {
  const result = inspectFilename('invoice.pdf.exe');
  assert.equal(result.findings.some((item) => item.code === CODE.DOUBLE_EXTENSION), true);
  assert.equal(Object.isFrozen(result), false);
});

const sanitizeCases = [
  ['report.pdf', 'report.pdf'],
  ['../../evil.exe', '_evil.exe'],
  ['CON.txt', 'file-CON.txt'],
  ['hello world.txt', 'hello world.txt'],
  ['evil\u202eexe.jpg', 'evil_exe.jpg'],
  ['', 'file']
];

for (const [input, expectedUnicode] of sanitizeCases) {
  test('sanitize filename unicode output ' + JSON.stringify(input), () => {
    assert.equal(sanitizeFilename(input).unicode, expectedUnicode);
  });
}

test('sanitize filename preserves unicode only in unicode form', () => {
  const result = sanitizeFilename('漢字.txt');
  assert.equal(result.unicode, '漢字.txt');
  assert.equal(/[\u0080-\uffff]/u.test(result.ascii), false);
});

test('sanitize enforces byte cap', () => {
  const result = sanitizeFilename('é'.repeat(100) + '.txt', { maxBytes: 32 });
  assert.ok(new TextEncoder().encode(result.unicode).byteLength <= 32);
});
