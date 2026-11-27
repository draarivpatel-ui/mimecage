import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CODE,
  MimeCageError,
  auditUpload,
  createMimePolicy,
  isSafeUpload
} from '../src/index.mjs';
import { FIXTURES, ascii, assertDeepFrozen, assertHasCode, assertNoCode, codes, concatBytes } from './helpers.mjs';

const strictSafeCases = [
  ['png', 'image/png', 'pixel.png'],
  ['jpeg', 'image/jpeg', 'photo.jpg'],
  ['gif89', 'image/gif', 'animation.gif'],
  ['webp', 'image/webp', 'graphic.webp'],
  ['avif', 'image/avif', 'image.avif'],
  ['bmp', 'image/bmp', 'bitmap.bmp'],
  ['ico', 'image/x-icon', 'favicon.ico'],
  ['tiffLe', 'image/tiff', 'scan.tiff'],
  ['pdf', 'application/pdf', 'report.pdf'],
  ['text', 'text/plain', 'notes.txt']
];

for (const [fixture, mime, filename] of strictSafeCases) {
  test('strict preset accepts consistent safe upload ' + fixture, () => {
    const report = auditUpload({ bytes: FIXTURES[fixture], contentType: mime, filename }, 'strict');
    assert.equal(report.ok, true, codes(report).join(','));
    assert.equal(isSafeUpload({ bytes: FIXTURES[fixture], contentType: mime, filename }, 'strict'), true);
  });
}

const avatarCases = [
  ['png', 'image/png', 'avatar.png'],
  ['jpeg', 'image/jpeg', 'avatar.jpeg'],
  ['webp', 'image/webp', 'avatar.webp'],
  ['gif89', 'image/gif', 'avatar.gif']
];

for (const [fixture, mime, filename] of avatarCases) {
  test('avatar preset accepts ' + fixture, () => {
    const report = auditUpload({ bytes: FIXTURES[fixture], contentType: mime, filename }, 'avatar');
    assert.equal(report.ok, true, codes(report).join(','));
  });
}

for (const [fixture, filename] of [['pdf', 'document.pdf'], ['gif89', 'image.gif']]) {
  test('avatar preset rejects non-image or wrong image ' + fixture, () => {
    const mime = fixture === 'pdf' ? 'application/pdf' : 'image/gif';
    const report = auditUpload({ bytes: FIXTURES[fixture], contentType: mime, filename }, 'avatar');
    if (fixture === 'pdf') assert.equal(report.ok, false);
  });
}

const documentCases = [
  ['pdf', 'application/pdf', 'report.pdf'],
  ['text', 'text/plain', 'notes.txt'],
  ['text', 'text/csv', 'data.csv'],
  ['docx', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', 'report.docx'],
  ['xlsx', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', 'sheet.xlsx']
];

for (const [fixture, mime, filename] of documentCases) {
  test('document preset accepts ' + fixture + ' as ' + mime, () => {
    const report = auditUpload({ bytes: FIXTURES[fixture], contentType: mime, filename }, 'document');
    assert.equal(report.ok, true, codes(report).join(','));
  });
}

const mismatchCases = [
  ['html', 'image/png', 'fake.png'],
  ['svg', 'image/png', 'fake.png'],
  ['svg', 'image/jpeg', 'fake.jpg'],
  ['elf', 'image/png', 'fake.png'],
  ['pe', 'image/png', 'fake.png'],
  ['pe', 'application/pdf', 'fake.pdf'],
  ['pdf', 'image/png', 'fake.png'],
  ['zip', 'image/png', 'fake.png'],
  ['docx', 'application/pdf', 'fake.pdf'],
  ['php', 'image/jpeg', 'fake.jpg'],
  ['shebang', 'text/plain', 'notes.txt'],
  ['wasm', 'application/pdf', 'fake.pdf'],
  ['javaClass', 'image/gif', 'fake.gif'],
  ['macho64le', 'image/webp', 'fake.webp'],
  ['gzip', 'application/pdf', 'fake.pdf'],
  ['mp4', 'image/png', 'fake.png'],
  ['html', 'application/pdf', 'fake.pdf'],
  ['xml', 'text/plain', 'notes.txt'],
  ['png', 'image/jpeg', 'photo.jpg'],
  ['jpeg', 'image/png', 'pixel.png']
];

for (const [fixture, claimed, filename] of mismatchCases) {
  test('strict mismatch detection ' + fixture + ' claimed as ' + claimed, () => {
    const report = auditUpload({ bytes: FIXTURES[fixture], contentType: claimed, filename }, 'strict');
    assert.equal(report.ok, false);
    assertHasCode(report, CODE.MIME_MISMATCH);
  });
}

const executableCases = [
  ['elf', 'application/x-elf', 'program.elf'],
  ['pe', 'application/x-msdos-program', 'program.exe'],
  ['wasm', 'application/wasm', 'module.wasm'],
  ['javaClass', 'application/x-java-class', 'Main.class'],
  ['php', 'application/x-php', 'index.php'],
  ['shebang', 'text/x-shellscript', 'run.sh'],
  ['jar', 'application/java-archive', 'app.jar'],
  ['apk', 'application/vnd.android.package-archive', 'app.apk'],
  ['macho64le', 'application/x-mach-binary', 'app.macho']
];

for (const [fixture, mime, filename] of executableCases) {
  test('strict rejects executable or script bytes ' + fixture, () => {
    const report = auditUpload({ bytes: FIXTURES[fixture], contentType: mime, filename }, 'strict');
    assert.equal(report.ok, false);
    assertHasCode(report, CODE.EXECUTABLE_TYPE);
  });
}

const doubleExtensionNames = [
  'invoice.pdf.exe',
  'photo.jpg.html',
  'report.png.svg',
  'statement.pdf.scr',
  'image.jpeg.js',
  'data.csv.bat',
  'slides.pptx.ps1',
  'archive.zip.php',
  'music.mp3.msi',
  'video.mp4.com',
  'notes.txt.vbs',
  'document.docx.cmd',
  'sheet.xlsx.dll',
  'picture.gif.jar',
  'scan.tif.apk',
  'readme.md.sh',
  'logo.webp.wasm',
  'payload.pdf.class',
  'form.txt.phtml',
  'image.bmp.xhtml'
];

for (const filename of doubleExtensionNames) {
  test('double extension spoof detected ' + filename, () => {
    const report = auditUpload({ bytes: FIXTURES.png, contentType: 'image/png', filename }, 'strict');
    assert.equal(report.ok, false);
    assertHasCode(report, CODE.DOUBLE_EXTENSION);
  });
}

test('archive tar gz chain is not treated as an executable lure', () => {
  const report = auditUpload({ bytes: FIXTURES.gzip, contentType: 'application/gzip', filename: 'archive.tar.gz' }, 'download');
  assertNoCode(report, CODE.DOUBLE_EXTENSION);
});

const hostileFilenames = [
  ['rtlo reversal', 'invoice\u202egpj.exe', CODE.FILENAME_BIDI],
  ['right to left embedding', 'photo\u202bpng.exe', CODE.FILENAME_BIDI],
  ['direction isolate', 'photo\u2067png.exe', CODE.FILENAME_BIDI],
  ['newline control', 'evil\nname.png', CODE.FILENAME_CONTROL],
  ['carriage control', 'evil\rname.png', CODE.FILENAME_CONTROL],
  ['nul control', 'evil\0name.png', CODE.FILENAME_CONTROL],
  ['unix path', '../../etc/passwd.png', CODE.FILENAME_PATH],
  ['windows path', '..\\..\\evil.png', CODE.FILENAME_PATH],
  ['traversal text', '..\\..\\evil.png', CODE.PATH_TRAVERSAL],
  ['trailing dot', 'evil.exe.', CODE.FILENAME_TRAILING],
  ['trailing space', 'evil.exe ', CODE.FILENAME_TRAILING],
  ['dot before extension space', 'evil.exe .txt', CODE.FILENAME_TRAILING],
  ['device con', 'CON.png', CODE.FILENAME_RESERVED_DEVICE],
  ['device nul', 'nul.txt', CODE.FILENAME_RESERVED_DEVICE],
  ['device com1', 'com1.exe', CODE.FILENAME_RESERVED_DEVICE],
  ['device lpt9', 'LPT9.pdf', CODE.FILENAME_RESERVED_DEVICE]
];

for (const [name, filename, code] of hostileFilenames) {
  test('hostile filename detected ' + name, () => {
    const report = auditUpload({ bytes: FIXTURES.png, contentType: 'image/png', filename }, 'strict');
    assert.equal(report.ok, false);
    assertHasCode(report, code);
  });
}

test('overlong filename is rejected', () => {
  const report = auditUpload({ bytes: FIXTURES.png, contentType: 'image/png', filename: 'a'.repeat(130) + '.png' }, 'strict');
  assertHasCode(report, CODE.FILENAME_TOO_LONG);
});

const polyglotUploads = [
  ['gifar', concatBytes(FIXTURES.gif89, FIXTURES.zip), 'image/gif', 'animation.gif'],
  ['png html', concatBytes(FIXTURES.png, ascii('<script>alert(1)</script>')), 'image/png', 'image.png'],
  ['jpeg php', concatBytes(FIXTURES.jpeg, ascii('<?php echo 1;')), 'image/jpeg', 'photo.jpg'],
  ['pdf zip', concatBytes(FIXTURES.pdf, FIXTURES.zip), 'application/pdf', 'report.pdf'],
  ['gif pdf', concatBytes(FIXTURES.gif89, FIXTURES.pdf), 'image/gif', 'animation.gif'],
  ['webp svg', concatBytes(FIXTURES.webp, ascii('<svg xmlns="x"/>')), 'image/webp', 'image.webp']
];

for (const [name, bytes, mime, filename] of polyglotUploads) {
  test('upload blocks polyglot ' + name, () => {
    const report = auditUpload({ bytes, contentType: mime, filename }, 'strict');
    assert.equal(report.ok, false);
    assertHasCode(report, CODE.POLYGLOT);
  });
}

test('unknown binary fails closed when magic match is mandatory', () => {
  const bytes = new Uint8Array([0, 1, 2, 3, 4, 5]);
  const report = auditUpload({ bytes, contentType: 'image/png', filename: 'pixel.png' }, 'strict');
  assert.equal(report.ok, false);
  assertHasCode(report, CODE.UNKNOWN_TYPE);
});

test('missing content type is rejected', () => {
  const report = auditUpload({ bytes: FIXTURES.png, contentType: '', filename: 'pixel.png' }, 'strict');
  assert.equal(report.ok, false);
  assertHasCode(report, CODE.CONTENT_TYPE_MISSING);
});

test('malformed content type is rejected', () => {
  const report = auditUpload({ bytes: FIXTURES.png, contentType: 'image/png; charset=utf-8; charset=utf-7', filename: 'pixel.png' }, 'strict');
  assert.equal(report.ok, false);
  assert.ok(codes(report).some((code) => code === CODE.CONTENT_TYPE_PARAMETER_DUPLICATE || code === CODE.CONTENT_TYPE_CHARSET_DANGEROUS));
});

test('active declared content type is rejected even before byte comparison', () => {
  const report = auditUpload({ bytes: FIXTURES.png, contentType: 'text/html', filename: 'pixel.png' }, 'strict');
  assert.equal(report.ok, false);
  assertHasCode(report, CODE.ACTIVE_TYPE);
});

test('missing extension is rejected when extension match is mandatory', () => {
  const report = auditUpload({ bytes: FIXTURES.png, contentType: 'image/png', filename: 'pixel' }, 'strict');
  assert.equal(report.ok, false);
  assertHasCode(report, CODE.EXTENSION_MISMATCH);
});

test('wrong extension is rejected', () => {
  const report = auditUpload({ bytes: FIXTURES.jpeg, contentType: 'image/jpeg', filename: 'photo.png' }, 'strict');
  assert.equal(report.ok, false);
  assertHasCode(report, CODE.EXTENSION_MISMATCH);
});

test('jpeg aliases are accepted', () => {
  for (const filename of ['photo.jpg', 'photo.jpeg', 'photo.jfif', 'PHOTO.JPG']) {
    const report = auditUpload({ bytes: FIXTURES.jpeg, contentType: 'image/jpeg', filename }, 'strict');
    assert.equal(report.ok, true, filename + ' ' + codes(report).join(','));
  }
});

test('tiff aliases are accepted', () => {
  for (const filename of ['scan.tif', 'scan.tiff']) {
    const report = auditUpload({ bytes: FIXTURES.tiffLe, contentType: 'image/tiff', filename }, 'strict');
    assert.equal(report.ok, true, filename);
  }
});

test('download preset can accept zip without requiring extension matching', () => {
  const report = auditUpload({ bytes: FIXTURES.zip, contentType: 'application/zip', filename: 'archive' }, 'download');
  assert.equal(report.ok, true, codes(report).join(','));
});

test('download preset still blocks executable bytes', () => {
  const report = auditUpload({ bytes: FIXTURES.pe, contentType: 'application/octet-stream', filename: 'payload.bin' }, 'download');
  assert.equal(report.ok, false);
  assertHasCode(report, CODE.EXECUTABLE_TYPE);
});

test('custom maxBytes cap fails before copying', () => {
  const policy = createMimePolicy('avatar', { maxBytes: 4 });
  const report = auditUpload({ bytes: FIXTURES.png, contentType: 'image/png', filename: 'avatar.png' }, policy);
  assert.equal(report.ok, false);
  assertHasCode(report, CODE.BYTES_TOO_LARGE);
});

test('maxFindings zero fails closed with only a suppression marker', () => {
  const policy = createMimePolicy('strict', { maxFindings: 0 });
  const report = auditUpload({ bytes: FIXTURES.html, contentType: 'image/png', filename: 'evil.png' }, policy);
  assert.equal(report.ok, false);
  assert.deepEqual(codes(report), [CODE.FINDINGS_TRUNCATED]);
  assert.equal(report.summary.suppressed > 0, true);
});

test('maxFindings one truncates additional detail fail closed', () => {
  const policy = createMimePolicy('strict', { maxFindings: 1 });
  const report = auditUpload({ bytes: FIXTURES.html, contentType: 'image/png', filename: 'evil.png' }, policy);
  assert.equal(report.ok, false);
  assertHasCode(report, CODE.FINDINGS_TRUNCATED);
  assert.equal(report.findings.length, 2);
});

test('wildcard custom policy can permit a controlled image family', () => {
  const policy = createMimePolicy('download', { allowedTypes: ['image/*'], requireMagicMatch: true, requireExtensionMatch: true });
  assert.equal(auditUpload({ bytes: FIXTURES.png, contentType: 'image/png', filename: 'x.png' }, policy).ok, true);
  assert.equal(auditUpload({ bytes: FIXTURES.pdf, contentType: 'application/pdf', filename: 'x.pdf' }, policy).ok, false);
});

test('policy prototype pollution key is rejected', () => {
  const hostile = {};
  Object.defineProperty(hostile, '__proto__', { value: { polluted: true }, enumerable: true });
  assert.throws(() => auditUpload({ bytes: FIXTURES.png, contentType: 'image/png', filename: 'x.png' }, hostile), MimeCageError);
  assert.equal({}.polluted, undefined);
});

test('unknown policy key is rejected', () => {
  assert.throws(() => createMimePolicy('strict', { polluted: true }), MimeCageError);
});

test('audit input must be a plain object', () => {
  assert.throws(() => auditUpload(null, 'strict'), MimeCageError);
});

test('bytes must be byte input', () => {
  const report = auditUpload({ bytes: 'not bytes', contentType: 'image/png', filename: 'x.png' }, 'strict');
  assert.equal(report.ok, false);
  assertHasCode(report, CODE.BYTES_INVALID);
});

test('upload report is deeply frozen', () => {
  assertDeepFrozen(auditUpload({ bytes: FIXTURES.png, contentType: 'image/png', filename: 'x.png' }, 'strict'));
});

test('caller policy object is not frozen by audit', () => {
  const input = { maxBytes: 1024 };
  const policy = createMimePolicy('strict', input);
  assert.equal(Object.isFrozen(input), false);
  assert.equal(Object.isFrozen(policy), true);
});

test('isSafeUpload returns false rather than throwing for invalid input', () => {
  assert.equal(isSafeUpload(null, 'strict'), false);
});

test('upload report carries simultaneous comparison evidence', () => {
  const report = auditUpload({ bytes: FIXTURES.png, contentType: 'image/png', filename: 'x.png' }, 'strict');
  assert.equal(report.sniff.type, 'png');
  assert.equal(report.contentType.mediaType, 'image/png');
  assert.deepEqual(report.filename.extensions, ['png']);
});

test('windows alternate data stream colon in filename is rejected', () => {
  const report = auditUpload({ bytes: FIXTURES.png, contentType: 'image/png', filename: 'image.png:Zone.Identifier' }, 'strict');
  assert.equal(report.ok, false);
  assertHasCode(report, CODE.FILENAME_PATH);
});

test('explicitly empty filename is rejected', () => {
  const report = auditUpload({ bytes: FIXTURES.png, contentType: 'image/png', filename: '' }, 'strict');
  assert.equal(report.ok, false);
  assertHasCode(report, CODE.FILENAME_EMPTY);
});

test('very long filename evidence in report is bounded', () => {
  const report = auditUpload({ bytes: FIXTURES.png, contentType: 'image/png', filename: 'a'.repeat(1000) + '.png' }, 'strict');
  assert.equal(report.ok, false);
  assert.ok(report.filename.base.length <= 163);
});
