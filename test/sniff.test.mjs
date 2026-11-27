import test from 'node:test';
import assert from 'node:assert/strict';
import { CODE, MAGIC_SIGNATURES, MimeCageError, sniffBytes } from '../src/index.mjs';
import { FIXTURES, ascii, assertDeepFrozen, concatBytes, utf8 } from './helpers.mjs';

const fixtureCases = [
  ['png', 'png', 'image/png'],
  ['jpeg', 'jpeg', 'image/jpeg'],
  ['gif87', 'gif', 'image/gif'],
  ['gif89', 'gif', 'image/gif'],
  ['webp', 'webp', 'image/webp'],
  ['avif', 'avif', 'image/avif'],
  ['heif', 'heif', 'image/heif'],
  ['mp4', 'mp4', 'video/mp4'],
  ['bmp', 'bmp', 'image/bmp'],
  ['ico', 'ico', 'image/x-icon'],
  ['tiffLe', 'tiff', 'image/tiff'],
  ['tiffBe', 'tiff', 'image/tiff'],
  ['pdf', 'pdf', 'application/pdf'],
  ['zip', 'zip', 'application/zip'],
  ['zipEmpty', 'zip', 'application/zip'],
  ['docx', 'docx', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'],
  ['xlsx', 'xlsx', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'],
  ['pptx', 'pptx', 'application/vnd.openxmlformats-officedocument.presentationml.presentation'],
  ['jar', 'jar', 'application/java-archive'],
  ['apk', 'apk', 'application/vnd.android.package-archive'],
  ['gzip', 'gzip', 'application/gzip'],
  ['bzip2', 'bzip2', 'application/x-bzip2'],
  ['xz', 'xz', 'application/x-xz'],
  ['zstd', 'zstd', 'application/zstd'],
  ['sevenZ', '7z', 'application/x-7z-compressed'],
  ['tar', 'tar', 'application/x-tar'],
  ['rar4', 'rar', 'application/vnd.rar'],
  ['rar5', 'rar', 'application/vnd.rar'],
  ['mp3Id3', 'mp3', 'audio/mpeg'],
  ['mp3Frame', 'mp3', 'audio/mpeg'],
  ['webm', 'webm', 'video/webm'],
  ['ogg', 'ogg', 'application/ogg'],
  ['wav', 'wav', 'audio/wav'],
  ['flac', 'flac', 'audio/flac'],
  ['wasm', 'wasm', 'application/wasm'],
  ['elf', 'elf', 'application/x-elf'],
  ['macho32be', 'macho', 'application/x-mach-binary'],
  ['macho64be', 'macho', 'application/x-mach-binary'],
  ['macho32le', 'macho', 'application/x-mach-binary'],
  ['macho64le', 'macho', 'application/x-mach-binary'],
  ['pe', 'pe', 'application/x-msdos-program'],
  ['javaClass', 'java-class', 'application/x-java-class'],
  ['sqlite', 'sqlite', 'application/vnd.sqlite3'],
  ['text', 'text', 'text/plain'],
  ['utf16le', 'text', 'text/plain'],
  ['utf16be', 'text', 'text/plain'],
  ['html', 'html', 'text/html'],
  ['svg', 'svg', 'image/svg+xml'],
  ['xml', 'xml', 'application/xml'],
  ['php', 'php', 'application/x-php'],
  ['shebang', 'shebang', 'text/x-shellscript']
];

for (const [fixtureName, expectedType, expectedMime] of fixtureCases) {
  test('magic signature detects ' + fixtureName, () => {
    const result = sniffBytes(FIXTURES[fixtureName]);
    assert.equal(result.type, expectedType);
    assert.equal(result.mime, expectedMime);
    assert.equal(result.recognized, true);
    assert.equal(result.matches[0].offset, 0);
  });
}

test('signature metadata covers at least 30 real formats', () => {
  assert.ok(MAGIC_SIGNATURES.length >= 30);
  assert.ok(new Set(MAGIC_SIGNATURES.map((item) => item.type)).size >= 30);
});

test('signature metadata is frozen', () => {
  assert.equal(Object.isFrozen(MAGIC_SIGNATURES), true);
  assert.equal(Object.isFrozen(MAGIC_SIGNATURES[0]), true);
  assert.equal(Object.isFrozen(MAGIC_SIGNATURES[0].extensions), true);
});

const ftypBrands = [
  ['avif', 'avif'],
  ['avis', 'avif'],
  ['heic', 'heif'],
  ['heix', 'heif'],
  ['hevc', 'heif'],
  ['hevx', 'heif'],
  ['mif1', 'heif'],
  ['msf1', 'heif'],
  ['isom', 'mp4'],
  ['iso2', 'mp4'],
  ['mp41', 'mp4'],
  ['mp42', 'mp4']
];

for (const [brand, expected] of ftypBrands) {
  test('ISO BMFF brand ' + brand + ' detects ' + expected, () => {
    const result = sniffBytes(concatBytes([0, 0, 0, 0x18], 'ftyp' + brand));
    assert.equal(result.type, expected);
  });
}

const markupPrefixes = [
  ['<!doctype html>', 'html'],
  ['<!DOCTYPE HTML>', 'html'],
  ['<html><body>x</body></html>', 'html'],
  ['<script>alert(1)</script>', 'html'],
  ['<iframe src="x"></iframe>', 'html'],
  ['<svg xmlns="http://www.w3.org/2000/svg"/>', 'svg'],
  ['<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"/>', 'svg'],
  ['<?xml version="1.0"?><root/>', 'xml'],
  ['<?php echo 1;', 'php'],
  ['  <html>x</html>', 'html'],
  ['\n\t<script>x</script>', 'html'],
  ['\ufeff<html>x</html>', 'html']
];

for (const [input, expected] of markupPrefixes) {
  test('markup prefix detects ' + expected + ' for ' + JSON.stringify(input.slice(0, 18)), () => {
    assert.equal(sniffBytes(utf8(input)).type, expected);
  });
}

const unknownInputs = [
  new Uint8Array([]),
  new Uint8Array([0]),
  new Uint8Array([1, 2, 3, 4]),
  new Uint8Array([0xff, 0x00, 0xff, 0x00]),
  new Uint8Array([0x89, 0x50, 0x4e]),
  new Uint8Array([0x50, 0x4b, 0x03]),
  new Uint8Array([0x37, 0x7a, 0xbc]),
  new Uint8Array([0xde, 0xad, 0xbe, 0xef])
];

for (const [index, input] of unknownInputs.entries()) {
  test('short or binary input stays unrecognized or empty ' + index, () => {
    const result = sniffBytes(input);
    assert.equal(result.recognized, false);
    assert.ok(result.type === 'unknown' || result.type === 'empty');
  });
}

const textInputs = [
  'hello world',
  'comma,separated,values\n1,2,3\n',
  '{"json":true}',
  '# markdown title',
  'line one\r\nline two\r\n',
  'tab\tseparated',
  'form feed\ftext',
  'unicode text é漢字',
  ''
];

for (const [index, input] of textInputs.entries()) {
  test('plain text classification case ' + index, () => {
    if (input === '') return;
    const result = sniffBytes(utf8(input));
    assert.equal(result.type, 'text');
  });
}

test('invalid utf8 bytes are not classified as utf8 text', () => {
  assert.equal(sniffBytes(new Uint8Array([0xc3, 0x28])).type, 'unknown');
});

test('nul bytes are not classified as utf8 text', () => {
  assert.equal(sniffBytes(concatBytes('abc', [0], 'def')).type, 'unknown');
});

test('vertical control bytes are not classified as utf8 text', () => {
  assert.equal(sniffBytes(concatBytes('abc', [0x0b], 'def')).type, 'unknown');
});

test('unicode replacement is not accepted for invalid utf8', () => {
  assert.equal(sniffBytes(new Uint8Array([0x80, 0x80, 0x80])).type, 'unknown');
});

const polyglotCases = [
  ['gifar gif plus zip', concatBytes(FIXTURES.gif89, ascii('x'), FIXTURES.zip), 'zip'],
  ['png plus script', concatBytes(FIXTURES.png, ascii('<script>alert(1)</script>')), 'html-script'],
  ['png plus html', concatBytes(FIXTURES.png, ascii('<html><body>x</body></html>')), 'html-tag'],
  ['png plus svg', concatBytes(FIXTURES.png, ascii('<svg xmlns="x"/>')), 'svg'],
  ['png plus php', concatBytes(FIXTURES.png, ascii('<?php echo 1;')), 'php'],
  ['jpeg plus php', concatBytes(FIXTURES.jpeg, ascii('<?php echo 1;')), 'php'],
  ['jpeg plus zip', concatBytes(FIXTURES.jpeg, FIXTURES.zip), 'zip'],
  ['jpeg plus script', concatBytes(FIXTURES.jpeg, ascii('<script>alert(1)</script>')), 'html-script'],
  ['gif plus script', concatBytes(FIXTURES.gif89, ascii('<script>alert(1)</script>')), 'html-script'],
  ['pdf plus zip', concatBytes(FIXTURES.pdf, FIXTURES.zip), 'zip'],
  ['pdf with gif preamble', concatBytes(FIXTURES.gif89, FIXTURES.pdf), 'pdf'],
  ['bmp plus iframe', concatBytes(FIXTURES.bmp, ascii('<iframe src="x"></iframe>')), 'iframe'],
  ['webp plus doctype', concatBytes(FIXTURES.webp, ascii('<!doctype html>')), 'doctype'],
  ['wav plus elf', concatBytes(FIXTURES.wav, FIXTURES.elf), 'elf'],
  ['flac plus wasm', concatBytes(FIXTURES.flac, FIXTURES.wasm), 'wasm'],
  ['mp3 plus java class', concatBytes(FIXTURES.mp3Id3, FIXTURES.javaClass), 'java-class'],
  ['text plus script', concatBytes(ascii('hello '), ascii('<script>alert(1)</script>')), 'html-script'],
  ['png plus macho', concatBytes(FIXTURES.png, FIXTURES.macho64le), 'macho']
];

for (const [name, input, embeddedType] of polyglotCases) {
  test('polyglot detector finds embedded ' + name, () => {
    const result = sniffBytes(input);
    assert.equal(result.polyglot.detected, true);
    assert.ok(result.polyglot.findings.some((item) => item.type === embeddedType), JSON.stringify(result.polyglot.findings));
  });
}

test('polyglot detector finds embedded pe only with pe context', () => {
  const result = sniffBytes(concatBytes(FIXTURES.jpeg, FIXTURES.pe));
  assert.equal(result.polyglot.detected, true);
  assert.ok(result.polyglot.findings.some((item) => item.type === 'pe'));
});

test('bare mz text inside jpeg does not count as pe without context', () => {
  const result = sniffBytes(concatBytes(FIXTURES.jpeg, ascii('MZ')));
  assert.equal(result.polyglot.findings.some((item) => item.type === 'pe'), false);
});

test('polyglot offset is exact', () => {
  const input = concatBytes(FIXTURES.png, ascii('abcd'), FIXTURES.zip);
  const result = sniffBytes(input);
  const zip = result.polyglot.findings.find((item) => item.type === 'zip');
  assert.equal(zip.offset, FIXTURES.png.length + 4);
});

test('trailer window finds a payload near the end of a large file', () => {
  const filler = new Uint8Array(5000);
  filler.fill(0x41);
  const input = concatBytes(FIXTURES.png, filler, ascii('<script>alert(1)</script>'));
  const result = sniffBytes(input);
  assert.equal(result.polyglot.detected, true);
  assert.equal(result.polyglot.findings[0].region, 'trailer');
});

test('payload beyond header and trailer windows is not reported', () => {
  const before = new Uint8Array(5000);
  const after = new Uint8Array(5000);
  before.fill(0x41);
  after.fill(0x41);
  const input = concatBytes(FIXTURES.png, before, ascii('<script>alert(1)</script>'), after);
  const result = sniffBytes(input, { polyglotWindowBytes: 512 });
  assert.equal(result.polyglot.detected, false);
});

test('ordinary html is not called a polyglot for its own markup', () => {
  const result = sniffBytes(ascii('<html><script>alert(1)</script></html>'));
  assert.equal(result.type, 'html');
  assert.equal(result.polyglot.detected, false);
});

test('ordinary svg is not called a polyglot for its own markup', () => {
  const result = sniffBytes(FIXTURES.svg);
  assert.equal(result.polyglot.detected, false);
});

test('ordinary zip container does not flag additional zip records', () => {
  const result = sniffBytes(concatBytes(FIXTURES.zip, FIXTURES.zip));
  assert.equal(result.polyglot.detected, false);
});

test('docx result includes zip as a container match', () => {
  const result = sniffBytes(FIXTURES.docx);
  assert.equal(result.type, 'docx');
  assert.ok(result.matches.some((item) => item.type === 'zip'));
});

test('apk result includes zip as a container match', () => {
  const result = sniffBytes(FIXTURES.apk);
  assert.equal(result.type, 'apk');
  assert.ok(result.matches.some((item) => item.type === 'zip'));
});

test('sniff result is deeply frozen', () => {
  assertDeepFrozen(sniffBytes(FIXTURES.png));
});

test('input is copied only after the pre-copy cap passes', () => {
  assert.throws(() => sniffBytes(new Uint8Array(5), { maxBytes: 4 }), (error) => error instanceof MimeCageError && error.code === CODE.BYTES_TOO_LARGE);
});

test('non-byte input is rejected', () => {
  assert.throws(() => sniffBytes('abc'), (error) => error instanceof MimeCageError && error.code === CODE.BYTES_INVALID);
});

test('maximum byte cap accepts exact boundary', () => {
  const input = new Uint8Array(FIXTURES.png.length);
  input.set(FIXTURES.png);
  assert.equal(sniffBytes(input, { maxBytes: input.length }).type, 'png');
});

test('maximum byte cap rejects one byte over boundary', () => {
  assert.throws(() => sniffBytes(FIXTURES.png, { maxBytes: FIXTURES.png.length - 1 }), MimeCageError);
});

test('polyglot window floor still scans tiny inputs', () => {
  const result = sniffBytes(concatBytes(FIXTURES.png, FIXTURES.zip), { polyglotWindowBytes: 16 });
  assert.equal(result.polyglot.detected, true);
});

test('riff with wrong form type is not webp or wav', () => {
  const result = sniffBytes(concatBytes('RIFF', [4, 0, 0, 0], 'XXXX'));
  assert.notEqual(result.type, 'webp');
  assert.notEqual(result.type, 'wav');
});

test('rar wrong version byte is not rar', () => {
  assert.notEqual(sniffBytes(new Uint8Array([0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 2])).type, 'rar');
});

test('bzip2 wrong block digit is not bzip2', () => {
  assert.notEqual(sniffBytes(ascii('BZh0')).type, 'bzip2');
});

test('tar signature must be at ustar offset', () => {
  assert.notEqual(sniffBytes(ascii('ustar')).type, 'tar');
});

test('sqlite requires nul terminator', () => {
  assert.notEqual(sniffBytes(ascii('SQLite format 3x')).type, 'sqlite');
});

test('pe detection beats plain text for mz fixture', () => {
  assert.equal(sniffBytes(FIXTURES.pe).type, 'pe');
});

for (const padding of [129, 200, 511]) {
  test('browser-style whitespace padded html is recognized at padding ' + padding, () => {
    const input = concatBytes(ascii(' '.repeat(padding)), ascii('<html>x</html>'));
    assert.equal(sniffBytes(input).type, 'html');
  });
}

for (const tag of ['<body>x</body>', '<head><title>x</title></head>', '<table><tr></tr></table>', '<div>x</div>', '<span>x</span>']) {
  test('additional active html start tag detected ' + tag.slice(0, 12), () => {
    assert.equal(sniffBytes(ascii(tag)).type, 'html');
  });
}
