import assert from 'node:assert/strict';

export function ascii(value) {
  return new Uint8Array(Buffer.from(value, 'ascii'));
}



export function utf8(value) {
  return new Uint8Array(Buffer.from(value, 'utf8'));
}

export function concatBytes(...parts) {
  const arrays = parts.map((part) => typeof part === 'string' ? ascii(part) : part instanceof Uint8Array ? part : new Uint8Array(part));
  const size = arrays.reduce((total, part) => total + part.byteLength, 0);
  const output = new Uint8Array(size);
  let offset = 0;
  for (const part of arrays) {
    output.set(part, offset);
    offset += part.byteLength;
  }
  return output;
}

export function padded(prefix, size, fill = 0) {
  const output = new Uint8Array(size);
  output.set(prefix instanceof Uint8Array ? prefix : ascii(prefix), 0);
  if (fill !== 0) output.fill(fill, prefix.length);
  return output;
}

function makeTar() {
  const output = new Uint8Array(512);
  output.set(ascii('ustar'), 257);
  return output;
}

function makePe() {
  const output = new Uint8Array(128);
  output[0] = 0x4d;
  output[1] = 0x5a;
  output[60] = 0x40;
  output.set([0x50, 0x45, 0, 0], 0x40);
  output.set(ascii('This program cannot be run'), 80);
  return output;
}

function zipWith(marker) {
  return concatBytes([0x50, 0x4b, 0x03, 0x04], new Uint8Array(16), marker);
}

export const FIXTURES = Object.freeze({
  png: new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0]),
  jpeg: new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0, 0x10, 0x4a, 0x46, 0x49, 0x46]),
  gif87: ascii('GIF87a'),
  gif89: ascii('GIF89a'),
  webp: concatBytes('RIFF', [4, 0, 0, 0], 'WEBP'),
  avif: concatBytes([0, 0, 0, 0x18], 'ftypavif'),
  heif: concatBytes([0, 0, 0, 0x18], 'ftypheic'),
  mp4: concatBytes([0, 0, 0, 0x18], 'ftypisom'),
  bmp: ascii('BM'),
  ico: new Uint8Array([0, 0, 1, 0]),
  tiffLe: new Uint8Array([0x49, 0x49, 0x2a, 0]),
  tiffBe: new Uint8Array([0x4d, 0x4d, 0, 0x2a]),
  pdf: ascii('%PDF-1.7\n'),
  zip: new Uint8Array([0x50, 0x4b, 0x03, 0x04, 0, 0, 0, 0]),
  zipEmpty: new Uint8Array([0x50, 0x4b, 0x05, 0x06, 0, 0]),
  docx: zipWith('word/document.xml'),
  xlsx: zipWith('xl/workbook.xml'),
  pptx: zipWith('ppt/presentation.xml'),
  jar: zipWith('META-INF/MANIFEST.MF'),
  apk: zipWith('AndroidManifest.xml'),
  gzip: new Uint8Array([0x1f, 0x8b, 0x08, 0]),
  bzip2: ascii('BZh9'),
  xz: new Uint8Array([0xfd, 0x37, 0x7a, 0x58, 0x5a, 0]),
  zstd: new Uint8Array([0x28, 0xb5, 0x2f, 0xfd]),
  sevenZ: new Uint8Array([0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]),
  tar: makeTar(),
  rar4: new Uint8Array([0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0]),
  rar5: new Uint8Array([0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 1]),
  mp3Id3: ascii('ID3'),
  mp3Frame: new Uint8Array([0xff, 0xfb, 0x90, 0]),
  webm: new Uint8Array([0x1a, 0x45, 0xdf, 0xa3]),
  ogg: ascii('OggS'),
  wav: concatBytes('RIFF', [4, 0, 0, 0], 'WAVE'),
  flac: ascii('fLaC'),
  wasm: new Uint8Array([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0]),
  elf: new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0]),
  macho32be: new Uint8Array([0xfe, 0xed, 0xfa, 0xce]),
  macho64be: new Uint8Array([0xfe, 0xed, 0xfa, 0xcf]),
  macho32le: new Uint8Array([0xce, 0xfa, 0xed, 0xfe]),
  macho64le: new Uint8Array([0xcf, 0xfa, 0xed, 0xfe]),
  pe: makePe(),
  javaClass: new Uint8Array([0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 61]),
  sqlite: concatBytes('SQLite format 3', [0]),
  text: ascii('plain text\n'),
  utf16le: concatBytes([0xff, 0xfe], [0x68, 0, 0x69, 0]),
  utf16be: concatBytes([0xfe, 0xff], [0, 0x68, 0, 0x69]),
  html: ascii('<!doctype html><title>x</title>'),
  svg: ascii('<svg xmlns="http://www.w3.org/2000/svg"></svg>'),
  xml: ascii('<?xml version="1.0"?><root/>'),
  php: ascii('<?php echo 1;'),
  shebang: ascii('#!/bin/sh\necho test\n')
});

export function codes(report) {
  return report.findings.map((item) => item.code);
}

export function assertHasCode(report, code) {
  assert.ok(codes(report).includes(code), 'expected report to contain ' + code + ', got ' + codes(report).join(','));
}

export function assertNoCode(report, code) {
  assert.ok(!codes(report).includes(code), 'expected report not to contain ' + code);
}

export function assertDeepFrozen(value, seen = new Set()) {
  if (value === null || typeof value !== 'object' || value instanceof Uint8Array) return;
  if (seen.has(value)) return;
  seen.add(value);
  assert.equal(Object.isFrozen(value), true, 'object is not frozen');
  for (const key of Object.keys(value)) assertDeepFrozen(value[key], seen);
}
