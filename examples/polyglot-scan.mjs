import { auditUpload, sniffBytes } from '../src/index.mjs';

const gifHeader = new Uint8Array([0x47, 0x49, 0x46, 0x38, 0x39, 0x61]);
const zipSignature = new Uint8Array([0x50, 0x4b, 0x03, 0x04]);
const gifar = new Uint8Array(gifHeader.length + zipSignature.length);
gifar.set(gifHeader, 0);
gifar.set(zipSignature, gifHeader.length);

const sniffed = sniffBytes(gifar);
const report = auditUpload({
  bytes: gifar,
  contentType: 'image/gif',
  filename: 'animation.gif'
}, 'strict');

console.log('detected type', sniffed.type);
console.log('polyglot', sniffed.polyglot.detected);
console.log('upload ok', report.ok);
if (report.ok) process.exitCode = 1;
