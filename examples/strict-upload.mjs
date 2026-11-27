import { auditUpload, isSafeUpload } from '../src/index.mjs';

const pngBytes = new Uint8Array([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
  0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52
]);

const report = auditUpload({
  bytes: pngBytes,
  contentType: 'image/png',
  filename: 'avatar.png'
}, 'avatar');

console.log('safe', isSafeUpload({
  bytes: pngBytes,
  contentType: 'image/png',
  filename: 'avatar.png'
}, 'avatar'));
console.log('findings', report.findings.length);
if (!report.ok) process.exitCode = 1;
