import { auditContentDisposition, buildContentDisposition } from '../src/index.mjs';

const userSuppliedName = '../../résumé final.pdf';
const disposition = buildContentDisposition(userSuppliedName);
const audit = auditContentDisposition(disposition, 'download');

console.log('Content-Disposition:', disposition);
console.log('X-Content-Type-Options: nosniff');
console.log('audit ok', audit.ok);
if (!audit.ok) process.exitCode = 1;
