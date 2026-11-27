import { CODE, MIMECAGE_SEVERITY } from './constants.mjs';
import { deepFreezeCopy } from './utils.mjs';

export function finding(code, message, detail, offset, severity = MIMECAGE_SEVERITY.ERROR) {
  const output = { code, severity, message };
  if (detail !== undefined) output.detail = detail;
  if (Number.isSafeInteger(offset)) output.offset = offset;
  return output;
}

export function finalizeAuditReport(operation, policyName, findings, extra, maxFindings) {
  const cap = Number.isSafeInteger(maxFindings) && maxFindings >= 0 ? maxFindings : 100;
  const stored = [];
  let suppressed = 0;
  for (const item of findings) {
    if (stored.length < cap) stored.push(item);
    else suppressed += 1;
  }
  if ((cap === 0 && findings.length > 0) || suppressed > 0) {
    stored.push(finding(
      CODE.FINDINGS_TRUNCATED,
      'detailed findings were suppressed; failing closed',
      { suppressed: cap === 0 ? findings.length : suppressed }
    ));
  }
  let errors = 0;
  let warnings = 0;
  for (const item of stored) {
    if (item.severity === MIMECAGE_SEVERITY.ERROR) errors += 1;
    else if (item.severity === MIMECAGE_SEVERITY.WARNING) warnings += 1;
  }
  const report = {
    ok: errors === 0 && warnings === 0,
    operation,
    policy: policyName,
    findings: stored,
    summary: {
      errors,
      warnings,
      suppressed: cap === 0 && findings.length > 0 ? findings.length : suppressed
    }
  };
  if (extra && typeof extra === 'object') {
    for (const key of Object.keys(extra)) {
      Object.defineProperty(report, key, {
        value: extra[key],
        writable: true,
        enumerable: true,
        configurable: true
      });
    }
  }
  return deepFreezeCopy(report);
}
