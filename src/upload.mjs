import { ACTIVE_MIME_TYPES, CODE, EXECUTABLE_MIME_TYPES } from './constants.mjs';
import { inspectFilename } from './filename.mjs';
import { MimeCageError } from './errors.mjs';
import { parseContentType } from './content-type.mjs';
import { resolveMimePolicy } from './policy.mjs';
import { finalizeAuditReport, finding } from './report.mjs';
import { sniffBytes } from './sniff.mjs';
import { isPlainObject, mimeMatches, normalizeExtension } from './utils.mjs';

const CONTENT_TYPE_ALIASES = Object.freeze({
  jpeg: ['image/jpeg', 'image/jpg', 'image/pjpeg'],
  ico: ['image/x-icon', 'image/vnd.microsoft.icon'],
  avif: ['image/avif', 'image/avif-sequence'],
  heif: ['image/heif', 'image/heic', 'image/heif-sequence'],
  gzip: ['application/gzip', 'application/x-gzip'],
  rar: ['application/vnd.rar', 'application/x-rar-compressed'],
  ogg: ['application/ogg', 'audio/ogg', 'video/ogg'],
  text: ['text/plain', 'text/csv', 'text/markdown'],
  xml: ['application/xml', 'text/xml'],
  html: ['text/html', 'application/xhtml+xml'],
  svg: ['image/svg+xml'],
  php: ['application/x-php', 'text/x-php', 'text/php'],
  shebang: ['text/x-shellscript', 'application/x-sh'],
  pe: ['application/x-msdos-program', 'application/x-msdownload', 'application/vnd.microsoft.portable-executable'],
  elf: ['application/x-elf', 'application/x-executable'],
  macho: ['application/x-mach-binary'],
  wasm: ['application/wasm'],
  'java-class': ['application/x-java-class'],
  jar: ['application/java-archive'],
  apk: ['application/vnd.android.package-archive'],
  wav: ['audio/wav', 'audio/x-wav', 'audio/wave'],
  zip: ['application/zip', 'application/x-zip-compressed'],
  mov: ['video/quicktime'],
  avi: ['video/x-msvideo', 'video/avi'],
  odt: ['application/vnd.oasis.opendocument.text'],
  epub: ['application/epub+zip'],
  jsp: ['application/x-jsp', 'text/x-jsp'],
  batch: ['application/x-bat', 'text/x-batch'],
  powershell: ['application/x-powershell', 'text/x-powershell']
});

function compatibleMime(sniff, mediaType) {
  if (!sniff || sniff.recognized !== true) return false;
  if (sniff.mime === mediaType) return true;
  const aliases = CONTENT_TYPE_ALIASES[sniff.type];
  return Array.isArray(aliases) && aliases.includes(mediaType);
}

function compatibleExtension(sniff, extension) {
  if (!sniff || sniff.recognized !== true || extension === '') return false;
  if (sniff.extensions.includes(extension)) return true;
  if (sniff.type === 'jpeg' && (extension === 'jpg' || extension === 'jpeg' || extension === 'jfif')) return true;
  if (sniff.type === 'tiff' && (extension === 'tif' || extension === 'tiff')) return true;
  if (sniff.type === 'text' && (extension === 'txt' || extension === 'text' || extension === 'csv' || extension === 'md' || extension === 'log')) return true;
  if (sniff.type === 'html' && (extension === 'html' || extension === 'htm')) return true;
  if (sniff.type === 'pe' && (extension === 'exe' || extension === 'dll' || extension === 'com' || extension === 'scr')) return true;
  return false;
}

function addCaughtParseFinding(findings, error, fallbackCode, fallbackMessage) {
  if (error instanceof MimeCageError) {
    findings.push(finding(error.code, error.message.slice(error.code.length + 2), error.detail, error.offset));
  } else {
    findings.push(finding(fallbackCode, fallbackMessage));
  }
}

function addMimePolicyFindings(findings, parsed, policy) {
  const active = ACTIVE_MIME_TYPES.includes(parsed.mediaType);
  const executable = EXECUTABLE_MIME_TYPES.includes(parsed.mediaType);
  const denied = mimeMatches(parsed.mediaType, policy.denyTypes);
  if ((active && policy.blockActiveContent) || (executable && policy.blockExecutables) || denied) {
    findings.push(finding(
      active ? CODE.ACTIVE_TYPE : executable ? CODE.EXECUTABLE_TYPE : CODE.CONTENT_TYPE_DISALLOWED,
      active ? 'active MIME type is forbidden by policy' : executable ? 'executable MIME type is forbidden by policy' : 'MIME type is explicitly denied by policy',
      parsed.mediaType
    ));
  }
  if (policy.allowedTypes !== null && !mimeMatches(parsed.mediaType, policy.allowedTypes)) {
    findings.push(finding(CODE.TYPE_NOT_ALLOWED, 'MIME type is outside the policy allowlist', parsed.mediaType));
  }
}

function boundedEvidenceText(value, limit = 160) {
  if (value.length <= limit) return value;
  return value.slice(0, limit) + '...';
}

function boundedExtensionChain(chain) {
  return chain.slice(0, 8).map((item) => boundedEvidenceText(item, 32));
}

export function auditUpload(input, policyInput) {
  if (!isPlainObject(input)) {
    throw new MimeCageError(CODE.INVALID_INPUT, 'upload audit input must be a plain object');
  }
  const policy = resolveMimePolicy(policyInput === undefined ? input.policy : policyInput);
  const findings = [];
  let sniff = null;
  let parsedContentType = null;
  let filenameInfo = null;

  try {
    sniff = sniffBytes(input.bytes, {
      maxBytes: policy.maxBytes,
      polyglotWindowBytes: policy.polyglotWindowBytes
    });
  } catch (error) {
    addCaughtParseFinding(findings, error, CODE.BYTES_INVALID, 'upload bytes could not be inspected');
  }

  if (typeof input.contentType !== 'string' || input.contentType.length === 0) {
    findings.push(finding(CODE.CONTENT_TYPE_MISSING, 'upload is missing a Content-Type value'));
  } else {
    try {
      parsedContentType = parseContentType(input.contentType, { maxLength: policy.maxHeaderLength });
      addMimePolicyFindings(findings, parsedContentType, policy);
    } catch (error) {
      addCaughtParseFinding(findings, error, CODE.CONTENT_TYPE_INVALID, 'upload Content-Type could not be parsed');
    }
  }

  if (typeof input.filename === 'string') {
    filenameInfo = inspectFilename(input.filename, { maxBytes: policy.maxFilenameBytes });
    for (const item of filenameInfo.findings) findings.push(item);
  }

  if (sniff !== null) {
    if (policy.blockExecutables && (sniff.family === 'executable' || sniff.family === 'script')) {
      findings.push(finding(CODE.EXECUTABLE_TYPE, 'file bytes contain an executable or script type', { type: sniff.type, mime: sniff.mime }));
    }
    if (policy.blockActiveContent && sniff.family === 'markup') {
      findings.push(finding(CODE.ACTIVE_TYPE, 'file bytes contain active markup', { type: sniff.type, mime: sniff.mime }));
    }
    if (policy.blockPolyglot && sniff.polyglot.detected) {
      for (const item of sniff.polyglot.findings) {
        findings.push(finding(CODE.POLYGLOT, 'file bytes contain an embedded secondary signature', { type: item.type, mime: item.mime, region: item.region }, item.offset));
      }
    }
    if (parsedContentType !== null && policy.requireMagicMatch) {
      if (!sniff.recognized) {
        findings.push(finding(CODE.UNKNOWN_TYPE, 'file bytes do not match a recognized safe magic signature', { claimed: parsedContentType.mediaType }));
      } else if (!compatibleMime(sniff, parsedContentType.mediaType)) {
        findings.push(finding(CODE.MIME_MISMATCH, 'claimed Content-Type does not match file magic bytes', {
          claimed: parsedContentType.mediaType,
          actual: sniff.mime,
          actualType: sniff.type
        }));
      }
    }
    if (policy.requireExtensionMatch) {
      if (typeof input.filename !== 'string') {
        findings.push(finding(CODE.EXTENSION_MISMATCH, 'filename is required for strict extension comparison', { actualType: sniff.type }));
      } else {
        const extension = normalizeExtension(input.filename);
        if (extension === '') {
          findings.push(finding(CODE.EXTENSION_MISMATCH, 'filename has no extension for strict comparison', { actualType: sniff.type }));
        } else if (sniff.recognized && !compatibleExtension(sniff, extension)) {
          findings.push(finding(CODE.EXTENSION_MISMATCH, 'filename extension does not match file magic bytes', {
            extension,
            actualType: sniff.type,
            actualMime: sniff.mime
          }));
        }
      }
    }
  }

  return finalizeAuditReport('upload', policy.name, findings, {
    sniff,
    contentType: parsedContentType,
    filename: filenameInfo === null ? null : {
      base: boundedEvidenceText(filenameInfo.base),
      extensions: boundedExtensionChain(filenameInfo.chain)
    }
  }, policy.maxFindings);
}

export function isSafeUpload(input, policyInput) {
  try {
    return auditUpload(input, policyInput).ok;
  } catch {
    return false;
  }
}
