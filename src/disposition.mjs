import { ACTIVE_MIME_TYPES, CODE } from './constants.mjs';
import { ACTIVE_EXTENSIONS, EXECUTABLE_EXTENSIONS, inspectFilename, sanitizeFilename } from './filename.mjs';
import { MimeCageError } from './errors.mjs';
import { parseContentType } from './content-type.mjs';
import { resolveMimePolicy } from './policy.mjs';
import { finalizeAuditReport, finding } from './report.mjs';
import { deepFreezeCopy, fail, inspectHeaderText, integerOption, isBidiControlCodePoint, isC0OrC1CodePoint, isPlainObject, isToken, isTokenCharCode, isUnicodeWhitespaceCodePoint, mimeMatches, normalizeExtension, utf8Bytes, utf8Length } from './utils.mjs';

const INLINE_ACTIVE_MIME_TYPES = new Set(ACTIVE_MIME_TYPES.concat(['application/pdf']));

function dispositionInputProblem(value) {
  const inspection = inspectHeaderText(value);
  if (inspection.kind === null) return null;
  if (inspection.kind === 'crlf' || inspection.kind === 'nul') return { code: CODE.DISPOSITION_INJECTION, inspection };
  if (inspection.kind === 'control') return { code: CODE.DISPOSITION_CONTROL, inspection };
  if (inspection.kind === 'bidi') return { code: CODE.DISPOSITION_BIDI, inspection };
  return { code: CODE.DISPOSITION_WHITESPACE, inspection };
}

function stripFieldName(value) {
  const prefix = 'content-disposition:';
  if (!value.toLowerCase().startsWith(prefix)) return value;
  let output = value.slice(prefix.length);
  while (output.startsWith(' ')) output = output.slice(1);
  return output;
}

function tokenAt(value, start, label) {
  let end = start;
  while (end < value.length && isTokenCharCode(value.charCodeAt(end))) end += 1;
  if (end === start) fail(CODE.DISPOSITION_INVALID, label + ' must start with a valid RFC token character', undefined, start);
  return { value: value.slice(start, end), end };
}

function parseQuoted(value, start) {
  let index = start + 1;
  let output = '';
  while (index < value.length) {
    const code = value.charCodeAt(index);
    if (code === 34) return { value: output, end: index + 1 };
    if (code === 92) {
      index += 1;
      if (index >= value.length) fail(CODE.DISPOSITION_PARAMETER_INVALID, 'quoted-string ends after an escape character', undefined, index);
      const escaped = value.charCodeAt(index);
      if (escaped < 32 || escaped > 126) fail(CODE.DISPOSITION_PARAMETER_INVALID, 'quoted-string escape is not printable ASCII', undefined, index);
      output += value[index];
      index += 1;
      continue;
    }
    if (code < 32 || code > 126) fail(CODE.DISPOSITION_PARAMETER_INVALID, 'quoted-string must contain printable ASCII only', undefined, index);
    output += value[index];
    index += 1;
  }
  fail(CODE.DISPOSITION_PARAMETER_INVALID, 'quoted-string is not closed', undefined, start);
}

function hexValue(code) {
  if (code >= 48 && code <= 57) return code - 48;
  if (code >= 65 && code <= 70) return code - 55;
  if (code >= 97 && code <= 102) return code - 87;
  return -1;
}

export function encodeRFC5987Value(value) {
  if (typeof value !== 'string') fail(CODE.INVALID_INPUT, 'RFC 5987 input must be a string');
  const bytes = utf8Bytes(value);
  let output = '';
  for (const byte of bytes) {
    const char = String.fromCharCode(byte);
    const alpha = byte >= 65 && byte <= 90 || byte >= 97 && byte <= 122;
    const digit = byte >= 48 && byte <= 57;
    const symbol = byte === 33 || byte === 35 || byte === 36 || byte === 38 || byte === 43 || byte === 45 || byte === 46 || byte === 94 || byte === 95 || byte === 96 || byte === 124 || byte === 126;
    if (alpha || digit || symbol) output += char;
    else output += '%' + byte.toString(16).toUpperCase().padStart(2, '0');
  }
  return output;
}

export function decodeRFC5987Value(value) {
  if (typeof value !== 'string') fail(CODE.RFC5987_INVALID, 'RFC 5987 value must be a string');
  const parts = value.split("'");
  if (parts.length !== 3) fail(CODE.RFC5987_INVALID, 'RFC 5987 value must have charset, language, and encoded text fields');
  const charset = parts[0].toLowerCase();
  const language = parts[1];
  const encoded = parts[2];
  if (encoded.length === 0) fail(CODE.RFC5987_INVALID, 'RFC 5987 filename must not be empty');
  if (charset !== 'utf-8') fail(CODE.RFC5987_INVALID, 'only UTF-8 RFC 5987 filenames are accepted', charset);
  if (language !== '' && !/^[A-Za-z]{1,8}(?:-[A-Za-z0-9]{1,8})*$/u.test(language)) {
    fail(CODE.RFC5987_INVALID, 'RFC 5987 language tag is malformed');
  }
  const bytes = [];
  for (let index = 0; index < encoded.length; index += 1) {
    const code = encoded.charCodeAt(index);
    if (code === 37) {
      if (index + 2 >= encoded.length) fail(CODE.RFC5987_INVALID, 'percent escape is truncated', undefined, index);
      const high = hexValue(encoded.charCodeAt(index + 1));
      const low = hexValue(encoded.charCodeAt(index + 2));
      if (high === -1 || low === -1) fail(CODE.RFC5987_INVALID, 'percent escape is not hexadecimal', undefined, index);
      bytes.push(high * 16 + low);
      index += 2;
      continue;
    }
    const alpha = code >= 65 && code <= 90 || code >= 97 && code <= 122;
    const digit = code >= 48 && code <= 57;
    const attrSymbol = code === 33 || code === 35 || code === 36 || code === 38 || code === 43 || code === 45 || code === 46 || code === 94 || code === 95 || code === 96 || code === 124 || code === 126;
    if (!(alpha || digit || attrSymbol)) fail(CODE.RFC5987_INVALID, 'RFC 5987 encoded text contains a raw character outside attr-char', undefined, index);
    bytes.push(code);
  }
  let decoded;
  try {
    decoded = new TextDecoder('utf-8', { fatal: true }).decode(new Uint8Array(bytes));
  } catch {
    fail(CODE.RFC5987_INVALID, 'RFC 5987 filename is not valid UTF-8');
  }
  for (let index = 0; index < decoded.length; index += 1) {
    const codePoint = decoded.codePointAt(index);
    if (codePoint > 0xffff) index += 1;
    if (isC0OrC1CodePoint(codePoint) || isBidiControlCodePoint(codePoint) || codePoint === 0x2028 || codePoint === 0x2029 || isUnicodeWhitespaceCodePoint(codePoint)) {
      fail(CODE.RFC5987_INVALID, 'decoded RFC 5987 filename contains a control, bidi, or separator character', undefined, index);
    }
  }
  return Object.freeze({ charset: 'utf-8', language, encoded, value: decoded });
}

export function parseContentDisposition(input, options = {}) {
  if (!isPlainObject(options)) fail(CODE.INVALID_INPUT, 'parse options must be a plain object');
  if (typeof input !== 'string') fail(CODE.INVALID_INPUT, 'Content-Disposition value must be a string');
  const maxLength = integerOption(options, 'maxLength', 1024, 1, 16384);
  if (input.length === 0) fail(CODE.DISPOSITION_INVALID, 'Content-Disposition value is empty', undefined, 0);
  if (input.length > maxLength || utf8Length(input) > maxLength) {
    fail(CODE.DISPOSITION_TOO_LONG, 'Content-Disposition exceeds the configured length cap', { maxLength });
  }
  const problem = dispositionInputProblem(input);
  if (problem !== null) fail(problem.code, 'Content-Disposition contains forbidden header text', problem.inspection.kind, problem.inspection.offset);
  const value = stripFieldName(input);
  if (value.length === 0) fail(CODE.DISPOSITION_INVALID, 'Content-Disposition value is empty after the field name', undefined, 0);
  let index = 0;
  const typePart = tokenAt(value, index, 'disposition type');
  const type = typePart.value.toLowerCase();
  index = typePart.end;
  const parameters = {};
  const parameterOrder = [];
  while (index < value.length) {
    while (index < value.length && value[index] === ' ') index += 1;
    if (index >= value.length) fail(CODE.DISPOSITION_INVALID, 'Content-Disposition ends with whitespace', undefined, index);
    if (value[index] !== ';') fail(CODE.DISPOSITION_INVALID, 'unexpected text after disposition type', undefined, index);
    index += 1;
    while (index < value.length && value[index] === ' ') index += 1;
    if (index >= value.length) fail(CODE.DISPOSITION_PARAMETER_INVALID, 'parameter is missing after semicolon', undefined, index);
    const nameOffset = index;
    const namePart = tokenAt(value, index, 'parameter name');
    const name = namePart.value.toLowerCase();
    index = namePart.end;
    if (value[index] !== '=') fail(CODE.DISPOSITION_PARAMETER_INVALID, 'parameter name must be followed by equals without whitespace', undefined, index);
    index += 1;
    if (index >= value.length) fail(CODE.DISPOSITION_PARAMETER_INVALID, 'parameter value is missing', undefined, index);
    let parameterValue;
    if (value[index] === '"') {
      const quoted = parseQuoted(value, index);
      parameterValue = quoted.value;
      index = quoted.end;
    } else {
      const valuePart = tokenAt(value, index, 'parameter value');
      parameterValue = valuePart.value;
      index = valuePart.end;
    }
    if (Object.prototype.hasOwnProperty.call(parameters, name)) {
      fail(CODE.DISPOSITION_PARAMETER_DUPLICATE, 'duplicate Content-Disposition parameter', name, nameOffset);
    }
    Object.defineProperty(parameters, name, {
      value: parameterValue,
      writable: true,
      enumerable: true,
      configurable: true
    });
    parameterOrder.push(name);
  }
  let filenameStar = null;
  let filenameStarMetadata = null;
  if (Object.prototype.hasOwnProperty.call(parameters, 'filename*')) {
    filenameStarMetadata = decodeRFC5987Value(parameters['filename*']);
    filenameStar = filenameStarMetadata.value;
  }
  return deepFreezeCopy({
    type,
    parameters,
    parameterOrder,
    filename: Object.prototype.hasOwnProperty.call(parameters, 'filename') ? parameters.filename : null,
    filenameStar,
    filenameStarMetadata
  });
}

function filenameFindings(value, policy, label) {
  const info = inspectFilename(value, { maxBytes: policy.maxFilenameBytes });
  return info.findings.map((item) => {
    const copy = { code: item.code, severity: item.severity, message: label + ': ' + item.message };
    if (item.detail !== undefined) copy.detail = item.detail;
    if (item.offset !== undefined) copy.offset = item.offset;
    return copy;
  });
}

function activeFilenameExtension(name) {
  const extension = normalizeExtension(name);
  return ACTIVE_EXTENSIONS.includes(extension) || EXECUTABLE_EXTENSIONS.includes(extension);
}

function comparableFilenameKey(name, maxBytes) {
  return sanitizeFilename(name, { maxBytes }).ascii.toLowerCase().replace(/[-_]+/gu, '');
}

export function auditContentDisposition(header, policyInput, options = {}) {
  const policy = resolveMimePolicy(policyInput === undefined ? 'download' : policyInput);
  if (!isPlainObject(options)) fail(CODE.INVALID_INPUT, 'audit options must be a plain object');
  const findings = [];
  let parsed = null;
  try {
    parsed = parseContentDisposition(header, { maxLength: policy.maxHeaderLength });
  } catch (error) {
    if (error instanceof MimeCageError) {
      findings.push(finding(error.code, error.message.slice(error.code.length + 2), error.detail, error.offset));
    } else {
      findings.push(finding(CODE.DISPOSITION_INVALID, 'Content-Disposition could not be parsed'));
    }
  }
  if (parsed !== null) {
    if (policy.requireAttachment && parsed.type !== 'attachment') {
      findings.push(finding(CODE.DISPOSITION_ATTACHMENT_REQUIRED, 'download policy requires attachment disposition', parsed.type));
    }
    if (parsed.type === 'inline') {
      let contentType = null;
      if (typeof options.contentType === 'string') {
        try {
          contentType = parseContentType(options.contentType, { maxLength: policy.maxHeaderLength }).mediaType;
        } catch {
          findings.push(finding(CODE.CONTENT_TYPE_INVALID, 'inline audit Content-Type option is malformed'));
        }
      }
      const activeMime = contentType !== null && (INLINE_ACTIVE_MIME_TYPES.has(contentType) || mimeMatches(contentType, policy.denyTypes));
      const activeName = (parsed.filename !== null && activeFilenameExtension(parsed.filename)) || (parsed.filenameStar !== null && activeFilenameExtension(parsed.filenameStar));
      if (!policy.allowInline) {
        findings.push(finding(CODE.DISPOSITION_INLINE_ACTIVE, 'inline disposition is forbidden by policy'));
      } else if (activeMime || activeName) {
        findings.push(finding(CODE.DISPOSITION_INLINE_ACTIVE, 'inline disposition can serve active content', {
          contentType,
          filename: parsed.filename,
          filenameStar: parsed.filenameStar
        }));
      }
    }
    for (const name of parsed.parameterOrder) {
      if (/^filename\*[0-9]+\*?$/u.test(name) || /^filename[0-9]+\*?$/u.test(name)) {
        findings.push(finding(CODE.DISPOSITION_FILENAME_CONTINUATION, 'RFC 2231 filename continuation parameters are forbidden in strict download headers', name));
      }
    }
    if (parsed.filename !== null) findings.push(...filenameFindings(parsed.filename, policy, 'filename'));
    if (parsed.filenameStar !== null) findings.push(...filenameFindings(parsed.filenameStar, policy, 'filename*'));
    if (parsed.filename !== null && parsed.filenameStar !== null) {
      const legacyExtension = normalizeExtension(parsed.filename);
      const modernExtension = normalizeExtension(parsed.filenameStar);
      const legacyKey = comparableFilenameKey(parsed.filename, policy.maxFilenameBytes);
      const modernKey = comparableFilenameKey(parsed.filenameStar, policy.maxFilenameBytes);
      if (legacyExtension !== modernExtension || legacyKey !== modernKey) {
        findings.push(finding(CODE.DISPOSITION_FILENAME_DIVERGENCE, 'filename and filename* identify divergent names', {
          filenameExtension: legacyExtension,
          filenameStarExtension: modernExtension
        }));
      }
    }
  }
  return finalizeAuditReport('content-disposition', policy.name, findings, {
    disposition: parsed
  }, policy.maxFindings);
}

export function buildContentDisposition(filename, options = {}) {
  if (!isPlainObject(options)) fail(CODE.INVALID_INPUT, 'build options must be a plain object');
  const type = options.type === undefined ? 'attachment' : options.type;
  if (type !== 'attachment' && type !== 'inline') fail(CODE.DISPOSITION_TYPE_INVALID, 'disposition type must be attachment or inline', type);
  const maxHeaderLength = integerOption(options, 'maxHeaderLength', 512, 128, 4096);
  const requestedFilenameBytes = integerOption(options, 'maxFilenameBytes', 120, 16, 1024);
  const overhead = type.length + '; filename=""; filename*=UTF-8\'\''.length;
  const encodedBudget = Math.floor((maxHeaderLength - overhead) / 4);
  const maxFilenameBytes = Math.max(16, Math.min(requestedFilenameBytes, encodedBudget));
  const safe = sanitizeFilename(filename, { maxBytes: maxFilenameBytes });
  const output = type + '; filename="' + safe.ascii + '"; filename*=UTF-8\'\'' + encodeRFC5987Value(safe.unicode);
  if (output.length > maxHeaderLength || utf8Length(output) > maxHeaderLength) {
    fail(CODE.DISPOSITION_TOO_LONG, 'generated Content-Disposition exceeds the configured length cap', { maxHeaderLength });
  }
  return output;
}
