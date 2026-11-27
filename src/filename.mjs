import { CODE } from './constants.mjs';
import { baseName, decodeUtf8Strict, fail, integerOption, isBidiControlCodePoint, isC0OrC1CodePoint, isPlainObject, isUnicodeWhitespaceCodePoint, utf8Bytes, utf8Length } from './utils.mjs';
import { finding } from './report.mjs';

export const EXECUTABLE_EXTENSIONS = Object.freeze([
  'exe', 'dll', 'com', 'scr', 'pif', 'bat', 'cmd', 'msi', 'msp', 'ps1', 'psm1',
  'vbs', 'vbe', 'jse', 'wsf', 'wsh', 'sh', 'bash', 'zsh', 'php', 'phtml', 'jar',
  'apk', 'app', 'deb', 'rpm', 'wasm', 'class', 'jsp', 'jspx', 'asp', 'aspx', 'psd1'
]);

export const ACTIVE_EXTENSIONS = Object.freeze([
  'html', 'htm', 'svg', 'xhtml', 'xht', 'js', 'mjs', 'cjs', 'swf', 'xml'
]);

const SAFE_LURE_EXTENSIONS = Object.freeze([
  'pdf', 'png', 'jpg', 'jpeg', 'gif', 'webp', 'bmp', 'txt', 'csv', 'doc', 'docx',
  'xls', 'xlsx', 'ppt', 'pptx', 'zip', 'mp3', 'mp4'
]);

const WINDOWS_DEVICE_NAMES = Object.freeze([
  'CON', 'PRN', 'AUX', 'NUL',
  'COM1', 'COM2', 'COM3', 'COM4', 'COM5', 'COM6', 'COM7', 'COM8', 'COM9',
  'LPT1', 'LPT2', 'LPT3', 'LPT4', 'LPT5', 'LPT6', 'LPT7', 'LPT8', 'LPT9'
]);

function hexValue(code) {
  if (code >= 48 && code <= 57) return code - 48;
  if (code >= 65 && code <= 70) return code - 55;
  if (code >= 97 && code <= 102) return code - 87;
  return -1;
}

function decodePercentBytePass(bytes) {
  const output = [];
  let changed = false;
  for (let index = 0; index < bytes.length; index += 1) {
    if (bytes[index] === 37 && index + 2 < bytes.length) {
      const high = hexValue(bytes[index + 1]);
      const low = hexValue(bytes[index + 2]);
      if (high !== -1 && low !== -1) {
        output.push(high * 16 + low);
        index += 2;
        changed = true;
        continue;
      }
    }
    output.push(bytes[index]);
  }
  return { bytes: output, changed };
}

function percentDecodedBytes(value) {
  if (!value.includes('%')) return null;
  let bytes = Array.from(utf8Bytes(value));
  let changed = false;
  for (let pass = 0; pass < 2; pass += 1) {
    const decoded = decodePercentBytePass(bytes);
    if (!decoded.changed) break;
    bytes = decoded.bytes;
    changed = true;
  }
  return changed ? bytes : null;
}

function bytesContain(bytes, needle) {
  if (needle.length === 0) return true;
  for (let index = 0; index + needle.length <= bytes.length; index += 1) {
    let same = true;
    for (let offset = 0; offset < needle.length; offset += 1) {
      if (bytes[index + offset] !== needle[offset]) {
        same = false;
        break;
      }
    }
    if (same) return true;
  }
  return false;
}

function percentEncodedAttackKinds(filename) {
  const bytes = percentDecodedBytes(filename);
  if (bytes === null) return Object.freeze([]);
  const kinds = [];
  if (bytes.includes(0) || bytes.some((byte) => byte > 0 && byte < 32)) kinds.push('control');
  if (bytes.includes(47) || bytes.includes(58) || bytes.includes(92)) kinds.push('path');
  if (bytesContain(bytes, [46, 46])) kinds.push('traversal');
  const decoded = decodeUtf8Strict(new Uint8Array(bytes));
  if (decoded !== null) {
    for (let index = 0; index < decoded.length; index += 1) {
      const codePoint = decoded.codePointAt(index);
      if (codePoint > 0xffff) index += 1;
      if (isBidiControlCodePoint(codePoint)) {
        kinds.push('bidi');
        break;
      }
    }
  }
  return Object.freeze(kinds);
}

function hasEncodedPathAttack(filename) {
  return percentEncodedAttackKinds(filename).length > 0;
}

function findingCodes(findings) {
  return findings.map((item) => item.code);
}

export function extensionChain(filename) {
  const base = baseName(filename);
  const parts = base.split('.');
  if (parts.length < 3) {
    const single = parts.length === 2 && parts[0] !== '' && parts[1] !== '' ? [parts[1].toLowerCase()] : [];
    return Object.freeze(single);
  }
  const output = [];
  for (let index = 1; index < parts.length; index += 1) {
    if (parts[index] !== '') output.push(parts[index].toLowerCase());
  }
  return Object.freeze(output);
}

function deviceStem(base) {
  const dot = base.indexOf('.');
  return (dot === -1 ? base : base.slice(0, dot)).toUpperCase();
}

export function inspectFilename(filename, options = {}) {
  if (!isPlainObject(options)) fail(CODE.INVALID_INPUT, 'filename inspection options must be a plain object');
  const maxBytes = integerOption(options, 'maxBytes', 120, 1, 4096);
  const findings = [];
  if (typeof filename !== 'string') {
    findings.push(finding(CODE.INVALID_INPUT, 'filename must be a string'));
    return { findings, base: '', chain: Object.freeze([]) };
  }
  const base = baseName(filename);
  const chain = extensionChain(filename);
  if (base.length === 0) {
    findings.push(finding(CODE.FILENAME_EMPTY, 'filename basename is empty'));
  }
  if (filename.includes('/') || filename.includes('\\') || filename.includes(':')) {
    findings.push(finding(CODE.FILENAME_PATH, 'filename contains a path separator'));
  }
  if (filename.includes('..')) {
    findings.push(finding(CODE.PATH_TRAVERSAL, 'filename contains parent traversal text'));
  }
  for (let index = 0; index < filename.length; index += 1) {
    const codePoint = filename.codePointAt(index);
    if (codePoint > 0xffff) index += 1;
    if (isC0OrC1CodePoint(codePoint)) {
      findings.push(finding(CODE.FILENAME_CONTROL, 'filename contains a control character', undefined, index));
      break;
    }
    if (isBidiControlCodePoint(codePoint)) {
      findings.push(finding(CODE.FILENAME_BIDI, 'filename contains a bidirectional control character', undefined, index));
      break;
    }
  }
  const encodedKinds = percentEncodedAttackKinds(filename);
  if (encodedKinds.length > 0) {
    const present = findingCodes(findings);
    if (encodedKinds.includes('control') && !present.includes(CODE.FILENAME_CONTROL)) {
      findings.push(finding(CODE.FILENAME_CONTROL, 'filename contains a percent-encoded control character'));
    }
    if (encodedKinds.includes('path') && !present.includes(CODE.FILENAME_PATH)) {
      findings.push(finding(CODE.FILENAME_PATH, 'filename contains a percent-encoded path separator'));
    }
    if (encodedKinds.includes('traversal') && !present.includes(CODE.PATH_TRAVERSAL)) {
      findings.push(finding(CODE.PATH_TRAVERSAL, 'filename contains percent-encoded parent traversal text'));
    }
    if (encodedKinds.includes('bidi') && !present.includes(CODE.FILENAME_BIDI)) {
      findings.push(finding(CODE.FILENAME_BIDI, 'filename contains a percent-encoded bidirectional control character'));
    }
  }
  if (/[. ]+$/u.test(base) || /[. ]+\.[^. ]+$/u.test(base)) {
    findings.push(finding(CODE.FILENAME_TRAILING, 'filename uses trailing dots or spaces that can hide its real extension'));
  }
  if (utf8Length(base) > maxBytes) {
    findings.push(finding(CODE.FILENAME_TOO_LONG, 'filename exceeds the configured byte cap', { maxBytes }));
  }
  const deviceBase = stripEdgeDotsAndSpaces(base.normalize('NFKC'));
  if (WINDOWS_DEVICE_NAMES.includes(deviceStem(deviceBase))) {
    findings.push(finding(CODE.FILENAME_RESERVED_DEVICE, 'filename uses a reserved Windows device name'));
  }
  if (chain.length >= 2) {
    const finalExtension = chain[chain.length - 1];
    const previousExtension = chain[chain.length - 2];
    const dangerousFinal = EXECUTABLE_EXTENSIONS.includes(finalExtension) || ACTIVE_EXTENSIONS.includes(finalExtension);
    if (dangerousFinal && (SAFE_LURE_EXTENSIONS.includes(previousExtension) || !EXECUTABLE_EXTENSIONS.includes(previousExtension))) {
      findings.push(finding(CODE.DOUBLE_EXTENSION, 'double extension uses a safe-looking inner extension before an active or executable final extension', {
        inner: previousExtension,
        outer: finalExtension
      }));
    }
  }
  return { findings, base, chain };
}

function removeTraversalDots(value) {
  let output = value;
  while (output.includes('..')) output = output.split('..').join('_');
  return output;
}

function stripEdgeDotsAndSpaces(value) {
  let start = 0;
  let end = value.length;
  while (start < end && (value[start] === '.' || value[start] === ' ')) start += 1;
  while (end > start && (value[end - 1] === '.' || value[end - 1] === ' ')) end -= 1;
  return value.slice(start, end);
}

function truncateUtf8(value, maxBytes) {
  if (utf8Length(value) <= maxBytes) return value;
  const extensionMatch = value.match(/(\.[A-Za-z0-9]{1,12})$/u);
  const extension = extensionMatch === null ? '' : extensionMatch[1];
  const extensionBytes = utf8Length(extension);
  const stemBudget = Math.max(1, maxBytes - extensionBytes);
  let stem = '';
  let used = 0;
  for (const char of value) {
    const size = utf8Bytes(char).byteLength;
    if (used + size > stemBudget) break;
    stem += char;
    used += size;
  }
  let output = stripEdgeDotsAndSpaces(stem) + extension;
  if (output === '' || output === extension) output = 'file' + extension;
  while (utf8Length(output) > maxBytes && output.length > 1) output = output.slice(0, -1);
  return output;
}

function applyReservedDeviceGuard(value) {
  if (WINDOWS_DEVICE_NAMES.includes(deviceStem(value))) return 'file-' + value;
  return value;
}

function neutralizeDoubleExtension(value) {
  const chain = extensionChain(value);
  if (chain.length < 2) return value;
  const finalExtension = chain[chain.length - 1];
  const previousExtension = chain[chain.length - 2];
  const dangerousFinal = EXECUTABLE_EXTENSIONS.includes(finalExtension) || ACTIVE_EXTENSIONS.includes(finalExtension);
  if (!dangerousFinal || (!SAFE_LURE_EXTENSIONS.includes(previousExtension) && EXECUTABLE_EXTENSIONS.includes(previousExtension))) return value;
  const lastDot = value.lastIndexOf('.');
  if (lastDot <= 0) return value;
  return stripEdgeDotsAndSpaces(value.slice(0, lastDot).replaceAll('.', '_')) + value.slice(lastDot);
}

export function sanitizeFilename(input, options = {}) {
  if (typeof input !== 'string') fail(CODE.INVALID_INPUT, 'filename must be a string');
  if (!isPlainObject(options)) fail(CODE.INVALID_INPUT, 'filename sanitize options must be a plain object');
  const maxBytes = Number.isSafeInteger(options.maxBytes) ? options.maxBytes : 120;
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 16 || maxBytes > 1024) {
    fail(CODE.INVALID_POLICY, 'maxBytes must be an integer from 16 to 1024');
  }
  let unicode = input.normalize('NFKC');
  if (hasEncodedPathAttack(unicode)) unicode = unicode.replaceAll('%', '_');
  let output = '';
  for (const char of unicode) {
    const codePoint = char.codePointAt(0);
    if (char === '/' || char === '\\' || char === ':' || char === '*' || char === '?' || char === '<' || char === '>' || char === '|') output += '_';
    else if (char === '"' || char === "'" || char === '`') output += '_';
    else if (isC0OrC1CodePoint(codePoint) || isBidiControlCodePoint(codePoint) || isUnicodeWhitespaceCodePoint(codePoint)) output += '_';
    else output += char;
  }
  output = removeTraversalDots(output);
  output = output.replace(/_+/gu, '_');
  output = stripEdgeDotsAndSpaces(output);
  output = neutralizeDoubleExtension(output);
  output = applyReservedDeviceGuard(output);
  output = truncateUtf8(output, maxBytes);
  if (output === '') output = 'file';

  let ascii = '';
  let previousUnderscore = false;
  for (const char of output) {
    const codePoint = char.codePointAt(0);
    let replacement = null;
    if ((codePoint >= 48 && codePoint <= 57) || (codePoint >= 65 && codePoint <= 90) || (codePoint >= 97 && codePoint <= 122) || char === '.' || char === '-' || char === '_') replacement = char;
    else if (char === ' ') replacement = '-';
    else replacement = '_';
    if (replacement === '_') {
      if (!previousUnderscore) ascii += replacement;
      previousUnderscore = true;
    } else {
      ascii += replacement;
      previousUnderscore = false;
    }
  }
  ascii = stripEdgeDotsAndSpaces(ascii);
  ascii = applyReservedDeviceGuard(ascii);
  if (ascii.length > maxBytes) ascii = ascii.slice(0, maxBytes);
  ascii = stripEdgeDotsAndSpaces(ascii);
  if (ascii === '') ascii = 'file';
  return Object.freeze({
    unicode: output,
    ascii,
    changed: output !== input || ascii !== input
  });
}
