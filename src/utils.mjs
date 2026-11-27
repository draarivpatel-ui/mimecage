import { CODE } from './constants.mjs';
import { MimeCageError } from './errors.mjs';

const encoder = new TextEncoder();

export function fail(code, message, detail, offset) {
  throw new MimeCageError(code, message, detail, offset);
}

export function isPlainObject(value) {
  if (value === null || typeof value !== 'object') return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export function deepFreezeCopy(value, seen = new WeakMap()) {
  if (value === null || typeof value !== 'object') return value;
  if (seen.has(value)) return seen.get(value);
  if (Array.isArray(value)) {
    const output = [];
    seen.set(value, output);
    for (const item of value) output.push(deepFreezeCopy(item, seen));
    return Object.freeze(output);
  }
  if (value instanceof Uint8Array) {
    const output = new Uint8Array(value);
    seen.set(value, output);
    return output;
  }
  if (!isPlainObject(value)) {
    fail(CODE.INVALID_INPUT, 'only plain objects can be cloned into a security report');
  }
  const output = {};
  seen.set(value, output);
  for (const key of Object.keys(value)) {
    Object.defineProperty(output, key, {
      value: deepFreezeCopy(value[key], seen),
      writable: true,
      enumerable: true,
      configurable: true
    });
  }
  return Object.freeze(output);
}

export function isTokenCharCode(code) {
  if (code >= 48 && code <= 57) return true;
  if (code >= 65 && code <= 90) return true;
  if (code >= 97 && code <= 122) return true;
  return code === 33 || code === 35 || code === 36 || code === 37 || code === 38 ||
    code === 39 || code === 42 || code === 43 || code === 45 || code === 46 ||
    code === 94 || code === 95 || code === 96 || code === 124 || code === 126;
}

export function isToken(value) {
  if (typeof value !== 'string' || value.length === 0) return false;
  for (let index = 0; index < value.length; index += 1) {
    if (!isTokenCharCode(value.charCodeAt(index))) return false;
  }
  return true;
}

export function isC0OrC1CodePoint(codePoint) {
  return codePoint < 32 || (codePoint >= 127 && codePoint <= 159);
}

export function isBidiControlCodePoint(codePoint) {
  return codePoint === 0x200e || codePoint === 0x200f ||
    (codePoint >= 0x202a && codePoint <= 0x202e) ||
    (codePoint >= 0x2066 && codePoint <= 0x2069);
}

export function isUnicodeWhitespaceCodePoint(codePoint) {
  if (codePoint < 128) return false;
  return /\s/u.test(String.fromCodePoint(codePoint));
}

export function inspectHeaderText(value) {
  const result = {
    hasCrLf: false,
    hasNul: false,
    hasControl: false,
    hasBidi: false,
    hasUnicodeWhitespace: false,
    offset: -1,
    kind: null
  };
  for (let index = 0; index < value.length; index += 1) {
    const codePoint = value.codePointAt(index);
    if (codePoint > 0xffff) index += 1;
    let kind = null;
    if (codePoint === 13 || codePoint === 10) kind = 'crlf';
    else if (codePoint === 0) kind = 'nul';
    else if (isC0OrC1CodePoint(codePoint)) kind = 'control';
    else if (isBidiControlCodePoint(codePoint)) kind = 'bidi';
    else if (isUnicodeWhitespaceCodePoint(codePoint)) kind = 'unicode-whitespace';
    if (kind !== null) {
      if (kind === 'crlf') result.hasCrLf = true;
      if (kind === 'nul') result.hasNul = true;
      if (kind === 'control' || kind === 'crlf' || kind === 'nul') result.hasControl = true;
      if (kind === 'bidi') result.hasBidi = true;
      if (kind === 'unicode-whitespace') result.hasUnicodeWhitespace = true;
      if (result.offset === -1) {
        result.offset = index;
        result.kind = kind;
      }
    }
  }
  return result;
}

export function copyBytes(input, maxBytes) {
  if (!(input instanceof Uint8Array)) {
    fail(CODE.BYTES_INVALID, 'bytes must be a Uint8Array or Buffer');
  }
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1) {
    fail(CODE.INVALID_POLICY, 'maxBytes must be a positive integer');
  }
  if (input.byteLength > maxBytes) {
    fail(CODE.BYTES_TOO_LARGE, 'byte input exceeds the configured pre-copy cap', { byteLength: input.byteLength, maxBytes });
  }
  return new Uint8Array(input);
}

export function utf8Bytes(value) {
  return encoder.encode(value);
}

export function utf8Length(value) {
  return encoder.encode(value).byteLength;
}

export function decodeUtf8Strict(bytes) {
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

export function asciiBytes(value) {
  const output = new Uint8Array(value.length);
  for (let index = 0; index < value.length; index += 1) output[index] = value.charCodeAt(index);
  return output;
}

export function bytesToAscii(bytes, start = 0, end = bytes.length) {
  let output = '';
  for (let index = start; index < end; index += 1) output += String.fromCharCode(bytes[index]);
  return output;
}

export function indexOfBytes(haystack, needle, start = 0, end = haystack.length) {
  if (needle.length === 0) return start;
  const last = Math.min(end, haystack.length) - needle.length;
  for (let index = Math.max(0, start); index <= last; index += 1) {
    let same = true;
    for (let offset = 0; offset < needle.length; offset += 1) {
      if (haystack[index + offset] !== needle[offset]) {
        same = false;
        break;
      }
    }
    if (same) return index;
  }
  return -1;
}

export function indexOfAsciiCaseInsensitive(haystack, needle, start = 0, end = haystack.length) {
  const lower = needle.toLowerCase();
  const last = Math.min(end, haystack.length) - lower.length;
  for (let index = Math.max(0, start); index <= last; index += 1) {
    let same = true;
    for (let offset = 0; offset < lower.length; offset += 1) {
      const byte = haystack[index + offset];
      const char = byte >= 65 && byte <= 90 ? String.fromCharCode(byte + 32) : String.fromCharCode(byte);
      if (char !== lower[offset]) {
        same = false;
        break;
      }
    }
    if (same) return index;
  }
  return -1;
}

export function mimeMatches(value, patterns) {
  if (patterns === null) return true;
  const mime = value.toLowerCase();
  for (const pattern of patterns) {
    const normalized = pattern.toLowerCase();
    if (normalized === '*/*') return true;
    if (normalized === mime) return true;
    if (normalized.endsWith('/*') && mime.startsWith(normalized.slice(0, -1))) return true;
  }
  return false;
}

export function neutralizeTerminal(value) {
  const input = String(value);
  let output = '';
  for (let index = 0; index < input.length; index += 1) {
    const codePoint = input.codePointAt(index);
    if (codePoint > 0xffff) index += 1;
    if (codePoint === 9) output += '\\t';
    else if (codePoint === 10) output += '\\n';
    else if (codePoint === 13) output += '\\r';
    else if (codePoint < 32 || (codePoint >= 127 && codePoint <= 159)) output += '\\x' + codePoint.toString(16).padStart(2, '0');
    else if (isBidiControlCodePoint(codePoint) || codePoint === 0x2028 || codePoint === 0x2029) output += '\\u' + codePoint.toString(16).padStart(4, '0');
    else output += String.fromCodePoint(codePoint);
  }
  return output;
}

export function boundedDetail(value, limit = 96) {
  const text = neutralizeTerminal(value);
  if (text.length <= limit) return text;
  return text.slice(0, limit) + '...';
}

export function normalizeExtension(filename) {
  if (typeof filename !== 'string') return '';
  const lastSlash = Math.max(filename.lastIndexOf('/'), filename.lastIndexOf('\\'));
  const base = filename.slice(lastSlash + 1);
  const dot = base.lastIndexOf('.');
  if (dot <= 0 || dot === base.length - 1) return '';
  return base.slice(dot + 1).toLowerCase();
}

export function baseName(filename) {
  if (typeof filename !== 'string') return '';
  const lastSlash = Math.max(filename.lastIndexOf('/'), filename.lastIndexOf('\\'));
  return filename.slice(lastSlash + 1);
}

export function integerOption(options, key, fallback, minimum, maximum) {
  const value = options[key];
  if (value === undefined) return fallback;
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    fail(CODE.INVALID_INPUT, key + ' must be an integer from ' + minimum + ' to ' + maximum);
  }
  return value;
}

export function assertSafeInteger(value, name, minimum, maximum) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    fail(CODE.INVALID_POLICY, name + ' must be an integer from ' + minimum + ' to ' + maximum);
  }
}
