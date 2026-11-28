import { CODE } from './constants.mjs';
import { asciiBytes, bytesToAscii, copyBytes, decodeUtf8Strict, deepFreezeCopy, fail, indexOfAsciiCaseInsensitive, indexOfBytes, integerOption, isC0OrC1CodePoint, isPlainObject } from './utils.mjs';

const META = [
  ['png', 'image/png', 'PNG image', 'image', ['png']],
  ['jpeg', 'image/jpeg', 'JPEG image', 'image', ['jpg', 'jpeg']],
  ['gif', 'image/gif', 'GIF image', 'image', ['gif']],
  ['webp', 'image/webp', 'WebP image', 'image', ['webp']],
  ['avif', 'image/avif', 'AVIF image', 'image', ['avif']],
  ['heif', 'image/heif', 'HEIF image', 'image', ['heic', 'heif']],
  ['bmp', 'image/bmp', 'BMP image', 'image', ['bmp']],
  ['ico', 'image/x-icon', 'Windows icon', 'image', ['ico']],
  ['tiff', 'image/tiff', 'TIFF image', 'image', ['tif', 'tiff']],
  ['pdf', 'application/pdf', 'PDF document', 'document', ['pdf']],
  ['zip', 'application/zip', 'ZIP archive', 'archive', ['zip']],
  ['docx', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', 'DOCX document', 'document', ['docx']],
  ['xlsx', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', 'XLSX spreadsheet', 'document', ['xlsx']],
  ['pptx', 'application/vnd.openxmlformats-officedocument.presentationml.presentation', 'PPTX presentation', 'document', ['pptx']],
  ['odt', 'application/vnd.oasis.opendocument.text', 'OpenDocument text', 'document', ['odt']],
  ['epub', 'application/epub+zip', 'EPUB document', 'document', ['epub']],
  ['jar', 'application/java-archive', 'Java archive', 'executable', ['jar']],
  ['apk', 'application/vnd.android.package-archive', 'Android package', 'executable', ['apk']],
  ['gzip', 'application/gzip', 'gzip compressed data', 'archive', ['gz']],
  ['bzip2', 'application/x-bzip2', 'bzip2 compressed data', 'archive', ['bz2']],
  ['xz', 'application/x-xz', 'xz compressed data', 'archive', ['xz']],
  ['zstd', 'application/zstd', 'zstd compressed data', 'archive', ['zst']],
  ['7z', 'application/x-7z-compressed', '7z archive', 'archive', ['7z']],
  ['tar', 'application/x-tar', 'tar archive', 'archive', ['tar']],
  ['rar', 'application/vnd.rar', 'RAR archive', 'archive', ['rar']],
  ['mp3', 'audio/mpeg', 'MP3 audio', 'media', ['mp3']],
  ['mp4', 'video/mp4', 'MP4 media', 'media', ['mp4', 'm4v']],
  ['mov', 'video/quicktime', 'QuickTime media', 'media', ['mov', 'qt']],
  ['avi', 'video/x-msvideo', 'AVI media', 'media', ['avi']],
  ['webm', 'video/webm', 'WebM or Matroska media', 'media', ['webm', 'mkv']],
  ['ogg', 'application/ogg', 'Ogg media', 'media', ['ogg', 'oga', 'ogv']],
  ['wav', 'audio/wav', 'WAV audio', 'media', ['wav']],
  ['flac', 'audio/flac', 'FLAC audio', 'media', ['flac']],
  ['wasm', 'application/wasm', 'WebAssembly module', 'executable', ['wasm']],
  ['elf', 'application/x-elf', 'ELF executable', 'executable', ['elf', 'so', 'bin']],
  ['macho', 'application/x-mach-binary', 'Mach-O executable', 'executable', ['macho', 'dylib']],
  ['pe', 'application/x-msdos-program', 'MZ or PE executable', 'executable', ['exe', 'dll', 'com', 'scr']],
  ['java-class', 'application/x-java-class', 'Java class file', 'executable', ['class']],
  ['sqlite', 'application/vnd.sqlite3', 'SQLite database', 'data', ['sqlite', 'sqlite3', 'db']],
  ['text', 'text/plain', 'plain text', 'text', ['txt', 'text', 'csv', 'md']],
  ['html', 'text/html', 'HTML document', 'markup', ['html', 'htm']],
  ['svg', 'image/svg+xml', 'SVG document', 'markup', ['svg']],
  ['xml', 'application/xml', 'XML document', 'markup', ['xml']],
  ['php', 'application/x-php', 'PHP script', 'script', ['php', 'phtml']],
  ['jsp', 'application/x-jsp', 'JSP or ASP script', 'script', ['jsp', 'jspx', 'asp', 'aspx']],
  ['batch', 'application/x-bat', 'Windows batch script', 'script', ['bat', 'cmd']],
  ['powershell', 'application/x-powershell', 'PowerShell script', 'script', ['ps1', 'psm1', 'psd1']],
  ['shebang', 'text/x-shellscript', 'shebang script', 'script', ['sh', 'bash', 'zsh', 'py', 'pl', 'rb']]
];

function metaFor(id) {
  const row = META.find((item) => item[0] === id);
  if (!row) fail(CODE.INVALID_INPUT, 'internal signature metadata is missing', id);
  return { id: row[0], mime: row[1], label: row[2], family: row[3], extensions: row[4] };
}

const HTML_TAG_NAMES = new Set([
  'a', 'abbr', 'address', 'area', 'article', 'aside', 'audio', 'b', 'base', 'bdi', 'bdo',
  'blockquote', 'body', 'br', 'button', 'canvas', 'caption', 'cite', 'code', 'col', 'colgroup',
  'data', 'datalist', 'dd', 'del', 'details', 'dfn', 'dialog', 'div', 'dl', 'dt', 'em', 'embed',
  'fieldset', 'figcaption', 'figure', 'footer', 'form', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6',
  'head', 'header', 'hgroup', 'hr', 'html', 'i', 'iframe', 'img', 'input', 'ins', 'kbd',
  'label', 'legend', 'li', 'link', 'main', 'map', 'mark', 'math', 'menu', 'meta', 'meter',
  'nav', 'noscript', 'object', 'ol', 'optgroup', 'option', 'output', 'p', 'picture', 'portal',
  'pre', 'progress', 'q', 'rp', 'rt', 'ruby', 's', 'samp', 'script', 'search', 'section',
  'select', 'slot', 'small', 'source', 'span', 'strong', 'style', 'sub', 'summary', 'sup',
  'svg', 'table', 'tbody', 'td', 'template', 'textarea', 'tfoot', 'th', 'thead', 'time',
  'title', 'tr', 'track', 'u', 'ul', 'var', 'video', 'wbr', 'xmp', 'applet', 'frame',
  'frameset', 'marquee', 'plaintext'
]);

const POLYGLOT_SPECIFIC_TAGS = new Set(['script', 'iframe', 'svg']);

function asciiLowerCode(code) {
  return code >= 65 && code <= 90 ? code + 32 : code;
}

function isAsciiAlpha(code) {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function isHtmlNameCharCode(code) {
  return isAsciiAlpha(code) || (code >= 48 && code <= 57) || code === 58 || code === 95 || code === 45 || code === 46;
}

function isHtmlSpaceCode(code) {
  return code === 9 || code === 10 || code === 12 || code === 13 || code === 32;
}

function isTagDelimiter(code) {
  return isHtmlSpaceCode(code) || code === 47 || code === 62;
}

function eventHandlerName(value) {
  return /^on[a-z0-9_-]+$/u.test(value);
}

const ACTIVE_MARKUP_TAGS = new Set(['script', 'iframe', 'object', 'embed', 'form', 'svg']);

const URL_EVIDENCE_ATTRIBUTES = new Set([
  'href', 'src', 'action', 'formaction', 'xlink:href', 'data', 'poster', 'cite',
  'srcset', 'background', 'longdesc', 'ping', 'attributionsrc', 'usemap',
  'manifest', 'profile', 'codebase', 'classid', 'archive', 'imagesrcset', 'dynsrc', 'lowsrc'
]);

const ACTIVE_DATA_MIME_TYPES = new Set(['text/html', 'image/svg+xml', 'application/xhtml+xml', 'text/xml', 'application/xml']);

function activeUriValue(value) {
  let index = 0;
  while (index < value.length && isHtmlSpaceCode(value.charCodeAt(index))) index += 1;
  const lower = value.slice(index, index + 512).toLowerCase();
  if (lower.startsWith('javascript:') || lower.startsWith('vbscript:')) return true;
  if (!lower.startsWith('data:')) return false;
  const comma = lower.indexOf(',');
  if (comma === -1) return false;
  const mediaType = lower.slice(5, comma).split(';', 1)[0].trim();
  return ACTIVE_DATA_MIME_TYPES.has(mediaType);
}

function activeDataMediaTypePrefix(mediaType, endOfPrefix) {
  for (const activeType of ACTIVE_DATA_MIME_TYPES) {
    if (!mediaType.startsWith(activeType)) continue;
    if (mediaType.length === activeType.length) return endOfPrefix;
    const delimiter = mediaType.charCodeAt(activeType.length);
    return delimiter === 59 || delimiter === 44;
  }
  return false;
}

function activeDataUriPrefixBeforeAngle(value, boundaryCode) {
  let index = 0;
  while (index < value.length && isHtmlSpaceCode(value.charCodeAt(index))) index += 1;
  const lower = value.slice(index, index + 512).toLowerCase();
  if (!lower.startsWith('data:') || lower.indexOf(',') !== -1) return false;
  const mediaType = lower.slice(5);
  return activeDataMediaTypePrefix(mediaType, boundaryCode !== 60);
}

function continuationCommaBeforeInnerAttributes(unitAt, widthLimit) {
  let nestedDepth = 0;
  const tagNameStates = [];
  for (let width = 0; width < widthLimit; width += 1) {
    const code = unitAt(width);
    if (code === -1 || isHtmlSpaceCode(code)) break;
    if (code === 44) return true;
    if (code === 60 && isAsciiAlpha(unitAt(width + 1))) {
      nestedDepth += 1;
      tagNameStates[nestedDepth - 1] = true;
      continue;
    }
    if (code === 62) {
      if (nestedDepth === 0) break;
      nestedDepth -= 1;
      tagNameStates.length = nestedDepth;
      continue;
    }
    if (nestedDepth > 0 && tagNameStates[nestedDepth - 1] === true) {
      if (isHtmlNameCharCode(code) || (code === 47 && unitAt(width + 1) === 62)) continue;
      break;
    }
  }
  return false;
}

function parseOpeningUnits(readUnit, availableUnits, maxUnits = 1024, continuationScanner = null) {
  const limit = Math.min(availableUnits, maxUnits);
  const inRange = (cursor) => cursor < limit;
  const unitAt = (cursor) => inRange(cursor) ? readUnit(cursor) : -1;
  const unitAtAvailable = (position) => position < availableUnits ? readUnit(position) : -1;
  if (unitAt(0) !== 60 || !isAsciiAlpha(unitAt(1))) return null;

  let nestedCandidate = -1;
  let nestedBoundary = -1;
  let unquotedInnerOpen = false;
  const noteNestedCandidate = (position) => {
    if (nestedCandidate === -1 && position > 0 && isAsciiAlpha(unitAtAvailable(position + 1))) nestedCandidate = position;
  };
  const noteUnquotedNested = (position) => {
    unquotedInnerOpen = true;
    if (!isAsciiAlpha(unitAtAvailable(position + 1))) return;
    noteNestedCandidate(position);
    if (nestedBoundary === -1) nestedBoundary = position;
  };

  let cursor = 1;
  let name = '';
  while (inRange(cursor)) {
    const code = readUnit(cursor);
    if (isTagDelimiter(code)) break;
    if (code === 60) {
      noteUnquotedNested(cursor);
      break;
    }
    if (!isHtmlNameCharCode(code)) break;
    if (name.length < 64) name += String.fromCharCode(asciiLowerCode(code));
    cursor += 1;
  }
  if (name.length === 0) return null;
  const nameDelimited = isTagDelimiter(unitAt(cursor));

  let complete = false;
  let unclosedValue = false;
  let eventHandler = false;
  let activeUri = false;

  while (inRange(cursor) && !complete && nestedBoundary === -1) {
    while (inRange(cursor) && (isHtmlSpaceCode(readUnit(cursor)) || readUnit(cursor) === 47)) cursor += 1;
    if (!inRange(cursor)) break;
    if (readUnit(cursor) === 62) {
      cursor += 1;
      complete = true;
      break;
    }

    const initial = readUnit(cursor);
    if (initial === 34 || initial === 39 || initial === 61) {
      cursor += 1;
      continue;
    }
    if (!isHtmlNameCharCode(initial)) {
      if (initial === 60) {
        noteUnquotedNested(cursor);
        if (nestedBoundary !== -1) break;
      }
      cursor += 1;
      continue;
    }

    let attributeName = '';
    while (inRange(cursor)) {
      const code = readUnit(cursor);
      if (!isHtmlNameCharCode(code)) break;
      if (attributeName.length < 64) attributeName += String.fromCharCode(asciiLowerCode(code));
      cursor += 1;
    }

    while (inRange(cursor) && isHtmlSpaceCode(readUnit(cursor))) cursor += 1;
    let attributeValue = '';
    let unquotedNestedBoundary = -1;
    if (unitAt(cursor) === 61) {
      cursor += 1;
      while (inRange(cursor) && isHtmlSpaceCode(readUnit(cursor))) cursor += 1;
      const quote = unitAt(cursor);
      if (quote === 34 || quote === 39) {
        cursor += 1;
        const quotedValueStart = cursor;
        let closed = false;
        let quotedCandidate = -1;
        while (inRange(cursor)) {
          const code = readUnit(cursor);
          if (code === quote) {
            cursor += 1;
            closed = true;
            break;
          }
          if (code === 60 && quotedCandidate === -1 && isAsciiAlpha(unitAtAvailable(cursor + 1))) quotedCandidate = cursor;
          if (attributeValue.length < 512) attributeValue += String.fromCharCode(code);
          cursor += 1;
        }
        if (!closed) {
          unclosedValue = true;
          if (quotedCandidate !== -1) {
            attributeValue = attributeValue.slice(0, Math.max(0, quotedCandidate - quotedValueStart));
            noteNestedCandidate(quotedCandidate);
          }
        }
      } else {
        while (inRange(cursor)) {
          const code = readUnit(cursor);
          if (isHtmlSpaceCode(code) || code === 62) break;
          if (code === 60) {
            noteUnquotedNested(cursor);
            if (nestedBoundary !== -1) {
              unquotedNestedBoundary = cursor;
              break;
            }
          }
          if (attributeValue.length < 512) attributeValue += String.fromCharCode(code);
          cursor += 1;
        }
      }
    }

    let continuedDataUri = false;
    if (unquotedNestedBoundary !== -1 && URL_EVIDENCE_ATTRIBUTES.has(attributeName) && activeDataUriPrefixBeforeAngle(attributeValue, unitAtAvailable(unquotedNestedBoundary))) {
      const scan = unquotedNestedBoundary;
      const widthLimit = Math.max(0, 512 - attributeValue.length);
      if (continuationScanner !== null) {
        continuedDataUri = continuationScanner(scan, widthLimit) === true;
      } else {
        continuedDataUri = continuationCommaBeforeInnerAttributes((offset) => inRange(scan + offset) ? readUnit(scan + offset) : -1, widthLimit);
      }
    }

    if (eventHandlerName(attributeName)) eventHandler = true;
    if (URL_EVIDENCE_ATTRIBUTES.has(attributeName) && (activeUriValue(attributeValue) || continuedDataUri)) activeUri = true;
  }

  if (nestedBoundary !== -1) cursor = nestedBoundary;

  const known = HTML_TAG_NAMES.has(name);
  const active = ACTIVE_MARKUP_TAGS.has(name) || eventHandler || activeUri;
  const documentMarker = name === 'html' && complete && nameDelimited && !unquotedInnerOpen;
  return {
    kind: name === 'svg' ? 'svg' : 'html',
    name,
    complete,
    capped: !complete && limit === maxUnits && cursor >= limit,
    unclosedValue,
    endIndex: cursor,
    nestedCandidate,
    primary: name === 'html' ? documentMarker : known || active,
    secondary: active || documentMarker
  };
}

function inspectMarkupOpening(text, start = 0, maxUnits = 1024) {
  return parseOpeningUnits((position) => text.charCodeAt(start + position), text.length - start, maxUnits);
}

function inspectTextTag(text, start) {
  return inspectMarkupOpening(text, start, 1024);
}

function encodedUnit(bytes, position, end, encoding) {
  if (encoding === 'ascii') return position < end ? bytes[position] : -1;
  if (position + 1 >= end) return -1;
  if (encoding === 'le') return bytes[position] | (bytes[position + 1] << 8);
  return (bytes[position] << 8) | bytes[position + 1];
}

function encodedContinuationHasComma(bytes, start, scanEnd, byteEnd, encoding, widthLimit, cache) {
  if (widthLimit <= 0 || start >= scanEnd) return false;
  const step = encoding === 'ascii' ? 1 : 2;
  const limit = Math.min(scanEnd, start + widthLimit * step);
  if (cache.cursor === -1) cache.cursor = start;
  while ((cache.nextComma === -1 || cache.nextComma < start) && cache.cursor < limit) {
    if (encodedUnit(bytes, cache.cursor, byteEnd, encoding) === 44) cache.nextComma = cache.cursor;
    cache.cursor += step;
  }
  if (cache.nextComma === -1 || cache.nextComma < start || cache.nextComma >= limit) return false;

  return continuationCommaBeforeInnerAttributes((offset) => {
    const position = start + offset * step;
    return position < scanEnd ? encodedUnit(bytes, position, byteEnd, encoding) : -1;
  }, widthLimit);
}

function readEncodedOpening(bytes, start, end, encoding, continuationCache) {
  const step = encoding === 'ascii' ? 1 : 2;
  const availableUnits = Math.floor((end - start) / step);
  const limitUnits = Math.min(availableUnits, 1024);
  const scanEnd = start + limitUnits * step;
  const continuationScanner = (position, widthLimit) => encodedContinuationHasComma(bytes, start + position * step, scanEnd, end, encoding, widthLimit, continuationCache);
  const evidence = parseOpeningUnits((position) => encodedUnit(bytes, start + position * step, end, encoding), availableUnits, 1024, continuationScanner);
  return {
    evidence,
    nextIndex: evidence === null ? start : start + evidence.endIndex * step,
    nestedIndex: evidence === null || evidence.nestedCandidate === -1 ? -1 : start + evidence.nestedCandidate * step
  };
}

const DOCTYPE_UNITS = Object.freeze([60, 33, 100, 111, 99, 116, 121, 112, 101]);
const DOCTYPE_HTML_UNITS = Object.freeze([104, 116, 109, 108]);

function matchesEncodedUnits(bytes, start, end, encoding, units) {
  const step = encoding === 'ascii' ? 1 : 2;
  for (let offset = 0; offset < units.length; offset += 1) {
    const unit = encodedUnit(bytes, start + offset * step, end, encoding);
    if (unit === -1 || asciiLowerCode(unit) !== units[offset]) return false;
  }
  return true;
}

function scanEncodedDoctype(bytes, start, end, visit, reportable) {
  let earliest = -1;
  for (const encoding of ['ascii', 'le', 'be']) {
    const step = encoding === 'ascii' ? 1 : 2;
    const laneStarts = encoding === 'ascii' ? [start] : [start, start + 1];
    for (const laneStart of laneStarts) {
      let index = laneStart;
      while (index < end) {
        if (!matchesEncodedUnits(bytes, index, end, encoding, DOCTYPE_UNITS)) {
          index += step;
          continue;
        }
        let cursor = index + DOCTYPE_UNITS.length * step;
        if (!isHtmlSpaceCode(encodedUnit(bytes, cursor, end, encoding))) {
          index += step;
          continue;
        }
        while (isHtmlSpaceCode(encodedUnit(bytes, cursor, end, encoding))) cursor += step;
        if (!matchesEncodedUnits(bytes, cursor, end, encoding, DOCTYPE_HTML_UNITS)) {
          index += step;
          continue;
        }
        cursor += DOCTYPE_HTML_UNITS.length * step;
        const afterName = encodedUnit(bytes, cursor, end, encoding);
        if (afterName !== 62 && !isHtmlSpaceCode(afterName)) {
          index += step;
          continue;
        }

        let complete = false;
        let quote = -1;
        let subsetDepth = 0;
        for (let count = 0; count < 1024 && cursor + step <= end; count += 1) {
          const unit = encodedUnit(bytes, cursor, end, encoding);
          cursor += step;
          if (quote !== -1) {
            if (unit === quote) quote = -1;
            continue;
          }
          if (unit === 34 || unit === 39) {
            quote = unit;
            continue;
          }
          if (unit === 91) {
            subsetDepth += 1;
            continue;
          }
          if (unit === 93 && subsetDepth > 0) {
            subsetDepth -= 1;
            continue;
          }
          if (unit === 60 && subsetDepth === 0) break;
          if (unit === 62 && subsetDepth === 0) {
            complete = true;
            break;
          }
        }
        if (complete && reportable(index) && (earliest === -1 || index < earliest)) earliest = index;
        index += step;
      }
    }
  }
  if (earliest !== -1) visit(earliest);
}

function completeHtmlDoctypeText(text, start) {
  if (text.slice(start, start + 9).toLowerCase() !== '<!doctype') return false;
  let cursor = start + 9;
  if (!isHtmlSpaceCode(text.charCodeAt(cursor))) return false;
  while (isHtmlSpaceCode(text.charCodeAt(cursor))) cursor += 1;
  if (text.slice(cursor, cursor + 4).toLowerCase() !== 'html') return false;
  cursor += 4;
  const afterName = text.charCodeAt(cursor);
  if (afterName !== 62 && !isHtmlSpaceCode(afterName)) return false;

  let quote = -1;
  let subsetDepth = 0;
  for (let count = 0; count < 1024 && cursor < text.length; count += 1) {
    const unit = text.charCodeAt(cursor);
    cursor += 1;
    if (quote !== -1) {
      if (unit === quote) quote = -1;
      continue;
    }
    if (unit === 34 || unit === 39) {
      quote = unit;
      continue;
    }
    if (unit === 91) {
      subsetDepth += 1;
      continue;
    }
    if (unit === 93 && subsetDepth > 0) {
      subsetDepth -= 1;
      continue;
    }
    if (unit === 60 && subsetDepth === 0) return false;
    if (unit === 62 && subsetDepth === 0) return true;
  }
  return false;
}

function scanEncodedMarkup(bytes, start, end, visit, reportable) {
  let earliest = null;
  for (const encoding of ['ascii', 'le', 'be']) {
    const step = encoding === 'ascii' ? 1 : 2;
    const laneStarts = encoding === 'ascii' ? [start] : [start, start + 1];
    for (const laneStart of laneStarts) {
      const continuationCache = { cursor: -1, nextComma: -1 };
      let index = laneStart;
      while (index < end) {
        if (encodedUnit(bytes, index, end, encoding) !== 60 || !isAsciiAlpha(encodedUnit(bytes, index + step, end, encoding))) {
          index += step;
          continue;
        }
        const opening = readEncodedOpening(bytes, index, end, encoding, continuationCache);
        const evidence = opening.evidence;
        if (evidence !== null && evidence.secondary && !POLYGLOT_SPECIFIC_TAGS.has(evidence.name) && reportable(index)) {
          if (earliest === null || index < earliest.position || (index === earliest.position && evidence.complete && !earliest.evidence.complete)) {
            earliest = { position: index, evidence };
          }
        }
        const scanNext = opening.nestedIndex === -1 ? Math.max(index + step, opening.nextIndex) : opening.nestedIndex;
        index = scanNext > index ? scanNext : index + step;
      }
    }
  }
  if (earliest !== null) visit(earliest.position, earliest.evidence);
}

export const MAGIC_SIGNATURES = Object.freeze(META.map((row) => Object.freeze({
  type: row[0],
  mime: row[1],
  label: row[2],
  family: row[3],
  extensions: Object.freeze(row[4].slice())
})));

function startsWithBytes(bytes, values, offset = 0) {
  if (bytes.length < offset + values.length) return false;
  for (let index = 0; index < values.length; index += 1) {
    if (bytes[offset + index] !== values[index]) return false;
  }
  return true;
}

function startsWithAscii(bytes, value, offset = 0) {
  return startsWithBytes(bytes, asciiBytes(value), offset);
}

function asciiAt(bytes, start, length) {
  if (start < 0 || start + length > bytes.length) return '';
  return bytesToAscii(bytes, start, start + length);
}

function uint32be(bytes, offset) {
  if (offset + 4 > bytes.length) return 0;
  return (bytes[offset] * 0x1000000) + (bytes[offset + 1] << 16) + (bytes[offset + 2] << 8) + bytes[offset + 3];
}

function zipSubtype(bytes) {
  const end = Math.min(bytes.length, 4096);
  const android = indexOfAsciiCaseInsensitive(bytes, 'androidmanifest.xml', 0, end) !== -1 || indexOfAsciiCaseInsensitive(bytes, 'classes.dex', 0, end) !== -1;
  if (android) return 'apk';
  if (indexOfAsciiCaseInsensitive(bytes, 'word/', 0, end) !== -1) return 'docx';
  if (indexOfAsciiCaseInsensitive(bytes, 'xl/', 0, end) !== -1) return 'xlsx';
  if (indexOfAsciiCaseInsensitive(bytes, 'ppt/', 0, end) !== -1) return 'pptx';
  if (indexOfAsciiCaseInsensitive(bytes, 'application/vnd.oasis.opendocument.text', 0, end) !== -1) return 'odt';
  if (indexOfAsciiCaseInsensitive(bytes, 'application/epub+zip', 0, end) !== -1 || indexOfAsciiCaseInsensitive(bytes, 'meta-inf/container.xml', 0, end) !== -1) return 'epub';
  if (indexOfAsciiCaseInsensitive(bytes, 'meta-inf/manifest.mf', 0, end) !== -1) return 'jar';
  return 'zip';
}

function skipMarkupNoise(text, start) {
  let index = start;
  let consumed = 0;
  while (index < text.length && consumed < 1024) {
    const code = text.charCodeAt(index);
    if (isHtmlSpaceCode(code)) {
      index += 1;
      consumed += 1;
      continue;
    }
    if (text.startsWith('<!--', index)) {
      const close = text.indexOf('-->', index + 4);
      if (close === -1 || close + 3 - start > 1024) break;
      consumed += close + 3 - index;
      index = close + 3;
      continue;
    }
    break;
  }
  return index;
}

function classifyMarkupText(text, start = 0) {
  const index = skipMarkupNoise(text, start);
  const lower = text.slice(index, index + 1024).toLowerCase();
  if (lower.startsWith('<?php')) return 'php';
  if (lower.startsWith('<%')) return 'jsp';
  if (lower.startsWith('<?xml')) return lower.slice(0, 512).includes('<svg') ? 'svg' : 'xml';
  if (lower.startsWith('<svg')) return 'svg';
  if (lower.startsWith('<xsl')) return 'xml';
  if (lower.startsWith('<!doctype')) return completeHtmlDoctypeText(text, index) ? 'html' : null;
  const tag = inspectTextTag(text, index);
  if (tag !== null && tag.primary) return tag.kind;
  return null;
}

function markupCandidate(bytes) {
  if (startsWithBytes(bytes, [0xff, 0xfe]) || startsWithBytes(bytes, [0xfe, 0xff])) return null;
  const length = Math.min(bytes.length, 1200);
  const text = bytesToAscii(bytes, 0, length);
  const offset = startsWithBytes(bytes, [0xef, 0xbb, 0xbf]) ? 3 : 0;
  return classifyMarkupText(text, offset);
}

function utf16MarkupCandidate(bytes) {
  let encoding = null;
  if (startsWithBytes(bytes, [0xff, 0xfe])) encoding = 'utf-16le';
  else if (startsWithBytes(bytes, [0xfe, 0xff])) encoding = 'utf-16be';
  if (encoding === null || bytes.length < 4) return null;
  const available = Math.min(bytes.length - 2, 4096);
  const evenLength = available - (available % 2);
  try {
    const text = new TextDecoder(encoding, { fatal: true }).decode(bytes.subarray(2, 2 + evenLength));
    return classifyMarkupText(text, 0);
  } catch {
    return null;
  }
}

function scriptCandidate(bytes) {
  let index = startsWithBytes(bytes, [0xef, 0xbb, 0xbf]) ? 3 : 0;
  let skipped = 0;
  while (index < bytes.length && skipped < 64 && (bytes[index] === 32 || bytes[index] === 9 || bytes[index] === 10 || bytes[index] === 13)) {
    index += 1;
    skipped += 1;
  }
  const lower = bytesToAscii(bytes, index, Math.min(bytes.length, index + 256)).toLowerCase();
  if (lower.startsWith('<%')) return 'jsp';
  if (lower.startsWith('@echo') || lower.startsWith('echo ')) return 'batch';
  if (/^powershell(?:\.exe)?(?:\s|$)/u.test(lower) || /^pwsh(?:\.exe)?(?:\s|$)/u.test(lower)) return 'powershell';
  if (lower.startsWith('invoke-expression') || lower.startsWith('iex ') || lower.startsWith('iex(')) return 'powershell';
  return null;
}

function validUtf16Text(bytes, encoding) {
  try {
    const text = new TextDecoder(encoding, { fatal: true }).decode(bytes);
    if (text.length === 0) return false;
    for (let index = 0; index < text.length; index += 1) {
      const codePoint = text.codePointAt(index);
      if (codePoint > 0xffff) index += 1;
      if (isC0OrC1CodePoint(codePoint) && codePoint !== 9 && codePoint !== 10 && codePoint !== 13) return false;
    }
    return true;
  } catch {
    return false;
  }
}

function validUtf8Text(bytes) {
  const text = decodeUtf8Strict(bytes);
  if (text === null) return false;
  for (let index = 0; index < text.length; index += 1) {
    const codePoint = text.codePointAt(index);
    if (codePoint > 0xffff) index += 1;
    if (isC0OrC1CodePoint(codePoint) && codePoint !== 9 && codePoint !== 10 && codePoint !== 13 && codePoint !== 12) return false;
  }
  return true;
}

function validMp3Frame(bytes) {
  if (bytes.length < 3 || bytes[0] !== 0xff || (bytes[1] & 0xe0) !== 0xe0) return false;
  const version = (bytes[1] >> 3) & 0x03;
  const layer = (bytes[1] >> 1) & 0x03;
  const bitrate = (bytes[2] >> 4) & 0x0f;
  const sampleRate = (bytes[2] >> 2) & 0x03;
  return version !== 1 && layer !== 0 && bitrate !== 15 && sampleRate !== 3;
}

function validRiff(bytes) {
  if (!startsWithAscii(bytes, 'RIFF') || bytes.length < 12) return false;
  const size = bytes[4] | (bytes[5] << 8) | (bytes[6] << 16) | (bytes[7] << 24);
  return size >= 4;
}

function detectPrimary(bytes) {
  if (bytes.length === 0) return { id: 'empty', mime: 'application/octet-stream', label: 'empty input', family: 'empty', extensions: Object.freeze([]) };
  const markup = markupCandidate(bytes) || utf16MarkupCandidate(bytes);
  if (markup !== null) return metaFor(markup);
  const script = scriptCandidate(bytes);
  if (script !== null) return metaFor(script);
  if (startsWithBytes(bytes, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) return metaFor('png');
  if (startsWithBytes(bytes, [0xff, 0xd8, 0xff])) return metaFor('jpeg');
  if (startsWithAscii(bytes, 'GIF87a') || startsWithAscii(bytes, 'GIF89a')) return metaFor('gif');
  if (validRiff(bytes)) {
    const form = asciiAt(bytes, 8, 4);
    if (form === 'WEBP') return metaFor('webp');
    if (form === 'WAVE') return metaFor('wav');
    if (form === 'AVI ') return metaFor('avi');
  }
  if (asciiAt(bytes, 4, 4) === 'ftyp') {
    const boxSize = uint32be(bytes, 0);
    if (boxSize >= 16 && boxSize <= 4096) {
      const brand = asciiAt(bytes, 8, 4).toLowerCase();
      if (brand === 'avif' || brand === 'avis') return metaFor('avif');
      if (brand === 'heic' || brand === 'heix' || brand === 'hevc' || brand === 'hevx' || brand === 'heim' || brand === 'heis' || brand === 'hevm' || brand === 'hevs' || brand === 'mif1' || brand === 'msf1') return metaFor('heif');
      if (brand === 'qt  ') return metaFor('mov');
      if (brand === 'isom' || brand === 'iso2' || brand === 'mp41' || brand === 'mp42' || brand === 'avc1' || brand === 'm4v ' || brand === 'm4a ' || brand === 'mmp4') return metaFor('mp4');
    }
  }
  if (startsWithAscii(bytes, 'BM')) return metaFor('bmp');
  if (startsWithBytes(bytes, [0x00, 0x00, 0x01, 0x00])) return metaFor('ico');
  if (startsWithBytes(bytes, [0x49, 0x49, 0x2a, 0x00]) || startsWithBytes(bytes, [0x4d, 0x4d, 0x00, 0x2a])) return metaFor('tiff');
  if (startsWithAscii(bytes, '%PDF-')) return metaFor('pdf');
  if (startsWithBytes(bytes, [0x50, 0x4b, 0x03, 0x04]) || startsWithBytes(bytes, [0x50, 0x4b, 0x05, 0x06]) || startsWithBytes(bytes, [0x50, 0x4b, 0x07, 0x08])) return metaFor(zipSubtype(bytes));
  if (startsWithBytes(bytes, [0x1f, 0x8b])) return metaFor('gzip');
  if (startsWithAscii(bytes, 'BZh') && bytes.length > 3 && bytes[3] >= 49 && bytes[3] <= 57) return metaFor('bzip2');
  if (startsWithBytes(bytes, [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00])) return metaFor('xz');
  if (startsWithBytes(bytes, [0x28, 0xb5, 0x2f, 0xfd])) return metaFor('zstd');
  if (startsWithBytes(bytes, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])) return metaFor('7z');
  if (bytes.length >= 265 && asciiAt(bytes, 257, 5) === 'ustar') return metaFor('tar');
  if (startsWithAscii(bytes, 'Rar!') && bytes.length >= 7 && bytes[4] === 0x1a && bytes[5] === 0x07 && (bytes[6] === 0x00 || bytes[6] === 0x01)) return metaFor('rar');
  if (startsWithBytes(bytes, [0xff, 0xfe]) && validUtf16Text(bytes.slice(2), 'utf-16le')) return metaFor('text');
  if (startsWithBytes(bytes, [0xfe, 0xff]) && validUtf16Text(bytes.slice(2), 'utf-16be')) return metaFor('text');
  if (startsWithAscii(bytes, 'ID3') || validMp3Frame(bytes)) return metaFor('mp3');
  if (startsWithBytes(bytes, [0x1a, 0x45, 0xdf, 0xa3])) return metaFor('webm');
  if (startsWithAscii(bytes, 'OggS')) return metaFor('ogg');
  if (startsWithAscii(bytes, 'fLaC')) return metaFor('flac');
  if (startsWithBytes(bytes, [0x00, 0x61, 0x73, 0x6d])) return metaFor('wasm');
  if (startsWithBytes(bytes, [0x7f, 0x45, 0x4c, 0x46])) return metaFor('elf');
  if (startsWithBytes(bytes, [0xfe, 0xed, 0xfa, 0xce]) || startsWithBytes(bytes, [0xfe, 0xed, 0xfa, 0xcf]) || startsWithBytes(bytes, [0xce, 0xfa, 0xed, 0xfe]) || startsWithBytes(bytes, [0xcf, 0xfa, 0xed, 0xfe])) return metaFor('macho');
  if (startsWithBytes(bytes, [0xca, 0xfe, 0xba, 0xbf])) return metaFor('macho');
  if (startsWithBytes(bytes, [0xca, 0xfe, 0xba, 0xbe])) {
    if (bytes.length >= 8) {
      const countOrVersion = uint32be(bytes, 4);
      if (countOrVersion >= 1 && countOrVersion <= 32) return metaFor('macho');
    }
    return metaFor('java-class');
  }
  if (startsWithBytes(bytes, [0x4d, 0x5a])) return metaFor('pe');
  if (startsWithAscii(bytes, 'SQLite format 3') && bytes.length >= 16 && bytes[15] === 0) return metaFor('sqlite');
  if (startsWithAscii(bytes, '#!')) return metaFor('shebang');
  if (validUtf8Text(bytes)) return metaFor('text');
  return { id: 'unknown', mime: 'application/octet-stream', label: 'unrecognized binary data', family: 'unknown', extensions: Object.freeze([]) };
}

const POLYGLOT_NEEDLES = [
  { id: 'html-script', mime: 'text/html', family: 'markup', needle: '<script', insensitive: true },
  { id: 'svg', mime: 'image/svg+xml', family: 'markup', needle: '<svg', insensitive: true },
  { id: 'iframe', mime: 'text/html', family: 'markup', needle: '<iframe', insensitive: true },
  { id: 'xml', mime: 'application/xml', family: 'markup', needle: '<?xml', insensitive: true },
  { id: 'php', mime: 'application/x-php', family: 'script', needle: '<?php', insensitive: true },
  { id: 'jsp', mime: 'application/x-jsp', family: 'script', needle: '<%', insensitive: true },
  { id: 'pdf', mime: 'application/pdf', family: 'document', needle: '%PDF-', insensitive: false },
  { id: 'zip', mime: 'application/zip', family: 'archive', bytes: [0x50, 0x4b, 0x03, 0x04] },
  { id: 'elf', mime: 'application/x-elf', family: 'executable', bytes: [0x7f, 0x45, 0x4c, 0x46] },
  { id: 'wasm', mime: 'application/wasm', family: 'executable', bytes: [0x00, 0x61, 0x73, 0x6d] },
  { id: 'java-class', mime: 'application/x-java-class', family: 'executable', bytes: [0xca, 0xfe, 0xba, 0xbe] },
  { id: 'pe', mime: 'application/x-msdos-program', family: 'executable', bytes: [0x4d, 0x5a], requirePeContext: true },
  { id: 'macho', mime: 'application/x-mach-binary', family: 'executable', bytes: [0xcf, 0xfa, 0xed, 0xfe] },
  { id: 'macho', mime: 'application/x-mach-binary', family: 'executable', bytes: [0xce, 0xfa, 0xed, 0xfe] },
  { id: 'macho', mime: 'application/x-mach-binary', family: 'executable', bytes: [0xfe, 0xed, 0xfa, 0xcf] },
  { id: 'macho', mime: 'application/x-mach-binary', family: 'executable', bytes: [0xfe, 0xed, 0xfa, 0xce] },
  { id: 'macho', mime: 'application/x-mach-binary', family: 'executable', bytes: [0xca, 0xfe, 0xba, 0xbf] }
];

function utf16Pattern(value, endian) {
  const output = [];
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (endian === 'le') output.push(code, 0);
    else output.push(0, code);
  }
  return output;
}

function compileAutomaton(entries) {
  const gotoTable = [new Map()];
  const failure = [0];
  const outputs = [[]];
  for (const entry of entries) {
    let state = 0;
    for (const byte of entry.bytes) {
      if (!gotoTable[state].has(byte)) {
        gotoTable[state].set(byte, gotoTable.length);
        gotoTable.push(new Map());
        failure.push(0);
        outputs.push([]);
      }
      state = gotoTable[state].get(byte);
    }
    outputs[state].push(entry);
  }
  const queue = [];
  for (const next of gotoTable[0].values()) queue.push(next);
  for (let cursor = 0; cursor < queue.length; cursor += 1) {
    const state = queue[cursor];
    for (const [byte, next] of gotoTable[state]) {
      let fallback = failure[state];
      while (fallback !== 0 && !gotoTable[fallback].has(byte)) fallback = failure[fallback];
      const target = gotoTable[fallback].has(byte) ? gotoTable[fallback].get(byte) : 0;
      failure[next] = target === next ? 0 : target;
      outputs[next] = outputs[next].concat(outputs[failure[next]]);
      queue.push(next);
    }
  }
  const transitions = [];
  for (let state = 0; state < gotoTable.length; state += 1) {
    const row = new Uint16Array(256);
    for (let byte = 0; byte < 256; byte += 1) {
      let fallback = state;
      while (fallback !== 0 && !gotoTable[fallback].has(byte)) fallback = failure[fallback];
      row[byte] = gotoTable[fallback].has(byte) ? gotoTable[fallback].get(byte) : 0;
    }
    transitions.push(row);
  }
  return { transitions, outputs };
}

function scanCompiled(bytes, compiled, start, end, lowercase, visit) {
  let state = 0;
  for (let index = start; index < end; index += 1) {
    let byte = bytes[index];
    if (lowercase && byte >= 65 && byte <= 90) byte += 32;
    state = compiled.transitions[state][byte];
    if (compiled.outputs[state].length > 0) {
      for (const entry of compiled.outputs[state]) visit(entry.item, index - entry.bytes.length + 1);
    }
  }
}

function needleAutomata() {
  const insensitive = [];
  const sensitive = [];
  for (const item of POLYGLOT_NEEDLES) {
    if (item.insensitive) {
      const needle = item.needle.toLowerCase();
      insensitive.push({ item, bytes: asciiBytes(needle) });
      insensitive.push({ item, bytes: utf16Pattern(needle, 'le') });
      insensitive.push({ item, bytes: utf16Pattern(needle, 'be') });
    } else if (item.needle) {
      sensitive.push({ item, bytes: asciiBytes(item.needle) });
    } else {
      sensitive.push({ item, bytes: item.bytes });
    }
  }
  return {
    insensitive: compileAutomaton(insensitive),
    sensitive: compileAutomaton(sensitive)
  };
}

const AUTOMATA = needleAutomata();

function hasPeContext(bytes, position) {
  if (position + 64 > bytes.length) return false;
  const peOffset = bytes[position + 60] | (bytes[position + 61] << 8) | (bytes[position + 62] << 16) | (bytes[position + 63] << 24);
  if (peOffset > 0 && position + peOffset + 4 <= bytes.length && peOffset < 1024) {
    const at = position + peOffset;
    return bytes[at] === 0x50 && bytes[at + 1] === 0x45 && bytes[at + 2] === 0 && bytes[at + 3] === 0;
  }
  return false;
}

function ignoreCandidate(primary, candidate, position) {
  if (position <= 0) return true;
  if (primary.id === candidate.id) return true;
  if (primary.family === 'archive' && candidate.family === 'archive') return true;
  if (primary.family === 'markup' && candidate.family === 'markup') return true;
  if ((primary.family === 'script' || primary.family === 'executable') && (candidate.family === 'script' || candidate.family === 'executable')) return true;
  return false;
}

function pdfNameTerminator(byte) {
  return byte <= 32 || byte === 37 || byte === 40 || byte === 41 || byte === 47 || byte === 60 || byte === 62 || byte === 91 || byte === 93 || byte === 123 || byte === 125;
}

function hexValue(byte) {
  if (byte >= 48 && byte <= 57) return byte - 48;
  if (byte >= 65 && byte <= 70) return byte - 55;
  if (byte >= 97 && byte <= 102) return byte - 87;
  return -1;
}

function readPdfName(bytes, slash, end) {
  const chars = [];
  let index = slash + 1;
  while (index < end && !pdfNameTerminator(bytes[index]) && chars.length < 32) {
    let byte = bytes[index];
    if (byte === 35 && index + 2 < end) {
      const high = hexValue(bytes[index + 1]);
      const low = hexValue(bytes[index + 2]);
      if (high !== -1 && low !== -1) {
        byte = high * 16 + low;
        index += 2;
      }
    }
    if (byte < 33 || byte > 126) break;
    chars.push(String.fromCharCode(byte));
    index += 1;
  }
  return chars.join('');
}

function scanPdfActiveNames(bytes, start, end, visit) {
  for (let index = start; index < end; index += 1) {
    if (bytes[index] !== 47) continue;
    const name = readPdfName(bytes, index, end);
    if (name === 'JS' || name === 'JavaScript') {
      visit({ id: 'pdf-javascript', mime: 'application/pdf', family: 'document' }, index);
    } else if (name === 'OpenAction' || name === 'AA') {
      visit({ id: 'pdf-action', mime: 'application/pdf', family: 'document' }, index);
    }
  }
}

function scanRanges(bytes, windowBytes) {
  const window = Math.max(16, Math.min(windowBytes, bytes.length));
  if (bytes.length <= window || window * 2 >= bytes.length) return [[0, bytes.length, 'body']];
  return [[0, window, 'header'], [bytes.length - window, bytes.length, 'trailer']];
}

function scanPolyglot(bytes, primary, windowBytes) {
  const findings = [];
  const seenTypes = new Set();
  const doctypeCandidate = { id: 'doctype', mime: 'text/html', family: 'markup' };
  const htmlTagCandidate = { id: 'html-tag', mime: 'text/html', family: 'markup' };
  const accept = (item, position, region) => {
    if (seenTypes.has(item.id)) return;
    if (ignoreCandidate(primary, item, position)) return;
    if (item.requirePeContext && !hasPeContext(bytes, position)) return;
    seenTypes.add(item.id);
    findings.push({ type: item.id, mime: item.mime, offset: position, region });
  };
  const pdfNeedle = asciiBytes('%PDF-');
  for (const range of scanRanges(bytes, windowBytes)) {
    const region = range[2];
    scanCompiled(bytes, AUTOMATA.insensitive, range[0], range[1], true, (item, position) => accept(item, position, region));
    scanCompiled(bytes, AUTOMATA.sensitive, range[0], range[1], false, (item, position) => accept(item, position, region));
    if (primary.id === 'pdf' || indexOfBytes(bytes, pdfNeedle, range[0], range[1]) !== -1) {
      scanPdfActiveNames(bytes, range[0], range[1], (item, position) => accept(item, position, region));
    }
    scanEncodedDoctype(bytes, range[0], range[1], (position) => {
      accept(doctypeCandidate, position, region);
    }, (position) => !seenTypes.has(doctypeCandidate.id) && !ignoreCandidate(primary, doctypeCandidate, position));
    scanEncodedMarkup(bytes, range[0], range[1], (position) => {
      accept(htmlTagCandidate, position, region);
    }, (position) => !seenTypes.has(htmlTagCandidate.id) && !ignoreCandidate(primary, htmlTagCandidate, position));
  }
  findings.sort((a, b) => a.offset - b.offset || (a.type < b.type ? -1 : a.type > b.type ? 1 : 0));
  return findings;
}

export function sniffBytes(input, options = {}) {
  if (!isPlainObject(options)) fail(CODE.INVALID_INPUT, 'sniff options must be a plain object');
  const maxBytes = integerOption(options, 'maxBytes', 10 * 1024 * 1024, 1, 1024 * 1024 * 1024);
  const polyglotWindowBytes = integerOption(options, 'polyglotWindowBytes', 1024 * 1024 * 1024, 16, 1024 * 1024 * 1024);
  const bytes = copyBytes(input, maxBytes);
  const primary = detectPrimary(bytes);
  const matches = [];
  if (primary.id !== 'unknown' && primary.id !== 'empty') {
    matches.push({
      type: primary.id,
      mime: primary.mime,
      label: primary.label,
      family: primary.family,
      offset: 0
    });
    if (primary.id === 'docx' || primary.id === 'xlsx' || primary.id === 'pptx' || primary.id === 'odt' || primary.id === 'epub' || primary.id === 'jar' || primary.id === 'apk') {
      matches.push({ type: 'zip', mime: 'application/zip', label: 'ZIP archive', family: 'archive', offset: 0 });
    }
  }
  const polyglotFindings = scanPolyglot(bytes, primary, polyglotWindowBytes);
  return deepFreezeCopy({
    recognized: primary.id !== 'unknown' && primary.id !== 'empty',
    type: primary.id,
    mime: primary.mime,
    label: primary.label,
    family: primary.family,
    extension: primary.extensions.length > 0 ? primary.extensions[0] : '',
    extensions: primary.extensions.slice(),
    size: bytes.length,
    matches,
    polyglot: {
      detected: polyglotFindings.length > 0,
      windowBytes: polyglotWindowBytes,
      findings: polyglotFindings
    }
  });
}
