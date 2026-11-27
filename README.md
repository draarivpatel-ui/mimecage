# mimecage

Zero-dependency MIME, magic-byte, polyglot, `Content-Type`, and `Content-Disposition` security enforcement for Node.js file upload and download paths.

`mimecage` is a fail-closed library for endpoints that accept or serve files. It combines three checks that are often performed separately and incorrectly:

1. strict RFC 9110 style `Content-Type` parsing and policy enforcement
2. byte-level file-type recognition with MIME, extension, and polyglot comparison
3. RFC 6266 and RFC 5987 safe download disposition generation and auditing

The package has no runtime dependencies, supports both ESM and CommonJS, ships strict TypeScript declarations, and runs on Node.js 18 or newer.

## Install

```sh
npm install mimecage
```

## Quick start: upload enforcement

```js
import { auditUpload, isSafeUpload } from 'mimecage';

const report = auditUpload({
  bytes: uploadedBytes,
  contentType: 'image/png',
  filename: 'avatar.png'
}, 'avatar');

if (!report.ok) {
  // Reject the upload. Every finding is frozen and bounded.
  console.error(report.findings);
}

const simpleBoolean = isSafeUpload({
  bytes: uploadedBytes,
  contentType: 'image/png',
  filename: 'avatar.png'
}, 'avatar');
```

`auditUpload` compares all three attacker-controlled signals together:

- the declared `Content-Type`
- the filename and its extension chain
- the actual bytes and embedded secondary signatures

A file named `photo.jpg` and declared as `image/jpeg` is rejected if its bytes are HTML, SVG, PHP, an executable, a PDF, a ZIP, or another mismatched type. Embedded content such as GIFAR-style GIF plus ZIP data, PNG plus HTML, JPEG plus PHP, and PDF plus ZIP is reported as a polyglot.

## Quick start: safe downloads

```js
import {
  auditContentDisposition,
  buildContentDisposition
} from 'mimecage';

const value = buildContentDisposition('../../résumé final.pdf');

// Use as a header value.
response.setHeader('Content-Disposition', value);
response.setHeader('X-Content-Type-Options', 'nosniff');

const audit = auditContentDisposition(value, 'download');
if (!audit.ok) throw new Error('unsafe disposition');
```

The builder removes path separators, traversal text, NUL and CRLF characters, Unicode bidi controls, quotes, backslashes, trailing dots and spaces, and Windows device-name collisions. It emits both a conservative ASCII legacy fallback and a correctly percent-encoded UTF-8 `filename*` value.

## Strict Content-Type parsing

```js
import { auditContentType, formatContentType, parseContentType } from 'mimecage';

const parsed = parseContentType('image/png; charset=utf-8');
const canonical = formatContentType(parsed);
const audit = auditContentType('text/html', 'strict');
```

The parser is linear and deliberately strict. It rejects:

- CR, LF, NUL, C0 and C1 controls, bidi controls, and Unicode whitespace
- malformed tokens and malformed quoted strings
- duplicate parameters, including case-insensitive duplicates
- dangerous stateful or XSS-associated charsets such as UTF-7, ISO-2022-JP, and HZ-GB-2312
- missing, oversized, or invalid `multipart/form-data` boundaries
- leading or trailing whitespace that can hide smuggled text
- overlong headers and excessive parameter counts

`auditContentType` additionally enforces the selected MIME allowlist and denylist. The `download` preset can require evidence that the response uses `X-Content-Type-Options: nosniff` through the audit option `{ nosniff: true }`.

## Magic-byte recognition

```js
import { sniffBytes } from 'mimecage';

const result = sniffBytes(bytes);
console.log(result.type, result.mime, result.polyglot.detected);
```

The recognizer covers more than 30 real format families, including:

- PNG, JPEG, GIF87a and GIF89a, WebP, AVIF, HEIF, BMP, ICO, TIFF
- PDF
- ZIP, DOCX, XLSX, PPTX, JAR, APK
- gzip, bzip2, xz, zstd, 7z, tar, RAR
- MP3, MP4, WebM or Matroska, Ogg, WAV, FLAC
- WebAssembly, ELF, Mach-O, MZ or PE, Java class files
- SQLite
- UTF-8 and UTF-16 plain text
- HTML, SVG, XML, PHP, JSP or ASP, Windows batch, PowerShell, and shebang scripts

The ZIP subtype recognizer is intentionally conservative. It uses bounded evidence in the initial archive data and always reports generic ZIP as an underlying container match for OOXML, OpenDocument, EPUB, JAR, and APK inputs.

## Polyglot detection

Magic-byte recognition is not enough. A browser, archive extractor, or parser may interpret later bytes differently from the first bytes. `mimecage` scans the input for secondary signatures, including active markup in ASCII and UTF-16 forms, PHP, JSP, PDF, ZIP, ELF, PE with real header context, Mach-O, WebAssembly, Java class files, and PDF JavaScript names.

By default the scan covers the whole input. A smaller `polyglotWindowBytes` value is an explicit performance tradeoff: within small inputs it scans the whole body, while larger inputs are limited to bounded header and trailer windows and payloads outside those windows are not claimed to be detected.

## Content-Disposition auditing

```js
import { parseContentDisposition, auditContentDisposition } from 'mimecage';

const parsed = parseContentDisposition(headerValue);
const report = auditContentDisposition(headerValue, 'download', {
  contentType: 'application/pdf'
});
```

The auditor detects:

- header injection and control characters
- duplicate parameters
- RFC 2231 filename continuation smuggling
- malformed RFC 5987 encoding
- non-UTF-8 `filename*` values
- legacy and extended filename semantic divergence
- raw and percent-encoded path separators, traversal, controls, and bidi text in either filename form
- Unicode bidi controls and double-extension executable lures
- Windows reserved device names
- `inline` handling when policy forbids it or when active content, including PDF, is involved

## Policy presets

| Preset | Purpose | Important behavior |
| --- | --- | --- |
| `strict` | General safe upload default | images, PDF, and plain text only; magic and extension match required; active content, executables, and polyglots blocked |
| `avatar` | Avatar or profile image upload | PNG, JPEG, WebP, and GIF only; strict magic match; low default byte cap |
| `document` | Document upload | PDF, plain text, CSV, DOCX, and XLSX; no active HTML, SVG, or executables |
| `download` | Download response enforcement | no upload allowlist; active and executable types denied; attachment disposition and nosniff evidence required |

Create a custom policy by extending a preset:

```js
import { createMimePolicy } from 'mimecage';

const policy = createMimePolicy('avatar', {
  maxBytes: 512 * 1024,
  maxFindings: 0
});
```

Policies are deeply frozen copies. Caller-owned objects are never frozen. Unknown keys, invalid types, and prototype-pollution keys are rejected.

`maxFindings` limits detailed attacker-controlled findings in a report. It never disables rejection. When findings are suppressed, a fail-closed `MIMECAGE_FINDINGS_TRUNCATED` error is present. `maxFindings: 0` therefore means zero detailed attacker-controlled evidence, not zero enforcement.

## CLI

```sh
mimecage sniff file.bin --json
mimecage audit-upload file.bin --content-type image/png --filename avatar.png --policy avatar
mimecage audit-content-type 'image/png; charset=utf-8'
mimecage audit-disposition 'attachment; filename="report.pdf"'
mimecage safe-disposition --filename '../../résumé final.pdf'
```

Commands read bounded stdin when the file or value is omitted or is `-`. Text input is not trimmed, so hostile leading and trailing whitespace remains visible to the security parser. Audit commands exit `0` for allow, `1` for deny, and `2` for usage or input errors. Terminal output neutralizes ANSI controls, C0 and C1 controls, bidi controls, and Unicode line or paragraph separators.

## API summary

- `parseContentType(value, options)`
- `formatContentType(parsed, options)`
- `auditContentType(value, policy, options)`
- `sniffBytes(bytes, options)`
- `auditUpload(input, policy)`
- `isSafeUpload(input, policy)`
- `buildContentDisposition(filename, options)`
- `parseContentDisposition(value, options)`
- `auditContentDisposition(value, policy, options)`
- `encodeRFC5987Value(value)`
- `decodeRFC5987Value(value)`
- `inspectFilename(filename, options)`
- `sanitizeFilename(filename, options)`
- `extensionChain(filename)`
- `createMimePolicy(base, overrides)`
- `getPolicy(name)`
- `neutralizeTerminal(value)`

All parsing failures use `MimeCageError` with a stable `MIMECAGE_*` code, optional `detail`, and optional `offset`.

## Security boundaries and limitations

`mimecage` is a validation and enforcement layer, not an antivirus engine and not a sandbox. It does not decompress archives, recursively inspect archive members, render images, execute media parsers, or prove that a file is benign. It prevents high-impact parser confusion, MIME spoofing, active-content smuggling, common polyglots, and download header injection.

For uploaded archives, unpack in an isolated process and audit every extracted member separately. For images that will be re-served, consider transcoding them in addition to byte validation. Always send `X-Content-Type-Options: nosniff` and a restrictive Content Security Policy on download responses.

## CommonJS and TypeScript

```js
const { auditUpload } = require('mimecage');
```

```ts
import { auditUpload, type UploadAuditReport } from 'mimecage';
```

The package exports ESM from `src/index.mjs`, CommonJS from generated `cjs/index.cjs`, and declarations from `types/index.d.ts`.

## Development

```sh
npm test
node scripts/build-cjs.mjs --check
node scripts/check-types.mjs
node scripts/cli-smoke.mjs
npm pack --dry-run
```

The test suite is deterministic and includes parser adversarial cases, magic-byte fixtures, polyglots, double extensions, RTLO filenames, RFC 5987 divergence attacks, CLI terminal neutralization, ESM and CommonJS parity, type declaration checks, and repository hygiene checks.

## License

MIT. See `LICENSE`.
