# Changelog

All notable changes to this project are documented in this file.

The format is based on Keep a Changelog, and this project uses semantic versioning.

## [1.0.0] - 2026-11-27

### Added

- Strict RFC 9110 style Content-Type parser, formatter, and policy auditor
- Protection against CRLF, NUL, control, bidi, Unicode whitespace, duplicate parameter, dangerous charset, and multipart boundary attacks
- Magic-byte recognition for more than 30 file families
- Simultaneous Content-Type, filename, extension, and byte mismatch detection
- Full-input polyglot detection by default, with optional bounded header and trailer windows
- GIFAR, image plus HTML, image plus PHP, and PDF plus ZIP regression coverage
- RFC 6266 and RFC 5987 Content-Disposition parser, builder, and auditor
- Legacy and extended filename divergence detection
- Windows reserved device-name, path traversal, double-extension, and RTLO filename defenses
- Strict, avatar, document, and download policy presets
- Typed errors with stable public error codes
- Zero-dependency dual ESM and CommonJS package builds
- Strict TypeScript declarations
- Terminal-safe bounded CLI with JSON output
- Deterministic cross-platform test suite
