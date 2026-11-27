# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 1.x | Yes |

## Reporting a vulnerability

Do not open a public issue for a vulnerability that can bypass MIME enforcement, polyglot detection, header-injection defenses, prototype-pollution protections, or byte caps.

Report vulnerabilities privately through GitHub Security Advisories for this repository. Include a minimal proof of concept, the exact policy used, the affected version, the Node.js version, and whether the issue affects upload validation, download disposition generation, CLI output, or TypeScript packaging.

If a proof of concept contains malware or executable content, encode it as inert hexadecimal bytes. Do not attach live malware.

## Security response goals

- Initial acknowledgement within 7 days
- Triage decision within 14 days
- Coordinated fix and advisory when a vulnerability is confirmed

## Scope

In scope:

- incorrect acceptance of mismatched or polyglot content under a strict preset
- Content-Type or Content-Disposition parser differentials that hide active content
- CRLF, NUL, Unicode separator, or terminal-control injection
- prototype pollution or mutation of frozen policies and reports
- bypasses of documented pre-copy byte caps
- incorrect TypeScript declarations that hide a security-relevant API shape

Out of scope:

- complete antivirus detection or malware classification
- recursive archive inspection
- vulnerabilities in downstream image, PDF, archive, browser, or operating-system parsers
- denial of service requiring input already above documented byte caps
- denial of service or reduced detection coverage that follows only from an operator explicitly configuring a small `polyglotWindowBytes` value

## Hardening guidance

Always combine `mimecage` with these defenses:

- `X-Content-Type-Options: nosniff`
- restrictive Content Security Policy
- isolated archive extraction and per-member validation
- authenticated malware scanning where required
- image or document transcoding for high-risk content
- strict server-side size, rate, memory, and processing-time limits
