# Contributing

Thank you for helping improve `mimecage`.

## Ground rules

- Keep the package zero-dependency at runtime.
- Do not add generated files by hand. Edit `src/*.mjs` and regenerate `cjs/index.cjs` with `node scripts/build-cjs.mjs`.
- Keep support for Node.js 18 and newer.
- Keep both ESM and CommonJS behavior identical.
- Keep TypeScript declarations strict and free of unsafe types.
- Add regression tests for every security fix.
- Do not weaken fail-closed behavior to make a parser more permissive.

## Development workflow

```sh
npm test
node scripts/build-cjs.mjs --check
node scripts/check-types.mjs
node scripts/cli-smoke.mjs
node examples/strict-upload.mjs
node examples/download-response.mjs
node examples/polyglot-scan.mjs
npm pack --dry-run
```

All commands must pass without warnings before a change is submitted.

## Security changes

Security-sensitive changes need tests for both the attack and the valid use case. Include parser offsets where relevant. If the change affects generated output, verify it in a real byte-for-byte assertion rather than only checking for a passing boolean.

## Style

- Use small pure functions and linear parsing logic.
- Avoid dynamic regular expressions built from attacker-controlled strings.
- Do not copy attacker-controlled raw header text into report messages.
- Do not freeze caller-owned objects.
- Preserve exact byte caps before copying input.
- Keep CLI output terminal-safe.
