#!/usr/bin/env node

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  MIMECAGE_VERSION,
  auditContentDisposition,
  auditContentType,
  auditUpload,
  buildContentDisposition,
  neutralizeTerminal,
  sniffBytes
} from '../src/index.mjs';

const MAX_INPUT_BYTES = 25 * 1024 * 1024;

class CliUsageError extends Error {
  constructor(message) {
    super(message);
    this.name = 'CliUsageError';
  }
}

function usage() {
  return [
    'mimecage ' + MIMECAGE_VERSION,
    '',
    'Usage:',
    '  mimecage sniff [file] [--json]',
    '  mimecage audit-upload [file] --content-type <mime> [--filename <name>] [--policy <name>] [--json]',
    '  mimecage audit-content-type [value] [--policy <name>] [--json]',
    '  mimecage audit-disposition [value] [--policy <name>] [--json]',
    '  mimecage safe-disposition --filename <name> [--json]',
    '',
    'Input is read from stdin when file or value is omitted or is a single dash.',
    'Audit commands exit 0 for allow, 1 for deny, and 2 for usage or input errors.'
  ].join('\n');
}

function parseArgs(argv) {
  const options = { json: false };
  const positional = [];
  const valueOptions = new Set(['--policy', '--content-type', '--filename']);
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--json') {
      options.json = true;
    } else if (arg === '--help' || arg === '-h') {
      options.help = true;
    } else if (arg === '--version' || arg === '-v') {
      options.version = true;
    } else if (valueOptions.has(arg)) {
      index += 1;
      if (index >= argv.length) throw new CliUsageError(arg + ' requires a value');
      options[arg.slice(2)] = argv[index];
    } else if (arg.startsWith('--')) {
      throw new CliUsageError('unknown option ' + neutralizeTerminal(arg));
    } else {
      positional.push(arg);
    }
  }
  return { options, positional };
}

async function readStdinBytes(limit) {
  const chunks = [];
  let total = 0;
  for await (const chunk of process.stdin) {
    const bytes = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
    if (total + bytes.byteLength > limit) {
      throw new CliUsageError('stdin exceeds the ' + limit + ' byte input cap');
    }
    chunks.push(new Uint8Array(bytes));
    total += bytes.byteLength;
  }
  const output = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    output.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return output;
}

function readFileBytes(file) {
  const stat = fs.statSync(file);
  if (!stat.isFile()) throw new CliUsageError('input path is not a regular file');
  if (stat.size > MAX_INPUT_BYTES) throw new CliUsageError('input file exceeds the ' + MAX_INPUT_BYTES + ' byte input cap');
  return new Uint8Array(fs.readFileSync(file));
}

async function inputBytes(positional) {
  if (positional.length > 1) throw new CliUsageError('too many file arguments');
  const file = positional.length > 0 ? positional[0] : '-';
  if (file === '-') return readStdinBytes(MAX_INPUT_BYTES);
  return readFileBytes(file);
}

function decodeText(bytes) {
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    throw new CliUsageError('stdin text is not valid UTF-8');
  }
}

async function inputText(positional) {
  if (positional.length > 1) throw new CliUsageError('too many value arguments');
  if (positional.length > 0 && positional[0] !== '-') return positional[0];
  return decodeText(await readStdinBytes(1024 * 1024));
}

function neutralizeData(value) {
  if (typeof value === 'string') return neutralizeTerminal(value);
  if (Array.isArray(value)) return value.map((item) => neutralizeData(item));
  if (value !== null && typeof value === 'object') {
    const output = {};
    for (const key of Object.keys(value)) {
      Object.defineProperty(output, neutralizeTerminal(key), {
        value: neutralizeData(value[key]),
        enumerable: true,
        writable: true,
        configurable: true
      });
    }
    return output;
  }
  return value;
}

function printJson(value) {
  process.stdout.write(JSON.stringify(neutralizeData(value), null, 2) + '\n');
}

function printReport(report) {
  process.stdout.write((report.ok ? 'allow' : 'deny') + '\n');
  for (const item of report.findings) {
    const offset = Number.isSafeInteger(item.offset) ? ' at offset ' + item.offset : '';
    process.stdout.write('- ' + neutralizeTerminal(item.severity) + ' ' + neutralizeTerminal(item.code) + offset + ' ' + neutralizeTerminal(item.message) + '\n');
  }
}

function printSniff(result) {
  process.stdout.write('type ' + neutralizeTerminal(result.type) + '\n');
  process.stdout.write('mime ' + neutralizeTerminal(result.mime) + '\n');
  process.stdout.write('size ' + result.size + '\n');
  process.stdout.write('polyglot ' + (result.polyglot.detected ? 'detected' : 'not-detected') + '\n');
}

async function main() {
  const { options, positional } = parseArgs(process.argv.slice(2));
  if (options.help) {
    process.stdout.write(usage() + '\n');
    return 0;
  }
  if (options.version) {
    process.stdout.write('mimecage ' + MIMECAGE_VERSION + '\n');
    return 0;
  }
  const command = positional.shift();
  if (command === undefined) throw new CliUsageError('missing command');

  if (command === 'sniff') {
    const bytes = await inputBytes(positional);
    const result = sniffBytes(bytes, { maxBytes: MAX_INPUT_BYTES });
    if (options.json) printJson(result);
    else printSniff(result);
    return result.recognized ? 0 : 1;
  }

  if (command === 'audit-upload') {
    const bytes = await inputBytes(positional);
    const filename = typeof options.filename === 'string'
      ? options.filename
      : positional.length > 0 && positional[0] !== '-'
        ? path.basename(positional[0])
        : 'upload.bin';
    const report = auditUpload({
      bytes,
      contentType: typeof options['content-type'] === 'string' ? options['content-type'] : '',
      filename
    }, options.policy === undefined ? 'strict' : options.policy);
    if (options.json) printJson(report);
    else printReport(report);
    return report.ok ? 0 : 1;
  }

  if (command === 'audit-content-type') {
    const value = await inputText(positional);
    const report = auditContentType(value, options.policy === undefined ? 'strict' : options.policy);
    if (options.json) printJson(report);
    else printReport(report);
    return report.ok ? 0 : 1;
  }

  if (command === 'audit-disposition') {
    const value = await inputText(positional);
    const report = auditContentDisposition(
      value,
      options.policy === undefined ? 'download' : options.policy,
      typeof options['content-type'] === 'string' ? { contentType: options['content-type'] } : {}
    );
    if (options.json) printJson(report);
    else printReport(report);
    return report.ok ? 0 : 1;
  }

  if (command === 'safe-disposition') {
    const filename = typeof options.filename === 'string' ? options.filename : positional[0];
    if (typeof filename !== 'string') throw new CliUsageError('safe-disposition requires --filename or a positional filename');
    const value = buildContentDisposition(filename);
    if (options.json) printJson({ contentDisposition: value });
    else process.stdout.write(neutralizeTerminal(value) + '\n');
    return 0;
  }

  throw new CliUsageError('unknown command ' + neutralizeTerminal(command));
}

let invoked = false;
if (process.argv[1]) {
  try {
    invoked = fs.realpathSync(fileURLToPath(import.meta.url)) === fs.realpathSync(path.resolve(process.argv[1]));
  } catch {
    invoked = fileURLToPath(import.meta.url) === path.resolve(process.argv[1]);
  }
}
if (invoked) {
  main().then((status) => {
    process.exitCode = status;
  }).catch((error) => {
    const message = error instanceof CliUsageError ? error.message : 'unexpected CLI failure';
    process.stderr.write('mimecage error ' + neutralizeTerminal(message) + '\n');
    if (!(error instanceof CliUsageError) && error && error.code) {
      process.stderr.write('mimecage error-code ' + neutralizeTerminal(error.code) + '\n');
    }
    process.exitCode = 2;
  });
}
