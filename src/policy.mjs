import { ACTIVE_MIME_TYPES, CODE, EXECUTABLE_MIME_TYPES } from './constants.mjs';
import { assertSafeInteger, deepFreezeCopy, fail, inspectHeaderText, isPlainObject } from './utils.mjs';

const IMAGE_AND_DOCUMENT_TYPES = [
  'image/png',
  'image/jpeg',
  'image/gif',
  'image/webp',
  'image/avif',
  'image/bmp',
  'image/x-icon',
  'image/tiff',
  'application/pdf',
  'text/plain'
];

const OOXML_TYPES = [
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
];

const POLICY_KEYS = Object.freeze([
  'name',
  'allowedTypes',
  'denyTypes',
  'blockExecutables',
  'blockActiveContent',
  'requireMagicMatch',
  'requireExtensionMatch',
  'blockPolyglot',
  'requireNosniff',
  'requireAttachment',
  'allowInline',
  'maxBytes',
  'maxHeaderLength',
  'maxFilenameBytes',
  'maxFindings',
  'polyglotWindowBytes'
]);

function policyObject(name, values) {
  return deepFreezeCopy(Object.assign({ name }, values));
}

export const MIME_POLICIES = deepFreezeCopy({
  strict: policyObject('strict', {
    allowedTypes: IMAGE_AND_DOCUMENT_TYPES,
    denyTypes: ACTIVE_MIME_TYPES.concat(EXECUTABLE_MIME_TYPES),
    blockExecutables: true,
    blockActiveContent: true,
    requireMagicMatch: true,
    requireExtensionMatch: true,
    blockPolyglot: true,
    requireNosniff: false,
    requireAttachment: false,
    allowInline: false,
    maxBytes: 10 * 1024 * 1024,
    maxHeaderLength: 1024,
    maxFilenameBytes: 120,
    maxFindings: 100,
    polyglotWindowBytes: 1024 * 1024 * 1024
  }),
  avatar: policyObject('avatar', {
    allowedTypes: ['image/png', 'image/jpeg', 'image/webp', 'image/gif'],
    denyTypes: ACTIVE_MIME_TYPES.concat(EXECUTABLE_MIME_TYPES),
    blockExecutables: true,
    blockActiveContent: true,
    requireMagicMatch: true,
    requireExtensionMatch: true,
    blockPolyglot: true,
    requireNosniff: false,
    requireAttachment: false,
    allowInline: false,
    maxBytes: 2 * 1024 * 1024,
    maxHeaderLength: 1024,
    maxFilenameBytes: 100,
    maxFindings: 100,
    polyglotWindowBytes: 1024 * 1024 * 1024
  }),
  document: policyObject('document', {
    allowedTypes: ['application/pdf', 'text/plain', 'text/csv'].concat(OOXML_TYPES),
    denyTypes: ACTIVE_MIME_TYPES.concat(EXECUTABLE_MIME_TYPES),
    blockExecutables: true,
    blockActiveContent: true,
    requireMagicMatch: true,
    requireExtensionMatch: true,
    blockPolyglot: true,
    requireNosniff: false,
    requireAttachment: false,
    allowInline: false,
    maxBytes: 25 * 1024 * 1024,
    maxHeaderLength: 1024,
    maxFilenameBytes: 140,
    maxFindings: 100,
    polyglotWindowBytes: 1024 * 1024 * 1024
  }),
  download: policyObject('download', {
    allowedTypes: null,
    denyTypes: ACTIVE_MIME_TYPES.concat(EXECUTABLE_MIME_TYPES),
    blockExecutables: true,
    blockActiveContent: true,
    requireMagicMatch: false,
    requireExtensionMatch: false,
    blockPolyglot: true,
    requireNosniff: true,
    requireAttachment: true,
    allowInline: false,
    maxBytes: 100 * 1024 * 1024,
    maxHeaderLength: 1024,
    maxFilenameBytes: 120,
    maxFindings: 100,
    polyglotWindowBytes: 1024 * 1024 * 1024
  })
});

export const MIMECAGE_DEFAULT_POLICY = MIME_POLICIES.strict;

function assertNoDangerousKeys(value, path = 'policy') {
  if (!isPlainObject(value) && !Array.isArray(value)) return;
  if (Array.isArray(value)) {
    for (let index = 0; index < value.length; index += 1) assertNoDangerousKeys(value[index], path + '[' + index + ']');
    return;
  }
  for (const key of Object.keys(value)) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
      fail(CODE.INVALID_POLICY, 'prototype pollution key rejected at ' + path);
    }
    assertNoDangerousKeys(value[key], path + '.' + key);
  }
}

function validMimePattern(value) {
  if (typeof value !== 'string' || value.length < 3 || value.length > 255) return false;
  if (inspectHeaderText(value).kind !== null) return false;
  if (!/^[A-Za-z0-9!#$%&'*+.^_`|~-]+\/[A-Za-z0-9!#$%&'*+.^_`|~-]+$/.test(value)) return false;
  const parts = value.split('/');
  if (parts.length !== 2 || parts[0].length === 0 || parts[1].length === 0) return false;
  const typeHasWildcard = parts[0].includes('*');
  const subtypeHasWildcard = parts[1].includes('*');
  if (typeHasWildcard && parts[0] !== '*') return false;
  if (subtypeHasWildcard && parts[1] !== '*') return false;
  if (parts[0] === '*' && parts[1] !== '*') return false;
  return true;
}

function normalizeMimeList(value, key) {
  if (value === null && key === 'allowedTypes') return null;
  if (!Array.isArray(value)) fail(CODE.INVALID_POLICY, key + ' must be an array of MIME types');
  const output = [];
  for (const item of value) {
    if (!validMimePattern(item)) fail(CODE.INVALID_POLICY, key + ' contains an invalid MIME type', item);
    output.push(item.toLowerCase());
  }
  return output;
}

function validatePolicyShape(input) {
  if (!isPlainObject(input)) fail(CODE.INVALID_POLICY, 'policy must be a plain object');
  assertNoDangerousKeys(input);
  for (const key of Object.keys(input)) {
    if (!POLICY_KEYS.includes(key)) fail(CODE.INVALID_POLICY, 'unknown policy key', key);
  }
  const output = {};
  for (const key of POLICY_KEYS) {
    if (input[key] !== undefined) {
      Object.defineProperty(output, key, {
        value: input[key],
        writable: true,
        enumerable: true,
        configurable: true
      });
    }
  }
  if (output.name !== undefined && (typeof output.name !== 'string' || output.name.length < 1 || output.name.length > 40 || inspectHeaderText(output.name).kind !== null)) {
    fail(CODE.INVALID_POLICY, 'policy name must be short header-safe text');
  }
  for (const key of ['allowedTypes', 'denyTypes']) {
    if (output[key] !== undefined) output[key] = normalizeMimeList(output[key], key);
  }
  for (const key of ['blockExecutables', 'blockActiveContent', 'requireMagicMatch', 'requireExtensionMatch', 'blockPolyglot', 'requireNosniff', 'requireAttachment', 'allowInline']) {
    if (output[key] !== undefined && typeof output[key] !== 'boolean') fail(CODE.INVALID_POLICY, key + ' must be boolean');
  }
  if (output.maxBytes !== undefined) assertSafeInteger(output.maxBytes, 'maxBytes', 1, 1024 * 1024 * 1024);
  if (output.maxHeaderLength !== undefined) assertSafeInteger(output.maxHeaderLength, 'maxHeaderLength', 64, 16384);
  if (output.maxFilenameBytes !== undefined) assertSafeInteger(output.maxFilenameBytes, 'maxFilenameBytes', 16, 1024);
  if (output.maxFindings !== undefined) assertSafeInteger(output.maxFindings, 'maxFindings', 0, 1000);
  if (output.polyglotWindowBytes !== undefined) assertSafeInteger(output.polyglotWindowBytes, 'polyglotWindowBytes', 256, 1024 * 1024 * 1024);
  return output;
}

function mergePolicy(base, overrides) {
  const merged = {};
  for (const key of POLICY_KEYS) {
    if (base[key] !== undefined) {
      Object.defineProperty(merged, key, {
        value: base[key],
        writable: true,
        enumerable: true,
        configurable: true
      });
    }
  }
  for (const key of Object.keys(overrides)) {
    Object.defineProperty(merged, key, {
      value: overrides[key],
      writable: true,
      enumerable: true,
      configurable: true
    });
  }
  if (typeof merged.name !== 'string') merged.name = 'custom';
  return deepFreezeCopy(merged);
}

export function getPolicy(name) {
  if (typeof name !== 'string' || !Object.prototype.hasOwnProperty.call(MIME_POLICIES, name)) {
    fail(CODE.INVALID_POLICY, 'unknown policy preset', name);
  }
  return MIME_POLICIES[name];
}

export function createMimePolicy(baseOrOverrides = 'strict', maybeOverrides = {}) {
  let base;
  let overrides;
  if (typeof baseOrOverrides === 'string') {
    base = getPolicy(baseOrOverrides);
    overrides = validatePolicyShape(maybeOverrides);
  } else {
    base = MIMECAGE_DEFAULT_POLICY;
    overrides = validatePolicyShape(baseOrOverrides);
    if (isPlainObject(maybeOverrides) && Object.keys(maybeOverrides).length > 0) {
      fail(CODE.INVALID_POLICY, 'overrides require a named base policy');
    }
  }
  return mergePolicy(base, overrides);
}

export function resolveMimePolicy(input) {
  if (input === undefined) return MIMECAGE_DEFAULT_POLICY;
  if (typeof input === 'string') return getPolicy(input);
  if (isPlainObject(input)) return createMimePolicy(input);
  fail(CODE.INVALID_POLICY, 'policy must be a preset name or plain object');
}
