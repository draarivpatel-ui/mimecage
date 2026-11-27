import { ACTIVE_MIME_TYPES, CODE, DANGEROUS_CHARSETS, EXECUTABLE_MIME_TYPES } from './constants.mjs';
import { MimeCageError } from './errors.mjs';
import { resolveMimePolicy } from './policy.mjs';
import { finalizeAuditReport, finding } from './report.mjs';
import { boundedDetail, deepFreezeCopy, fail, inspectHeaderText, integerOption, isPlainObject, isToken, isTokenCharCode, mimeMatches, utf8Length } from './utils.mjs';

const MAX_PARAMETERS = 32;

function headerProblem(value, tooLongCode, invalidPrefix) {
  const inspection = inspectHeaderText(value);
  if (inspection.kind === null) return null;
  if (inspection.kind === 'crlf' || inspection.kind === 'nul') return { code: invalidPrefix + '_INJECTION', inspection };
  if (inspection.kind === 'control') return { code: invalidPrefix + '_CONTROL', inspection };
  if (inspection.kind === 'bidi') return { code: invalidPrefix + '_BIDI', inspection };
  return { code: invalidPrefix + '_WHITESPACE', inspection };
}

function assertContentTypeInput(value, maxLength) {
  if (typeof value !== 'string') fail(CODE.INVALID_INPUT, 'Content-Type value must be a string');
  if (value.length === 0) fail(CODE.CONTENT_TYPE_MISSING, 'Content-Type value is empty', undefined, 0);
  if (value.length > maxLength || utf8Length(value) > maxLength) {
    fail(CODE.CONTENT_TYPE_TOO_LONG, 'Content-Type value exceeds the configured length cap', { maxLength });
  }
  const problem = headerProblem(value, CODE.CONTENT_TYPE_TOO_LONG, 'MIMECAGE_CONTENT_TYPE');
  if (problem !== null) {
    fail(problem.code, 'Content-Type contains forbidden header text', problem.inspection.kind, problem.inspection.offset);
  }
  if (value.charCodeAt(0) === 32 || value.charCodeAt(value.length - 1) === 32) {
    fail(CODE.CONTENT_TYPE_INVALID, 'Content-Type must not have leading or trailing whitespace', undefined, 0);
  }
}

function tokenAt(value, start, code, label) {
  let end = start;
  while (end < value.length && isTokenCharCode(value.charCodeAt(end))) end += 1;
  if (end === start) fail(code, label + ' must start with a valid RFC token character', undefined, start);
  return { value: value.slice(start, end), end };
}

function parseQuotedString(value, start) {
  let index = start + 1;
  let output = '';
  while (index < value.length) {
    const code = value.charCodeAt(index);
    if (code === 34) return { value: output, end: index + 1 };
    if (code === 92) {
      index += 1;
      if (index >= value.length) fail(CODE.CONTENT_TYPE_PARAMETER_VALUE_INVALID, 'quoted-string ends after an escape character', undefined, index);
      const escaped = value.charCodeAt(index);
      if (escaped < 32 || escaped > 126) fail(CODE.CONTENT_TYPE_PARAMETER_VALUE_INVALID, 'quoted-string escape is not printable ASCII', undefined, index);
      output += value[index];
      index += 1;
      continue;
    }
    if (code < 32 || code > 126) fail(CODE.CONTENT_TYPE_PARAMETER_VALUE_INVALID, 'quoted-string must contain printable ASCII only', undefined, index);
    output += value[index];
    index += 1;
  }
  fail(CODE.CONTENT_TYPE_PARAMETER_VALUE_INVALID, 'quoted-string is not closed', undefined, start);
}

function validBoundaryChar(code) {
  if (code >= 48 && code <= 57) return true;
  if (code >= 65 && code <= 90) return true;
  if (code >= 97 && code <= 122) return true;
  return code === 32 || code === 39 || code === 40 || code === 41 || code === 43 ||
    code === 95 || code === 44 || code === 45 || code === 46 || code === 47 ||
    code === 58 || code === 61 || code === 63;
}

function validateBoundary(boundary, offset) {
  if (typeof boundary !== 'string' || boundary.length < 1 || boundary.length > 70) {
    fail(CODE.MULTIPART_BOUNDARY_INVALID, 'multipart boundary must be 1 to 70 characters', undefined, offset);
  }
  if (boundary.startsWith(' ') || boundary.endsWith(' ')) {
    fail(CODE.MULTIPART_BOUNDARY_INVALID, 'multipart boundary must not start or end with a space', undefined, offset);
  }
  for (let index = 0; index < boundary.length; index += 1) {
    if (!validBoundaryChar(boundary.charCodeAt(index))) {
      fail(CODE.MULTIPART_BOUNDARY_INVALID, 'multipart boundary contains a forbidden character', undefined, offset + index);
    }
  }
}

export function parseContentType(value, options = {}) {
  if (!isPlainObject(options)) fail(CODE.INVALID_INPUT, 'parse options must be a plain object');
  const maxLength = integerOption(options, 'maxLength', 1024, 1, 16384);
  assertContentTypeInput(value, maxLength);
  let index = 0;
  const typePart = tokenAt(value, index, CODE.CONTENT_TYPE_TYPE_INVALID, 'media type');
  const type = typePart.value.toLowerCase();
  index = typePart.end;
  if (value[index] !== '/') fail(CODE.CONTENT_TYPE_TYPE_INVALID, 'media type must be followed by a slash', undefined, index);
  index += 1;
  const subtypePart = tokenAt(value, index, CODE.CONTENT_TYPE_SUBTYPE_INVALID, 'media subtype');
  const subtype = subtypePart.value.toLowerCase();
  index = subtypePart.end;
  if (type.includes('*')) fail(CODE.CONTENT_TYPE_INVALID, 'Content-Type must not use a wildcard media type', type, 0);
  if (subtype.includes('*')) fail(CODE.CONTENT_TYPE_INVALID, 'Content-Type must not use a wildcard media subtype', type + '/*', typePart.end + 1);
  const mediaType = type + '/' + subtype;
  const parameters = {};
  const parameterOrder = [];
  const parameterOffsets = {};

  while (index < value.length) {
    while (index < value.length && value[index] === ' ') index += 1;
    if (index >= value.length) fail(CODE.CONTENT_TYPE_INVALID, 'Content-Type ends with whitespace', undefined, index);
    if (value[index] !== ';') fail(CODE.CONTENT_TYPE_INVALID, 'unexpected text after media type', undefined, index);
    index += 1;
    while (index < value.length && value[index] === ' ') index += 1;
    if (index >= value.length) fail(CODE.CONTENT_TYPE_PARAMETER_NAME_INVALID, 'parameter is missing after semicolon', undefined, index);
    if (parameterOrder.length >= MAX_PARAMETERS) fail(CODE.CONTENT_TYPE_INVALID, 'too many Content-Type parameters', { maxParameters: MAX_PARAMETERS }, index);
    const nameOffset = index;
    const namePart = tokenAt(value, index, CODE.CONTENT_TYPE_PARAMETER_NAME_INVALID, 'parameter name');
    const name = namePart.value.toLowerCase();
    index = namePart.end;
    if (value[index] !== '=') fail(CODE.CONTENT_TYPE_PARAMETER_NAME_INVALID, 'parameter name must be followed by equals without whitespace', undefined, index);
    index += 1;
    if (index >= value.length) fail(CODE.CONTENT_TYPE_PARAMETER_VALUE_INVALID, 'parameter value is missing', undefined, index);
    let parameterValue;
    if (value[index] === '"') {
      const quoted = parseQuotedString(value, index);
      parameterValue = quoted.value;
      index = quoted.end;
    } else {
      const valuePart = tokenAt(value, index, CODE.CONTENT_TYPE_PARAMETER_VALUE_INVALID, 'parameter value');
      parameterValue = valuePart.value;
      index = valuePart.end;
    }
    if (Object.prototype.hasOwnProperty.call(parameters, name)) {
      fail(CODE.CONTENT_TYPE_PARAMETER_DUPLICATE, 'duplicate Content-Type parameter', name, nameOffset);
    }
    Object.defineProperty(parameters, name, {
      value: parameterValue,
      writable: true,
      enumerable: true,
      configurable: true
    });
    parameterOrder.push(name);
    parameterOffsets[name] = nameOffset;
  }

  if (Object.prototype.hasOwnProperty.call(parameters, 'charset')) {
    const charset = parameters.charset.toLowerCase();
    if (DANGEROUS_CHARSETS.includes(charset)) {
      fail(CODE.CONTENT_TYPE_CHARSET_DANGEROUS, 'charset is associated with cross-site scripting or stateful encoding attacks', charset, parameterOffsets.charset);
    }
  }
  if (type === 'multipart') {
    const boundary = parameters.boundary;
    if (mediaType === 'multipart/form-data' && boundary === undefined) {
      fail(CODE.MULTIPART_BOUNDARY_MISSING, 'multipart/form-data requires a boundary parameter');
    }
    if (boundary !== undefined) validateBoundary(boundary, parameterOffsets.boundary || 0);
  }

  const output = { type, subtype, mediaType, parameters, parameterOrder };
  if (parameters.boundary !== undefined) output.boundary = parameters.boundary;
  return deepFreezeCopy(output);
}

function quoteParameterValue(value) {
  if (isToken(value)) return value;
  let output = '"';
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code < 32 || code > 126) fail(CODE.CONTENT_TYPE_PARAMETER_VALUE_INVALID, 'cannot format non-ASCII or control parameter text', undefined, index);
    if (code === 34 || code === 92) output += '\\';
    output += value[index];
  }
  output += '"';
  return output;
}

export function formatContentType(parsed, options = {}) {
  if (!isPlainObject(parsed)) fail(CODE.INVALID_INPUT, 'parsed Content-Type must be a plain object');
  const type = typeof parsed.type === 'string' ? parsed.type.toLowerCase() : '';
  const subtype = typeof parsed.subtype === 'string' ? parsed.subtype.toLowerCase() : '';
  if (!isToken(type)) fail(CODE.CONTENT_TYPE_TYPE_INVALID, 'formatted media type is invalid');
  if (!isToken(subtype)) fail(CODE.CONTENT_TYPE_SUBTYPE_INVALID, 'formatted media subtype is invalid');
  if (!isPlainObject(parsed.parameters)) fail(CODE.CONTENT_TYPE_INVALID, 'formatted parameters must be an object');
  const order = Array.isArray(parsed.parameterOrder) ? parsed.parameterOrder.slice() : Object.keys(parsed.parameters);
  const seen = new Set();
  const pieces = [type + '/' + subtype];
  for (const originalName of order) {
    if (typeof originalName !== 'string') fail(CODE.CONTENT_TYPE_PARAMETER_NAME_INVALID, 'parameter order contains a non-string name');
    const name = originalName.toLowerCase();
    if (!isToken(name)) fail(CODE.CONTENT_TYPE_PARAMETER_NAME_INVALID, 'formatted parameter name is invalid', name);
    if (seen.has(name)) fail(CODE.CONTENT_TYPE_PARAMETER_DUPLICATE, 'formatted parameter is duplicated', name);
    if (!Object.prototype.hasOwnProperty.call(parsed.parameters, originalName) && !Object.prototype.hasOwnProperty.call(parsed.parameters, name)) {
      fail(CODE.CONTENT_TYPE_INVALID, 'parameter order names a missing parameter', name);
    }
    const rawValue = Object.prototype.hasOwnProperty.call(parsed.parameters, originalName) ? parsed.parameters[originalName] : parsed.parameters[name];
    if (typeof rawValue !== 'string') fail(CODE.CONTENT_TYPE_PARAMETER_VALUE_INVALID, 'formatted parameter value must be a string', name);
    seen.add(name);
    pieces.push('; ' + name + '=' + quoteParameterValue(rawValue));
  }
  for (const key of Object.keys(parsed.parameters)) {
    if (!seen.has(key.toLowerCase())) {
      const rawValue = parsed.parameters[key];
      if (typeof rawValue !== 'string') fail(CODE.CONTENT_TYPE_PARAMETER_VALUE_INVALID, 'formatted parameter value must be a string', key);
      pieces.push('; ' + key.toLowerCase() + '=' + quoteParameterValue(rawValue));
    }
  }
  const output = pieces.join('');
  const maxLength = integerOption(options, 'maxLength', 1024, 1, 16384);
  parseContentType(output, { maxLength });
  return output;
}

export function auditContentType(value, policyInput, options = {}) {
  const policy = resolveMimePolicy(policyInput);
  if (!isPlainObject(options)) fail(CODE.INVALID_INPUT, 'audit options must be a plain object');
  const findings = [];
  let parsed = null;
  let normalized = null;
  try {
    parsed = parseContentType(value, { maxLength: policy.maxHeaderLength });
    normalized = formatContentType(parsed, { maxLength: policy.maxHeaderLength });
  } catch (error) {
    if (error instanceof MimeCageError) {
      findings.push(finding(error.code, error.message.slice(error.code.length + 2), error.detail, error.offset));
    } else {
      findings.push(finding(CODE.CONTENT_TYPE_INVALID, 'Content-Type could not be parsed'));
    }
  }
  if (parsed !== null) {
    const active = ACTIVE_MIME_TYPES.includes(parsed.mediaType);
    const executable = EXECUTABLE_MIME_TYPES.includes(parsed.mediaType);
    const denied = mimeMatches(parsed.mediaType, policy.denyTypes);
    if ((active && policy.blockActiveContent) || (executable && policy.blockExecutables) || denied) {
      findings.push(finding(
        active ? CODE.ACTIVE_TYPE : executable ? CODE.EXECUTABLE_TYPE : CODE.CONTENT_TYPE_DISALLOWED,
        active ? 'active MIME type is forbidden by policy' : executable ? 'executable MIME type is forbidden by policy' : 'MIME type is explicitly denied by policy',
        parsed.mediaType
      ));
    }
    if (policy.allowedTypes !== null && !mimeMatches(parsed.mediaType, policy.allowedTypes)) {
      findings.push(finding(CODE.TYPE_NOT_ALLOWED, 'MIME type is outside the policy allowlist', parsed.mediaType));
    }
    if (policy.requireNosniff && options.nosniff !== true) {
      findings.push(finding(CODE.NOSNIFF_REQUIRED, 'X-Content-Type-Options nosniff is required by policy'));
    }
  }
  return finalizeAuditReport('content-type', policy.name, findings, {
    contentType: parsed,
    normalized,
    inputPreview: typeof value === 'string' ? boundedDetail(value) : null
  }, policy.maxFindings);
}
