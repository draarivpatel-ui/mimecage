import { ACTIVE_MIME_TYPES, CODE, DANGEROUS_CHARSETS, EXECUTABLE_MIME_TYPES, MIMECAGE_ERROR_CODES, MIMECAGE_SEVERITY, MIMECAGE_VERSION } from './constants.mjs';
import { MimeCageError } from './errors.mjs';
import { auditContentType, formatContentType, parseContentType } from './content-type.mjs';
import { MAGIC_SIGNATURES, sniffBytes } from './sniff.mjs';
import { auditUpload, isSafeUpload } from './upload.mjs';
import { ACTIVE_EXTENSIONS, EXECUTABLE_EXTENSIONS, extensionChain, inspectFilename, sanitizeFilename } from './filename.mjs';
import { auditContentDisposition, buildContentDisposition, decodeRFC5987Value, encodeRFC5987Value, parseContentDisposition } from './disposition.mjs';
import { MIME_POLICIES, MIMECAGE_DEFAULT_POLICY, createMimePolicy, getPolicy } from './policy.mjs';
import { neutralizeTerminal } from './utils.mjs';


const mimecage = Object.freeze({
  ACTIVE_EXTENSIONS,
  ACTIVE_MIME_TYPES,
  CODE,
  DANGEROUS_CHARSETS,
  EXECUTABLE_EXTENSIONS,
  EXECUTABLE_MIME_TYPES,
  MAGIC_SIGNATURES,
  MIMECAGE_DEFAULT_POLICY,
  MIMECAGE_ERROR_CODES,
  MIMECAGE_SEVERITY,
  MIMECAGE_VERSION,
  MIME_POLICIES,
  MimeCageError,
  auditContentDisposition,
  auditContentType,
  auditUpload,
  buildContentDisposition,
  createMimePolicy,
  decodeRFC5987Value,
  encodeRFC5987Value,
  extensionChain,
  formatContentType,
  getPolicy,
  inspectFilename,
  isSafeUpload,
  neutralizeTerminal,
  parseContentDisposition,
  parseContentType,
  sanitizeFilename,
  sniffBytes
});

export default mimecage;

export {
  ACTIVE_EXTENSIONS,
  ACTIVE_MIME_TYPES,
  CODE,
  DANGEROUS_CHARSETS,
  EXECUTABLE_EXTENSIONS,
  EXECUTABLE_MIME_TYPES,
  MAGIC_SIGNATURES,
  MIMECAGE_DEFAULT_POLICY,
  MIMECAGE_ERROR_CODES,
  MIMECAGE_SEVERITY,
  MIMECAGE_VERSION,
  MIME_POLICIES,
  MimeCageError,
  auditContentDisposition,
  auditContentType,
  auditUpload,
  buildContentDisposition,
  createMimePolicy,
  decodeRFC5987Value,
  encodeRFC5987Value,
  extensionChain,
  formatContentType,
  getPolicy,
  inspectFilename,
  isSafeUpload,
  neutralizeTerminal,
  parseContentDisposition,
  parseContentType,
  sanitizeFilename,
  sniffBytes
};
