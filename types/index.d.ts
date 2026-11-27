export type MimeCageSeverity = 'error' | 'warning' | 'info';
export type MimePolicyName = 'strict' | 'avatar' | 'document' | 'download';

export interface MimeCageErrorJson {
  name: string;
  code: string;
  message: string;
  detail: unknown;
  offset?: number;
}

export class MimeCageError extends Error {
  constructor(code: string, message: string, detail?: unknown, offset?: number);
  code: string;
  detail: unknown;
  offset?: number;
  toJSON(): MimeCageErrorJson;
}

export interface MimePolicy {
  readonly name: string;
  readonly allowedTypes: readonly string[] | null;
  readonly denyTypes: readonly string[];
  readonly blockExecutables: boolean;
  readonly blockActiveContent: boolean;
  readonly requireMagicMatch: boolean;
  readonly requireExtensionMatch: boolean;
  readonly blockPolyglot: boolean;
  readonly requireNosniff: boolean;
  readonly requireAttachment: boolean;
  readonly allowInline: boolean;
  readonly maxBytes: number;
  readonly maxHeaderLength: number;
  readonly maxFilenameBytes: number;
  readonly maxFindings: number;
  readonly polyglotWindowBytes: number;
}

export interface MimePolicyInput {
  readonly name?: string;
  readonly allowedTypes?: readonly string[] | null;
  readonly denyTypes?: readonly string[];
  readonly blockExecutables?: boolean;
  readonly blockActiveContent?: boolean;
  readonly requireMagicMatch?: boolean;
  readonly requireExtensionMatch?: boolean;
  readonly blockPolyglot?: boolean;
  readonly requireNosniff?: boolean;
  readonly requireAttachment?: boolean;
  readonly allowInline?: boolean;
  readonly maxBytes?: number;
  readonly maxHeaderLength?: number;
  readonly maxFilenameBytes?: number;
  readonly maxFindings?: number;
  readonly polyglotWindowBytes?: number;
}

export interface MimeFinding {
  readonly code: string;
  readonly severity: MimeCageSeverity;
  readonly message: string;
  readonly detail?: unknown;
  readonly offset?: number;
}

export interface AuditSummary {
  readonly errors: number;
  readonly warnings: number;
  readonly suppressed: number;
}

export interface AuditReport {
  readonly ok: boolean;
  readonly operation: string;
  readonly policy: string;
  readonly findings: readonly MimeFinding[];
  readonly summary: AuditSummary;
}

export interface ParsedContentType {
  readonly type: string;
  readonly subtype: string;
  readonly mediaType: string;
  readonly parameters: Readonly<Record<string, string>>;
  readonly parameterOrder: readonly string[];
  readonly boundary?: string;
}

export interface ParseContentTypeOptions {
  readonly maxLength?: number;
}

export interface ContentTypeAuditOptions {
  readonly nosniff?: boolean;
}

export interface ContentTypeAuditReport extends AuditReport {
  readonly operation: 'content-type';
  readonly contentType: ParsedContentType | null;
  readonly normalized: string | null;
  readonly inputPreview: string | null;
}

export interface MagicSignatureInfo {
  readonly type: string;
  readonly mime: string;
  readonly label: string;
  readonly family: string;
  readonly extensions: readonly string[];
}

export interface SniffMatch {
  readonly type: string;
  readonly mime: string;
  readonly label: string;
  readonly family: string;
  readonly offset: number;
}

export interface PolyglotFinding {
  readonly type: string;
  readonly mime: string;
  readonly offset: number;
  readonly region: 'header' | 'trailer' | 'body';
}

export interface PolyglotReport {
  readonly detected: boolean;
  readonly windowBytes: number;
  readonly findings: readonly PolyglotFinding[];
}

export interface SniffOptions {
  readonly maxBytes?: number;
  readonly polyglotWindowBytes?: number;
}

export interface SniffResult {
  readonly recognized: boolean;
  readonly type: string;
  readonly mime: string;
  readonly label: string;
  readonly family: string;
  readonly extension: string;
  readonly extensions: readonly string[];
  readonly size: number;
  readonly matches: readonly SniffMatch[];
  readonly polyglot: PolyglotReport;
}

export interface UploadAuditInput {
  readonly bytes: Uint8Array;
  readonly contentType: string;
  readonly filename?: string;
  readonly policy?: MimePolicyName | MimePolicyInput;
}

export interface UploadFilenameReport {
  readonly base: string;
  readonly extensions: readonly string[];
}

export interface UploadAuditReport extends AuditReport {
  readonly operation: 'upload';
  readonly sniff: SniffResult | null;
  readonly contentType: ParsedContentType | null;
  readonly filename: UploadFilenameReport | null;
}

export interface FilenameInspection {
  readonly findings: MimeFinding[];
  readonly base: string;
  readonly chain: readonly string[];
}

export interface FilenameInspectionOptions {
  readonly maxBytes?: number;
}

export interface SanitizedFilename {
  readonly unicode: string;
  readonly ascii: string;
  readonly changed: boolean;
}

export interface SanitizeFilenameOptions {
  readonly maxBytes?: number;
}

export interface Rfc5987DecodedValue {
  readonly charset: 'utf-8';
  readonly language: string;
  readonly encoded: string;
  readonly value: string;
}

export interface ParsedContentDisposition {
  readonly type: string;
  readonly parameters: Readonly<Record<string, string>>;
  readonly parameterOrder: readonly string[];
  readonly filename: string | null;
  readonly filenameStar: string | null;
  readonly filenameStarMetadata: Rfc5987DecodedValue | null;
}

export interface ParseContentDispositionOptions {
  readonly maxLength?: number;
}

export interface ContentDispositionAuditOptions {
  readonly contentType?: string;
}

export interface ContentDispositionAuditReport extends AuditReport {
  readonly operation: 'content-disposition';
  readonly disposition: ParsedContentDisposition | null;
}

export interface BuildContentDispositionOptions {
  readonly type?: 'attachment' | 'inline';
  readonly maxHeaderLength?: number;
  readonly maxFilenameBytes?: number;
}

export const MIMECAGE_VERSION: string;
export const MIMECAGE_ERROR_CODES: Readonly<Record<string, string>>;
export const CODE: Readonly<Record<string, string>>;
export const MIMECAGE_SEVERITY: Readonly<{
  ERROR: 'error';
  WARNING: 'warning';
  INFO: 'info';
}>;
export const ACTIVE_MIME_TYPES: readonly string[];
export const EXECUTABLE_MIME_TYPES: readonly string[];
export const DANGEROUS_CHARSETS: readonly string[];
export const ACTIVE_EXTENSIONS: readonly string[];
export const EXECUTABLE_EXTENSIONS: readonly string[];
export const MAGIC_SIGNATURES: readonly MagicSignatureInfo[];
export const MIME_POLICIES: Readonly<Record<MimePolicyName, MimePolicy>>;
export const MIMECAGE_DEFAULT_POLICY: MimePolicy;

export function parseContentType(value: string, options?: ParseContentTypeOptions): ParsedContentType;
export function formatContentType(parsed: ParsedContentType, options?: ParseContentTypeOptions): string;
export function auditContentType(
  value: string,
  policy?: MimePolicyName | MimePolicyInput,
  options?: ContentTypeAuditOptions
): ContentTypeAuditReport;
export function sniffBytes(input: Uint8Array, options?: SniffOptions): SniffResult;
export function auditUpload(input: UploadAuditInput, policy?: MimePolicyName | MimePolicyInput): UploadAuditReport;
export function isSafeUpload(input: UploadAuditInput, policy?: MimePolicyName | MimePolicyInput): boolean;
export function inspectFilename(filename: string, options?: FilenameInspectionOptions): FilenameInspection;
export function sanitizeFilename(filename: string, options?: SanitizeFilenameOptions): SanitizedFilename;
export function extensionChain(filename: string): readonly string[];
export function encodeRFC5987Value(value: string): string;
export function decodeRFC5987Value(value: string): Rfc5987DecodedValue;
export function parseContentDisposition(value: string, options?: ParseContentDispositionOptions): ParsedContentDisposition;
export function auditContentDisposition(
  value: string,
  policy?: MimePolicyName | MimePolicyInput,
  options?: ContentDispositionAuditOptions
): ContentDispositionAuditReport;
export function buildContentDisposition(filename: string, options?: BuildContentDispositionOptions): string;
export function createMimePolicy(base?: MimePolicyName, overrides?: MimePolicyInput): MimePolicy;
export function createMimePolicy(overrides: MimePolicyInput): MimePolicy;
export function getPolicy(name: MimePolicyName | string): MimePolicy;
export function neutralizeTerminal(value: unknown): string;

declare const mimecage: Readonly<{
  ACTIVE_EXTENSIONS: typeof ACTIVE_EXTENSIONS;
  ACTIVE_MIME_TYPES: typeof ACTIVE_MIME_TYPES;
  CODE: typeof CODE;
  DANGEROUS_CHARSETS: typeof DANGEROUS_CHARSETS;
  EXECUTABLE_EXTENSIONS: typeof EXECUTABLE_EXTENSIONS;
  EXECUTABLE_MIME_TYPES: typeof EXECUTABLE_MIME_TYPES;
  MAGIC_SIGNATURES: typeof MAGIC_SIGNATURES;
  MIMECAGE_DEFAULT_POLICY: typeof MIMECAGE_DEFAULT_POLICY;
  MIMECAGE_ERROR_CODES: typeof MIMECAGE_ERROR_CODES;
  MIMECAGE_SEVERITY: typeof MIMECAGE_SEVERITY;
  MIMECAGE_VERSION: typeof MIMECAGE_VERSION;
  MIME_POLICIES: typeof MIME_POLICIES;
  MimeCageError: typeof MimeCageError;
  auditContentDisposition: typeof auditContentDisposition;
  auditContentType: typeof auditContentType;
  auditUpload: typeof auditUpload;
  buildContentDisposition: typeof buildContentDisposition;
  createMimePolicy: typeof createMimePolicy;
  decodeRFC5987Value: typeof decodeRFC5987Value;
  encodeRFC5987Value: typeof encodeRFC5987Value;
  extensionChain: typeof extensionChain;
  formatContentType: typeof formatContentType;
  getPolicy: typeof getPolicy;
  inspectFilename: typeof inspectFilename;
  isSafeUpload: typeof isSafeUpload;
  neutralizeTerminal: typeof neutralizeTerminal;
  parseContentDisposition: typeof parseContentDisposition;
  parseContentType: typeof parseContentType;
  sanitizeFilename: typeof sanitizeFilename;
  sniffBytes: typeof sniffBytes;
}>;

export default mimecage;
