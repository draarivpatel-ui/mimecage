import mimecage, {
  auditContentDisposition,
  auditContentType,
  auditUpload,
  buildContentDisposition,
  createMimePolicy,
  decodeRFC5987Value,
  encodeRFC5987Value,
  getPolicy,
  isSafeUpload,
  parseContentDisposition,
  parseContentType,
  sniffBytes
} from '../types/index.js';

const parsed = parseContentType('image/png; charset=utf-8');
const mediaType: string = parsed.mediaType;
void mediaType;

const contentAudit = auditContentType('image/png', 'strict');
const contentOk: boolean = contentAudit.ok;
void contentOk;

const bytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const sniffed = sniffBytes(bytes);
const sniffType: string = sniffed.type;
void sniffType;

const upload = auditUpload({ bytes, contentType: 'image/png', filename: 'pixel.png' }, 'avatar');
const uploadOk: boolean = upload.ok;
void uploadOk;

const safe: boolean = isSafeUpload({ bytes, contentType: 'image/png', filename: 'pixel.png' }, 'avatar');
void safe;

const disposition = buildContentDisposition('report.pdf');
const dispositionText: string = disposition;
void dispositionText;

const parsedDisposition = parseContentDisposition(disposition);
const filename: string | null = parsedDisposition.filenameStar;
void filename;

const dispositionAudit = auditContentDisposition(disposition, 'download');
const dispositionOk: boolean = dispositionAudit.ok;
void dispositionOk;

const encoded: string = encodeRFC5987Value('report.pdf');
const decoded = decodeRFC5987Value("UTF-8''" + encoded);
const decodedText: string = decoded.value;
void decodedText;

const policy = createMimePolicy('strict', { maxBytes: 1024, maxFindings: 0 });
const maxBytes: number = policy.maxBytes;
void maxBytes;
void getPolicy('download').requireAttachment;
void mimecage.MIMECAGE_VERSION;

// @ts-expect-error unknown policy keys are rejected by the declarations
createMimePolicy('strict', { noSuchOption: true });

// @ts-expect-error sniff input must be bytes, not text
sniffBytes('not bytes');
