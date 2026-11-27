export class MimeCageError extends Error {
  constructor(code, message, detail, offset) {
    super(code + ': ' + message);
    this.name = 'MimeCageError';
    this.code = code;
    this.detail = detail;
    if (Number.isSafeInteger(offset)) this.offset = offset;
  }

  toJSON() {
    const output = {
      name: this.name,
      code: this.code,
      message: this.message,
      detail: this.detail
    };
    if (Number.isSafeInteger(this.offset)) output.offset = this.offset;
    return output;
  }
}
