import { base64, isBufferSource, toArrayBuffer } from "@peculiar/utils";

const PEM_PADDING = "-----";
const PEM_BEGIN = `${PEM_PADDING}BEGIN `;
const PEM_END = `${PEM_PADDING}END `;

interface PemBodyRange {
  start: number;
  end: number;
}

interface PemBoundary {
  type: string;
  offset: number;
}

interface PemRange extends PemBoundary {
  begin: number;
  body: PemBodyRange;
}

/**
 * Matches a BEGIN boundary to its END boundary. BEGIN must end the line,
 * whereas END may have trailing text, as in the existing PEM format.
 */
function matchBoundary(begin: string, end: string, minOffset = 0): PemBoundary | undefined {
  if (!begin.endsWith(PEM_PADDING) || !end.startsWith(PEM_END)) {
    return;
  }

  const limit = begin.length - PEM_PADDING.length;
  const first = begin.indexOf(PEM_BEGIN, minOffset);
  if (first < 0 || first + PEM_BEGIN.length >= limit) {
    return;
  }

  const type = begin.slice(first + PEM_BEGIN.length, limit);
  if (end.startsWith(type + PEM_PADDING, PEM_END.length)) {
    return { type, offset: first };
  }

  // A line may contain more than one BEGIN marker. Match suffixes of that
  // line against the END label in linear time rather than retrying each
  // possible label independently.
  if (begin.indexOf(PEM_BEGIN, first + PEM_BEGIN.length) < 0) {
    return;
  }

  const maxLength = Math.min(type.length - 1, end.length - PEM_END.length - PEM_PADDING.length);
  if (maxLength <= 0) {
    return;
  }

  const expected = end.slice(PEM_END.length, PEM_END.length + maxLength);
  const prefixes = new Uint32Array(expected.length);
  for (let i = 1, length = 0; i < expected.length; i++) {
    while (length && expected[i] !== expected[length]) {
      length = prefixes[length - 1];
    }
    if (expected[i] === expected[length]) {
      length++;
    }
    prefixes[i] = length;
  }

  let length = 0;
  for (let i = first + PEM_BEGIN.length; i < limit; i++) {
    while (length && (length === expected.length || begin[i] !== expected[length])) {
      length = prefixes[length - 1];
    }
    if (begin[i] === expected[length]) {
      length++;
    }
  }

  // Longest matching suffix first gives the leftmost matching BEGIN.
  while (length) {
    const offset = limit - length - PEM_BEGIN.length;
    if (offset >= minOffset && begin.startsWith(PEM_BEGIN, offset) && end.startsWith(PEM_PADDING, PEM_END.length + length)) {
      return { type: begin.slice(limit - length, limit), offset };
    }
    length = prefixes[length - 1];
  }
}

function isHeader(line: string): boolean {
  const colon = line.indexOf(":");
  return colon > 0 && colon + 2 < line.length && line[colon + 1] === " ";
}

/**
 * Finds syntactically complete blocks without decoding their payloads.
 * Scan backwards so each line contributes to at most one body/header run;
 * incomplete or overlapping BEGIN markers never cause a rescan of a body.
 */
function scanPem(lines: string[], firstOnly = false): PemRange[] {
  const ranges: PemRange[] = [];
  // The three ranges below describe valid suffixes starting at the next line.
  let payload: PemBodyRange | undefined;
  let headerTail: PemBodyRange | undefined;
  let content: PemBodyRange | undefined;

  for (let i = lines.length - 1; i >= 0; i--) {
    const line = lines[i];
    if (content) {
      const boundary = matchBoundary(line, lines[content.end]);
      if (boundary) {
        ranges.push({ ...boundary, begin: i, body: content });
        if (firstOnly) {
          return ranges;
        }
      }
    }

    if (line.length && !/[^a-zA-Z0-9=+/]/.test(line)) {
      const end = payload?.end ?? (lines[i + 1]?.startsWith(PEM_END) ? i + 1 : undefined);
      payload = end === undefined ? undefined : { start: i, end };
      content = headerTail = payload;
    } else {
      if (!line.length) {
        // Exactly one optional blank line separates headers and payload.
        content = headerTail = payload;
      } else if (isHeader(line)) {
        content = headerTail;
      } else if (line.length > 1 && line[0] === " ") {
        // Continuations are valid only after a header, not after BEGIN.
        content = undefined;
      } else {
        content = headerTail = undefined;
      }
      payload = undefined;
    }
  }

  return ranges.reverse();
}

export interface PemHeader {
  key: string;
  value: string;
}

/**
 * Represents PEM structure
 */
export interface PemStruct {
  /**
   * Type
   */
  type: string;
  /**
   * Headers
   */
  headers: PemHeader[];

  /**
   * Decoded message data
   */
  rawData: ArrayBuffer;
}

type AtLeast<T, K extends keyof T> = Partial<T> & Pick<T, K>;

export type PemStructEncodeParams = AtLeast<PemStruct, "type" | "rawData">;

/**
 * Represents PEM Converter.
 */
export class PemConverter {
  public static CertificateTag = "CERTIFICATE";
  public static CrlTag = "CRL";
  public static CertificateRequestTag = "CERTIFICATE REQUEST";
  public static PublicKeyTag = "PUBLIC KEY";
  public static PrivateKeyTag = "PRIVATE KEY";
  public static OcspRequestTag = "OCSP REQUEST";
  public static OcspResponseTag = "OCSP RESPONSE";

  public static isPem(data: any): data is string {
    return typeof data === "string" && scanPem(data.replace(/\r/g, "").split("\n"), true).length > 0;
  }

  public static decodeWithHeaders(pem: string): PemStruct[] {
    const lines = pem.replace(/\r/g, "").split("\n");
    const res: PemStruct[] = [];

    let previousEnd = -1;
    let previousEndOffset = 0;
    for (const range of scanPem(lines)) {
      if (range.begin < previousEnd) {
        continue;
      }
      // The preceding END can share a line with the next BEGIN.
      const boundary = range.begin === previousEnd && range.offset < previousEndOffset ? matchBoundary(lines[range.begin], lines[range.body.end], previousEndOffset) : range;
      if (!boundary) {
        continue;
      }

      const pemStruct: PemStruct = {
        type: boundary.type,
        headers: [],
        rawData: toArrayBuffer(base64.decode(lines.slice(range.body.start, range.body.end).join(""))),
      };

      let lastHeader: PemHeader | null = null;
      const valueParts: string[] = [];
      function finishHeader() {
        if (lastHeader) {
          lastHeader.value = valueParts.join("");
          pemStruct.headers.push(lastHeader);
          valueParts.length = 0;
        }
      }

      for (let i = range.begin + 1; i < range.body.start; i++) {
        const header = lines[i];
        if (!header) {
          continue;
        }
        const [key, value] = header.split(/:(.*)/);
        if (value === undefined) {
          if (!lastHeader) {
            throw new Error("Cannot parse PEM string. Incorrect header value");
          }
          valueParts.push(key.trim());
        } else {
          finishHeader();
          lastHeader = { key, value: "" };
          valueParts.push(value.trim());
        }
      }
      finishHeader();

      res.push(pemStruct);
      previousEnd = range.body.end;
      previousEndOffset = PEM_END.length + boundary.type.length + PEM_PADDING.length;
    }

    return res;
  }

  /**
   * Decodes PEM to a list of raws
   * @param pem message in PEM format
   */
  public static decode(pem: string): ArrayBuffer[] {
    const blocks = this.decodeWithHeaders(pem);

    return blocks.map((o) => o.rawData);
  }

  /**
   * Decodes PEM and returns first item from the list
   * @param pem message in PEM format
   * @throw Throws RangeError if list of decoded items is empty
   */
  public static decodeFirst(pem: string): ArrayBuffer {
    const items = this.decode(pem);
    if (!items.length) {
      throw new RangeError("PEM string doesn't contain any objects");
    }

    return items[0];
  }

  /**
   * Encodes a list of PemStruct in PEM format
   * @param structs A list of PemStruct
   * @param tag PEM tag
   */
  public static encode(structs: PemStructEncodeParams[]): string;
  /**
   * Encodes a raw data in PEM format
   * @param rawData Raw data
   * @param tag PEM tag
   */
  public static encode(rawData: BufferSource, tag: string): string;
  /**
   * Encodes a list of raws in PEM format
   * @param raws A list of raws
   * @param tag PEM tag
   */
  public static encode(rawData: BufferSource[], tag: string): string;
  public static encode(rawData: BufferSource | BufferSource[] | PemStructEncodeParams[], tag?: string) {
    if (Array.isArray(rawData)) {
      const raws = new Array<string>();
      if (tag) {
        // encode BufferSource[]
        rawData.forEach((element) => {
          if (!isBufferSource(element)) {
            throw new TypeError("Cannot encode array of BufferSource in PEM format. Not all items of the array are BufferSource");
          }
          raws.push(
            this.encodeStruct({
              type: tag,
              rawData: toArrayBuffer(element),
            }),
          );
        });
      } else {
        // encode PemStruct[]
        rawData.forEach((element) => {
          if (!("type" in element)) {
            throw new TypeError("Cannot encode array of PemStruct in PEM format. Not all items of the array are PemStrut");
          }
          raws.push(this.encodeStruct(element));
        });
      }

      return raws.join("\n");
    } else {
      if (!tag) {
        throw new Error("Required argument 'tag' is missed");
      }

      return this.encodeStruct({
        type: tag,
        rawData: toArrayBuffer(rawData),
      });
    }
  }

  /**
   * Encodes PEMStruct in PEM block
   * @param pem PEM structure for encoding
   * @returns Returns PEM encoded block
   */
  private static encodeStruct(pem: PemStructEncodeParams): string {
    const upperCaseType = pem.type.toLocaleUpperCase();

    const res: string[] = [];
    res.push(`-----BEGIN ${upperCaseType}-----`);

    if (pem.headers?.length) {
      for (const header of pem.headers) {
        res.push(`${header.key}: ${header.value}`);
      }

      res.push(""); // blank line
    }

    const base64Text = base64.encode(pem.rawData);
    for (let i = 0; i < base64Text.length; i += 64) {
      res.push(base64Text.substring(i, i + 64));
    }

    res.push(`-----END ${upperCaseType}-----`);

    return res.join("\n");
  }
}
