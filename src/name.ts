import { AttributeTypeAndValue, Name as AsnName, RelativeDistinguishedName } from "@peculiar/asn1-x509";
import { AsnConvert } from "@peculiar/asn1-schema";
import { hex, isBufferSource, toArrayBuffer, utf8 } from "@peculiar/utils";
import { getNameMatchingKey } from "./name_matching";
import { hexOptions } from "./utils";
import { cryptoProvider } from "./provider";

const OID_REGEX = /^[0-2](?:\.(?:0|[1-9][0-9]*))+$/;

function isOID(id: string) {
  return new RegExp(OID_REGEX).test(id);
}

export type IdOrName = Record<string, string>;
export class NameIdentifier {
  // Lowercase keys, because attribute type names are case-insensitive
  private items = new Map<string, string>();

  public constructor(names: Record<string, string> = {}) {
    for (const id in names) {
      this.register(id, names[id]);
    }
  }

  public get(idOrName: string): string | null {
    return this.items.get(idOrName.toLowerCase()) ?? null;
  }

  public findId(idOrName: string): string | null {
    if (!isOID(idOrName)) {
      return this.get(idOrName);
    }

    return idOrName;
  }

  public register(id: string, name: string) {
    this.items.set(id.toLowerCase(), name);
    this.items.set(name.toLowerCase(), id);
  }
}

const names = new NameIdentifier();
names.register("CN", "2.5.4.3"); // commonName
names.register("L", "2.5.4.7"); // localityName
names.register("ST", "2.5.4.8"); // stateOrProvinceName
names.register("O", "2.5.4.10"); // organizationName
names.register("OU", "2.5.4.11"); // organizationalUnitName
names.register("C", "2.5.4.6"); // countryName
names.register("STREET", "2.5.4.9"); // streetAddress
names.register("DC", "0.9.2342.19200300.100.1.25"); // domainComponent
names.register("UID", "0.9.2342.19200300.100.1.1"); // userId
names.register("E", "1.2.840.113549.1.9.1"); // emailAddress
names.register("G", "2.5.4.42");
names.register("I", "2.5.4.43");
names.register("SN", "2.5.4.4");
names.register("T", "2.5.4.12");

/**
 * JSON representation of Attribute and Value
 */
export type JsonAttributeAndStringValue = Record<string, string[]>;

export interface JsonAttributeObject {
  ia5String?: string;
  utf8String?: string;
  universalString?: string;
  bmpString?: string;
  printableString?: string;
}

export type JsonAttributeAndObjectValue = Record<string, JsonAttributeObject[]>;

export type JsonAttributeAndValue = JsonAttributeAndStringValue | JsonAttributeAndObjectValue;

/**
 * JSON array of Attribute and Value
 */
export type JsonName = JsonAttributeAndStringValue[];

export type JsonNameParams = JsonAttributeAndValue[];

function replaceUnknownCharacter(text: string, char: string) {
  return `\\${hex.encode(utf8.encode(char)).toUpperCase()}`;
}

function escape(data: string) {
  return data
    .replace(/[,+"\\<>;]|^[ #]| $/g, "\\$&") // ",", "+", """, "\", "<", ">" or ";", a leading space or "#", a trailing space
    .replace(/([\0\r\n\t])/g, replaceUnknownCharacter); // NUL (RFC 4514 section 2.4) and other unknown characters
}

// The escapes the constructor reads in JSON values: every "\", and a "#" or """ at the start
function escapeJsonValue(value: string) {
  return value.replace(/\\|^[#"]/g, "\\$&");
}

// Removes the spaces around an unquoted value (RFC 2253 section 4), but keeps an escaped trailing space
function trimSpaces(value: string) {
  let end = value.length;
  while (value[end - 1] === " ") {
    end--;
  }
  // An odd number of backslashes before the spaces escapes the first of them
  let backslashes = 0;
  while (value[end - 1 - backslashes] === "\\") {
    backslashes++;
  }
  if (end < value.length && backslashes % 2 === 1) {
    end++;
  }

  return value.slice(0, end).replace(/^ +/, "");
}

function decodeHexPairs(hexPairs: string) {
  try {
    // ignoreBOM keeps a leading U+FEFF, which is part of the value
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(hex.decode(hexPairs.replace(/\\/g, "")));
  } catch {
    throw new Error(`Cannot decode '${hexPairs}' as UTF-8`);
  }
}

/**
 * UTF-8 String Representation of Distinguished Names
 *
 * https://tools.ietf.org/html/rfc2253
 */
export class Name {
  private extraNames = new NameIdentifier();

  /**
   * Returns `true` if text is ASCII otherwise `false`
   * @param text Text
   * @returns
   */
  public static isASCII(text: string) {
    for (let i = 0; i < text.length; i++) {
      const code = text.charCodeAt(i);
      if (code > 0xff) {
        return false;
      }
    }

    return true;
  }

  /**
   * Checks if a given string is a printable string.
   * A printable string contains only printable ASCII characters.
   *
   * @param text - The string to be checked.
   * @returns True if the string is a printable string, false otherwise.
   */
  public static isPrintableString(text: string): boolean {
    return /^[A-Za-z0-9 '()+,-./:=?]*$/g.test(text);
  }

  /**
   * ASN.1 Name
   */
  private asn = new AsnName();

  /**
   * Key for comparing names
   */
  #matchingKey?: string;

  /**
   * Creates a new instance
   * @param data
   * @param extraNames Extra identifiers for name customization
   * @example
   * const text = "URL=http://some.url.com, IP=192.168.0.1, GUID={8ee13e53-2c1c-42bb-8df7-39927c0bdbb6}";
   * const name = new x509.Name(text, {
   *   "Email": "1.2.3.4.5.1",
   *   "IP": "1.2.3.4.5.2",
   *   "GUID": "1.2.3.4.5.3",
   * });
   */
  public constructor(data: BufferSource | AsnName | string | JsonNameParams, extraNames: IdOrName = {}) {
    for (const key in extraNames) {
      if (Object.prototype.hasOwnProperty.call(extraNames, key)) {
        const value = extraNames[key];
        this.extraNames.register(key, value);
      }
    }

    if (typeof data === "string") {
      this.asn = this.fromString(data);
    } else if (data instanceof AsnName) {
      this.asn = data;
    } else if (isBufferSource(data)) {
      this.asn = AsnConvert.parse(data, AsnName);
    } else {
      this.asn = this.fromJSON(data);
    }
  }

  /**
   * Returns a list of string values filtered by specified id or name
   * @param idOrName ObjectIdentifier or string name
   * @returns Returns a list of strings. Returns an empty list if there are not any
   * values for specified id/name.
   */
  public getField(idOrName: string): string[] {
    const id = this.extraNames.findId(idOrName) || names.findId(idOrName);
    const res: string[] = [];

    for (const name of this.asn) {
      for (const rdn of name) {
        if (rdn.type === id) {
          res.push(rdn.value.toString());
        }
      }
    }

    return res;
  }

  private getName(idOrName: string) {
    return this.extraNames.get(idOrName) || names.get(idOrName);
  }

  /**
   * Returns string serialized Name
   */
  public toString() {
    return this.asn
      .map((rdn) =>
        rdn
          .map((o) => {
            const type = this.getName(o.type) || o.type;
            const value = o.value.anyValue
              ? // If the AttributeValue is of a type which does not have a string
                // representation defined for it, then it is simply encoded as an
                // octothorpe character ('#' ASCII 35) followed by the hexadecimal
                // representation of each of the bytes of the BER encoding of the X.500
                // AttributeValue
                `#${hex.encode(o.value.anyValue)}`
              : // Otherwise, if the AttributeValue is of a type which has a string
                // representation, the value is converted first to a UTF-8 string
                // according to its syntax specification
                escape(o.value.toString());

            return `${type}=${value}`;
          })
          .join("+"),
      )
      .join(", ");
  }

  /**
   * Returns a JSON representation of the Name, which the constructor reads back unchanged.
   * In string values, every `\` is doubled and a leading `#` or `"` is escaped with `\`.
   */
  public toJSON(): JsonName {
    const json: JsonName = [];

    for (const rdn of this.asn) {
      const jsonItem: JsonAttributeAndStringValue = {};
      for (const attr of rdn) {
        const type = this.getName(attr.type) || attr.type;
        jsonItem[type] ??= [];
        jsonItem[type].push(attr.value.anyValue ? `#${hex.encode(attr.value.anyValue)}` : escapeJsonValue(attr.value.toString()));
      }
      json.push(jsonItem);
    }

    return json;
  }

  /**
   * Creates AsnName object from string
   * @param data
   */
  private fromString(data: string) {
    const asn = new AsnName();
    // One attribute and the separator after it. The type is an OID, optionally prefixed with "OID.", or a name.
    // A value is quoted, or has "\", ",", ";" and "+" escaped. RDNs are separated by "," or ";" (RFC 2253 section 4),
    // and stray separators and spaces between them are skipped. No two adjacent parts match the same character,
    // which keeps backtracking linear, so trimSpaces() removes the spaces around an unquoted value.
    const regex = /(?:(?:oid\.)?(\d+(?:\.\d+)+)|([a-z][a-z\d-]*)) *=(?: *("(?:\\.|[^\\"])*")\s*|((?:\\.|[^\\,+;])*))(?:(\+)\s*|(?:[,;]|$)[\s,;]*)/iy;
    regex.lastIndex = data.search(/[^\s,;]|$/);
    let level = ",";

    while (regex.lastIndex < data.length) {
      const index = regex.lastIndex;
      const matches = regex.exec(data);
      if (!matches) {
        throw new Error(`Cannot parse name '${data}' at position ${index}`);
      }
      const [, oid, type, quoted, unquoted, plus] = matches;
      const attr = this.createAttribute(oid ?? this.getTypeOid(type), quoted ?? trimSpaces(unquoted));

      if (level === "+") {
        asn[asn.length - 1].push(attr);
      } else {
        asn.push(new RelativeDistinguishedName([attr]));
      }

      level = plus ?? ",";
    }
    if (level === "+") {
      throw new Error(`Cannot parse name '${data}' at position ${data.length}`);
    }

    return asn;
  }

  /**
   * Creates AsnName from JSON
   * @param data
   */
  private fromJSON(data: JsonNameParams): AsnName {
    const asn = new AsnName();

    for (const item of data) {
      const asnRdn = new RelativeDistinguishedName();
      for (const type in item) {
        const typeId = this.getTypeOid(type);
        const values = item[type];
        for (const value of values) {
          const asnAttr = this.createAttribute(typeId, value);
          asnRdn.push(asnAttr);
        }
      }
      asn.push(asnRdn);
    }

    return asn;
  }

  /**
   * Gets the OID for a given type name
   * @param type The type name
   * @returns The OID string
   */
  private getTypeOid(type: string): string {
    const oid = /^\d+(?:\.\d+)+$/.test(type) ? type : this.getName(type);
    if (!oid) {
      throw new Error(`Cannot get OID for name type '${type}'`);
    }

    return oid;
  }

  /**
   * Creates an AttributeTypeAndValue object
   * @param type The type OID
   * @param value The value
   * @returns The AttributeTypeAndValue object
   */
  private createAttribute(type: string, value: string | JsonAttributeObject): AttributeTypeAndValue {
    const attr = new AttributeTypeAndValue({ type });

    if (typeof value === "object") {
      for (const key in value) {
        switch (key) {
          case "ia5String":
            attr.value.ia5String = value[key];
            break;
          case "utf8String":
            attr.value.utf8String = value[key];
            break;
          case "universalString":
            attr.value.universalString = value[key];
            break;
          case "bmpString":
            attr.value.bmpString = value[key];
            break;
          case "printableString":
            attr.value.printableString = value[key];
            break;
        }
      }
    } else if (value[0] === "#") {
      attr.value.anyValue = toArrayBuffer(hex.decode(value.slice(1), hexOptions));
    } else {
      const processedValue = this.processStringValue(value);
      if (type === this.getName("E") || type === this.getName("DC")) {
        attr.value.ia5String = processedValue;
      } else {
        if (Name.isPrintableString(processedValue)) {
          attr.value.printableString = processedValue;
        } else {
          attr.value.utf8String = processedValue;
        }
      }
    }

    return attr;
  }

  /**
   * Processes a string value by unescaping and replacing special characters
   * @param value The string value
   * @returns The processed string value
   */
  private processStringValue(value: string): string {
    const quotedMatches = /^"((?:\\.|[^\\"])*)"$/.exec(value);
    if (quotedMatches) {
      value = quotedMatches[1];
    }

    // A run of "\XX" hex pairs is UTF-8 encoded text, any other "\" escapes the next character
    return value.replace(/((?:\\[0-9A-Fa-f]{2})+)|\\(.)/g, (_, hexPairs: string | undefined, char: string) => (hexPairs ? decodeHexPairs(hexPairs) : char));
  }

  /**
   * Returns Name in DER encoded format
   */
  public toArrayBuffer() {
    return AsnConvert.serialize(this.asn);
  }

  /**
   * Gets a name comparison key based on RFC 5280 section 7.1.
   * Case-ignore values longer than 1024 UTF-16 code units are compared exactly.
   * The key is meant for comparison only and its format may change.
   * @internal
   */
  public get matchingKey(): string {
    this.#matchingKey ??= getNameMatchingKey(this.asn);

    return this.#matchingKey;
  }

  /**
   * Returns a SHA-1 thumbprint
   * @param crypto Crypto provider. Default is from CryptoProvider
   */
  public async getThumbprint(crypto?: Crypto): Promise<ArrayBuffer>;
  /**
   * Returns a thumbprint for specified mechanism
   * @param algorithm Hash algorithm
   * @param crypto Crypto provider. Default is from CryptoProvider
   */
  public async getThumbprint(algorithm: globalThis.AlgorithmIdentifier, crypto?: Crypto): Promise<ArrayBuffer>;
  public async getThumbprint(arg1?: Crypto | globalThis.AlgorithmIdentifier, arg2?: Crypto) {
    let crypto: Crypto | undefined;
    let algorithm: globalThis.AlgorithmIdentifier = "SHA-1";

    if (arg1) {
      if (typeof arg1 === "object" && "subtle" in arg1) {
        crypto = arg1 as Crypto;
      } else {
        algorithm = arg1;
        crypto = arg2;
      }
    }
    crypto ??= cryptoProvider.get();

    return await crypto.subtle.digest(algorithm, this.toArrayBuffer());
  }
}
