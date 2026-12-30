import type { AttributeTypeAndValue, Name as AsnName } from "@peculiar/asn1-x509";
import { hex } from "@peculiar/utils";
import { CASE_FOLDING_RANGES, CASE_FOLDING_STRINGS, PROHIBITED, SPACES } from "./stringprep_tables";

const ID_DOMAIN_COMPONENT = "0.9.2342.19200300.100.1.25";
const ID_EMAIL_ADDRESS = "1.2.840.113549.1.9.1";
const MAX_CASE_IGNORE_LENGTH = 1024;

/** Attribute types whose values are compared with caseIgnoreMatch (RFC 4519, X.520) */
const CASE_IGNORE_TYPES: ReadonlySet<string> = new Set([
  "2.5.4.3", // commonName
  "2.5.4.4", // surname
  "2.5.4.5", // serialNumber
  "2.5.4.6", // countryName
  "2.5.4.7", // localityName
  "2.5.4.8", // stateOrProvinceName
  "2.5.4.9", // streetAddress
  "2.5.4.10", // organizationName
  "2.5.4.11", // organizationalUnitName
  "2.5.4.12", // title
  "2.5.4.15", // businessCategory
  "2.5.4.17", // postalCode
  "2.5.4.41", // name
  "2.5.4.42", // givenName
  "2.5.4.43", // initials
  "2.5.4.44", // generationQualifier
  "2.5.4.46", // dnQualifier
  "2.5.4.65", // pseudonym
  "2.5.4.97", // organizationIdentifier
  "0.9.2342.19200300.100.1.1", // userId
]);

// RFC 4518 section 2.2 lists these code points. Unicode properties would depend on the Unicode version of the runtime.
// U+FE00-FE0F are the variation selectors that the RFC writes as "FF00-FE0F".
const MAPPED_TO_SPACE = /[\t-\r\u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]/g;
const MAPPED_TO_NOTHING =
  // oxlint-disable-next-line no-control-regex, no-misleading-character-class
  /[\0-\u0008\u000e-\u001f\u007f-\u0084\u0086-\u009f\u00ad\u034f\u06dd\u070f\u1806\u180b-\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2063\u206a-\u206f\ufe00-\ufe0f\ufeff\ufff9-\ufffc\u{1d173}-\u{1d17a}\u{e0001}\u{e0020}-\u{e007f}]/gu;

// The RFC uses NFKC of Unicode 3.2. Later versions corrected the decomposition of five characters (Unicode corrigendum #4),
// so they are mapped before the normalization, as UAX #15 section 11.3 recommends.
const UNICODE_3_2_DECOMPOSITIONS: ReadonlyMap<string, string> = new Map([
  ["\u{2f868}", "\u{2136a}"],
  ["\u{2f874}", "\u5f33"],
  ["\u{2f91f}", "\u43ab"],
  ["\u{2f95f}", "\u7aae"],
  ["\u{2f9bf}", "\u4d57"],
]);

let caseFolding: Map<string, string> | undefined;

/** Folds case by RFC 3454 table B.2, which is meant to be applied before the normalization to NFKC. */
function foldCase(value: string): string {
  if (!caseFolding) {
    caseFolding = new Map(CASE_FOLDING_STRINGS.map(([code, folded]) => [String.fromCodePoint(code), folded]));
    for (const [first, last, step, offset] of CASE_FOLDING_RANGES) {
      for (let code = first; code <= last; code += step) {
        caseFolding.set(String.fromCodePoint(code), String.fromCodePoint(code + offset));
      }
    }
  }

  let result = "";
  for (const char of value) {
    result += caseFolding.get(char) ?? char;
  }

  return result;
}

/**
 * Prepares a string for caseIgnoreMatch by RFC 4518 section 2, as RFC 5280 section 7.1 requires.
 *
 * Returns `undefined` for strings over 1024 UTF-16 code units or with a code point that section 2.4 prohibits.
 * No mapping or normalization creates or removes a prohibited code point, so this is checked before the normalization,
 * which knows newer Unicode versions than the RFC.
 */
function prepareCaseIgnoreString(value: string): string | undefined {
  // Bound the work done by Unicode normalization on untrusted names.
  if (value.length > MAX_CASE_IGNORE_LENGTH) {
    return undefined;
  }

  const text = value.replace(MAPPED_TO_SPACE, " ").replace(MAPPED_TO_NOTHING, "");
  if (PROHIBITED.test(text)) {
    return undefined;
  }

  // Insignificant spaces (section 2.6.1): one between words, none at the ends
  return foldCase(text)
    .replace(/[\u{2f868}\u{2f874}\u{2f91f}\u{2f95f}\u{2f9bf}]/gu, (char) => UNICODE_3_2_DECOMPOSITIONS.get(char)!)
    .normalize("NFKC")
    .replace(SPACES, (spaces, offset: number, all: string) => (offset === 0 || offset + spaces.length === all.length ? "" : " "));
}

function getAttributeKey({ type, value }: AttributeTypeAndValue): string {
  if (value.anyValue) {
    return JSON.stringify([type, "any", hex.encode(value.anyValue)]);
  }

  const text = value.toString();
  if (type === ID_DOMAIN_COMPONENT || type === ID_EMAIL_ADDRESS) {
    // RFC 5280 section 7.3 and pkcs9CaseIgnoreMatch of RFC 2985: only the case of ASCII letters is ignored
    return JSON.stringify([type, "ascii", text.replace(/[A-Z]+/g, (letters) => letters.toLowerCase())]);
  }
  if (CASE_IGNORE_TYPES.has(type)) {
    const prepared = prepareCaseIgnoreString(text);
    if (prepared !== undefined) {
      return JSON.stringify([type, "prepared", prepared]);
    }
    // Values that cannot be prepared match only the same decoded text.
  }

  return JSON.stringify([type, "string", text]);
}

/**
 * Returns a distinguished name key for comparison using RFC 5280 section 7.1.
 *
 * The order of RDNs is significant, the order of attributes in a multi-valued RDN is not. Attribute values are compared
 * by the matching rule of their type, regardless of the ASN.1 string type. Values of other types must be the same, and so
 * must case-ignore values that exceed the preparation length limit or contain code points that RFC 4518 prohibits.
 */
export function getNameMatchingKey(name: AsnName): string {
  return JSON.stringify(Array.from(name, (rdn) => Array.from(rdn, getAttributeKey).sort()));
}
