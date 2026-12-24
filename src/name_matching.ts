import type { AttributeTypeAndValue, Name as AsnName } from "@peculiar/asn1-x509";
import { hex } from "@peculiar/utils";

const ID_DOMAIN_COMPONENT = "0.9.2342.19200300.100.1.25";

/** Attribute types whose values are compared with caseIgnoreMatch (RFC 4519, X.520) or its PKCS #9 counterpart (RFC 2985) */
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
  "1.2.840.113549.1.9.1", // emailAddress
]);

/**
 * Prepares a string for caseIgnoreMatch (RFC 4518 section 2 with the RFC 5280 section 7.1 clarifications).
 * Prohibited code points are kept instead of failing the comparison, so a name always matches itself.
 */
function prepareCaseIgnoreString(value: string): string {
  return (
    value
      // Map (section 2.2): separators to a space, control and invisible characters to nothing
      .replace(/[\t\n\v\f\r\u0085\p{Z}]/gu, " ")
      .replace(/\p{Cc}|\p{Cf}|\p{Variation_Selector}|\u034F|\u1806|\uFFFC/gu, "")
      // Fold case and normalize. Case folding, unlike toUpperCase(), keeps the dotless "ı" different from "i"
      .normalize("NFKC")
      .replace(/[^ı]+/g, (text) => text.toUpperCase().toLowerCase())
      .normalize("NFKC")
      // Insignificant spaces (section 2.6.1). A space with a combining mark is a character of its own
      .replace(/ +(?!\p{M})/gu, " ")
      .replace(/^ (?!\p{M})| $/gu, "")
  );
}

function getAttributeKey({ type, value }: AttributeTypeAndValue): string {
  if (value.anyValue) {
    return JSON.stringify([type, "any", hex.encode(value.anyValue)]);
  }

  let text = value.toString();
  if (type === ID_DOMAIN_COMPONENT) {
    // RFC 5280 section 7.3: a case-insensitive exact match of an ASCII label
    text = text.replace(/[A-Z]+/g, (letters) => letters.toLowerCase());
  } else if (CASE_IGNORE_TYPES.has(type)) {
    text = prepareCaseIgnoreString(text);
  }

  return JSON.stringify([type, "string", text]);
}

/**
 * Returns a key that is the same for all distinguished names that match by RFC 5280 section 7.1.
 *
 * The order of RDNs is significant, the order of attributes in a multi-valued RDN is not. Attribute values are compared
 * by the matching rule of their type, regardless of the ASN.1 string type. Values of other types must be the same.
 */
export function getNameMatchingKey(name: AsnName): string {
  return JSON.stringify(Array.from(name, (rdn) => Array.from(rdn, getAttributeKey).sort()));
}
