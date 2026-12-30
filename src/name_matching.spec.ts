import { describe, it, expect } from "vitest";
import { Name, type JsonNameParams } from "./name";

const DC = "0.9.2342.19200300.100.1.25";

function matches(a: JsonNameParams, b: JsonNameParams) {
  return new Name(a).matchingKey === new Name(b).matchingKey;
}

function cn(utf8String: string): JsonNameParams {
  return [{ CN: [{ utf8String }] }];
}

function email(ia5String: string): JsonNameParams {
  return [{ E: [{ ia5String }] }];
}

describe("Name.matchingKey", () => {
  it.each([
    ["case", "Example CA", "EXAMPLE ca"],
    ["leading and trailing spaces", "Example CA", "  Example CA "],
    ["runs of spaces", "Example CA", "Example   CA"],
    ["other space characters", "Example CA", "Example\u00a0\tCA"],
    ["invisible characters", "Example CA", "Exam\u00adple \u200bCA\ufe0f"],
    ["case of non-ASCII letters", "Żółć Δέλτα Банк", "żÓŁĆ δΈΛΤΑ бАНК"],
    ["final sigma", "ΟΔΟΣ", "οδοσ"],
    ["sharp s", "Straße", "STRASSE"],
    ["composed and decomposed letters", "Caf\u00e9", "Cafe\u0301"],
    ["compatibility characters", "Example CA 1", "Ｅｘａｍｐｌｅ ＣＡ １"],
    // RFC 3454 table B.2 maps U+0345 to an iota before the normalization, so the accent belongs to the iota
    ["the case of a combining iota", "\u03b1\u0345\u0301", "\u03b1\u03af"],
    ["the case of a capital I with a dot", "\u0130", "i\u0307"],
  ])("ignores differences in %s", (_, a, b) => {
    expect(matches(cn(a), cn(b))).toBe(true);
  });

  it.each([
    ["other text", "Example CA", "Example CA 2"],
    ["a missing space", "Example CA", "ExampleCA"],
    ["accents", "Café", "Cafe"],
    ["dotless i", "Işık", "Işik"],
    ["a space that carries a combining mark", "a \u0301b", "a b"],
    ["the letter that an accent belongs to", "\u03b1\u0345\u0301", "\u03ac\u03b9"],
  ])("does not ignore %s", (_, a, b) => {
    expect(matches(cn(a), cn(b))).toBe(false);
  });

  it.each([
    ["\u{2f868}", "\u{2136a}", "\u36fc"],
    ["\u{2f874}", "\u5f33", "\u5f53"],
    ["\u{2f91f}", "\u43ab", "\u{243ab}"],
    ["\u{2f95f}", "\u7aae", "\u7aee"],
    ["\u{2f9bf}", "\u4d57", "\u45d7"],
  ])("normalizes %s as in Unicode 3.2, not as corrected in Unicode 4.0", (char, original, corrected) => {
    expect(matches(cn(char), cn(original))).toBe(true);
    expect(matches(cn(char), cn(corrected))).toBe(false);
  });

  it.each([
    ["an unassigned code point (U+20BF, added in Unicode 10)", "\u20bf"],
    ["a letter that is newer than Unicode 3.2 (U+1E9E)", "\u1e9e"],
    ["a private use code point", "\ue000"],
    ["a non-character", "\ufdd0"],
    ["a replacement character", "\ufffd"],
  ])("matches a value with %s only with the same string", (_, char) => {
    expect(matches(cn(`Example ${char}`), [{ CN: [{ bmpString: `Example ${char}` }] }])).toBe(true);
    expect(matches(cn(`Example ${char}`), cn(`EXAMPLE ${char}`))).toBe(false);
    expect(matches(cn(`Example ${char}`), cn(`Example  ${char}`))).toBe(false);
    expect(matches(cn(`Example ${char}`), cn("Example"))).toBe(false);
  });

  it("ignores the ASN.1 string type", () => {
    const text = "Example CA";
    for (const type of ["utf8String", "bmpString", "universalString", "ia5String"]) {
      expect(matches([{ CN: [{ printableString: text }] }], [{ CN: [{ [type]: text.toUpperCase() }] }])).toBe(true);
    }
  });

  it("uses exact string comparison above the case-ignore length limit", () => {
    const atLimit = "a".repeat(1024);
    const overLimit = `${atLimit}a`;

    expect(matches(cn(atLimit), cn(atLimit.toUpperCase()))).toBe(true);
    expect(matches(cn(overLimit), cn(overLimit.toUpperCase()))).toBe(false);
    expect(matches(cn(overLimit), [{ CN: [{ printableString: overLimit }] }])).toBe(true);
  });

  it("checks the length before mapping characters", () => {
    const atLimit = "a".repeat(1024);
    expect(matches(cn(atLimit), cn(`${atLimit}\u00ad`))).toBe(false);
  });

  it("measures the length in UTF-16 code units", () => {
    const atLimit = "\u{20000}".repeat(511) + "Ca";
    const overLimit = `${atLimit}b`;

    expect(matches(cn(atLimit), cn(atLimit.toUpperCase()))).toBe(true);
    expect(matches(cn(overLimit), cn(overLimit.toUpperCase()))).toBe(false);
  });

  it("ignores the order of attributes in an RDN, but not the order of RDNs", () => {
    expect(matches([{ O: ["Org"], CN: ["Name"] }], [{ CN: ["name"], O: ["org"] }])).toBe(true);
    expect(matches([{ O: ["Org"] }, { CN: ["Name"] }], [{ CN: ["Name"] }, { O: ["Org"] }])).toBe(false);
    expect(matches([{ O: ["Org"], CN: ["Name"] }], [{ O: ["Org"] }, { CN: ["Name"] }])).toBe(false);
  });

  it("requires the same number of attributes and RDNs", () => {
    expect(matches([{ OU: ["A", "B"] }], [{ OU: ["A"] }])).toBe(false);
    expect(matches([{ OU: ["A"] }, { OU: ["A"] }], [{ OU: ["A"] }])).toBe(false);
    expect(matches([], [{ OU: ["A"] }])).toBe(false);
    expect(matches([], [])).toBe(true);
  });

  it("requires the same attribute types", () => {
    expect(matches([{ O: ["Example"] }], [{ OU: ["Example"] }])).toBe(false);
  });

  it("compares domainComponent without case, but with spaces", () => {
    expect(matches([{ [DC]: ["Example"] }, { [DC]: ["COM"] }], [{ [DC]: ["example"] }, { [DC]: ["com"] }])).toBe(true);
    expect(matches([{ [DC]: ["example"] }], [{ [DC]: ["example "] }])).toBe(false);
  });

  it("compares emailAddress without case, but with spaces", () => {
    expect(matches(email("CA@Example.com"), email("ca@example.com"))).toBe(true);
    expect(matches(email('"A B"@example.com'), email('"a b"@example.com'))).toBe(true);
    expect(matches(email('"A B"@example.com'), email('"A  B"@example.com'))).toBe(false);
    expect(matches(email("ca@example.com"), email("ca@example.com "))).toBe(false);
  });

  it("compares other attribute types and undecoded values exactly", () => {
    expect(matches([{ "1.2.3.4": ["Value"] }], [{ "1.2.3.4": [{ utf8String: "Value" }] }])).toBe(true);
    expect(matches([{ "1.2.3.4": ["Value"] }], [{ "1.2.3.4": ["value"] }])).toBe(false);
    expect(matches([{ CN: ["#04024142"] }], [{ CN: ["#04024142"] }])).toBe(true);
    expect(matches([{ CN: ["#04024142"] }], [{ CN: ["#04026162"] }])).toBe(false);
    expect(matches([{ CN: ["#04024142"] }], cn("04024142"))).toBe(false);
  });
});
