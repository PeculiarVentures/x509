import { describe, it, expect } from "vitest";
import { Name, type JsonNameParams } from "./name";

const DC = "0.9.2342.19200300.100.1.25";

function matches(a: JsonNameParams, b: JsonNameParams) {
  return new Name(a).matchingKey === new Name(b).matchingKey;
}

function cn(utf8String: string): JsonNameParams {
  return [{ CN: [{ utf8String }] }];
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
  ])("ignores differences in %s", (_, a, b) => {
    expect(matches(cn(a), cn(b))).toBe(true);
  });

  it.each([
    ["other text", "Example CA", "Example CA 2"],
    ["a missing space", "Example CA", "ExampleCA"],
    ["accents", "Café", "Cafe"],
    ["dotless i", "Işık", "Işik"],
    ["a space that carries a combining mark", "a \u0301b", "a b"],
  ])("does not ignore %s", (_, a, b) => {
    expect(matches(cn(a), cn(b))).toBe(false);
  });

  it("ignores the ASN.1 string type", () => {
    const text = "Example CA";
    for (const type of ["utf8String", "bmpString", "universalString", "ia5String"]) {
      expect(matches([{ CN: [{ printableString: text }] }], [{ CN: [{ [type]: text.toUpperCase() }] }])).toBe(true);
    }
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

  it("compares emailAddress without case", () => {
    expect(matches([{ E: ["CA@Example.com"] }], [{ E: ["ca@example.com"] }])).toBe(true);
  });

  it("compares other attribute types and undecoded values exactly", () => {
    expect(matches([{ "1.2.3.4": ["Value"] }], [{ "1.2.3.4": [{ utf8String: "Value" }] }])).toBe(true);
    expect(matches([{ "1.2.3.4": ["Value"] }], [{ "1.2.3.4": ["value"] }])).toBe(false);
    expect(matches([{ CN: ["#04024142"] }], [{ CN: ["#04024142"] }])).toBe(true);
    expect(matches([{ CN: ["#04024142"] }], [{ CN: ["#04026162"] }])).toBe(false);
    expect(matches([{ CN: ["#04024142"] }], cn("04024142"))).toBe(false);
  });
});
