import { describe, it, expect } from "vitest";
import * as asn1Schema from "@peculiar/asn1-schema";
import * as asn1X509 from "@peculiar/asn1-x509";
import { hex, toArrayBuffer } from "@peculiar/utils";
import * as x509 from "./index";

describe("Name", () => {
  function assertName(name: asn1X509.Name, text: string) {
    // serialize
    const value = new x509.Name(name).toString();
    expect(value).toBe(text);

    // parse
    const name2 = new x509.Name(text);
    expect(name2.toString()).toBe(text);
  }

  it("Simple list of RDNs (joined by comma)", () => {
    const name = new asn1X509.Name([
      new asn1X509.RelativeDistinguishedName([
        new asn1X509.AttributeTypeAndValue({
          type: "2.5.4.3",
          value: new asn1X509.AttributeValue({ printableString: "Common Name" }),
        }),
      ]),
      new asn1X509.RelativeDistinguishedName([
        new asn1X509.AttributeTypeAndValue({
          type: "2.5.4.6",
          value: new asn1X509.AttributeValue({ printableString: "RU" }),
        }),
      ]),
    ]);

    assertName(name, "CN=Common Name, C=RU");
  });

  it("Simple list of DNs (joined by +)", () => {
    const name = new asn1X509.Name([
      new asn1X509.RelativeDistinguishedName([
        new asn1X509.AttributeTypeAndValue({
          type: "2.5.4.3",
          value: new asn1X509.AttributeValue({ printableString: "Common Name" }),
        }),
        new asn1X509.AttributeTypeAndValue({
          type: "2.5.4.6",
          value: new asn1X509.AttributeValue({ printableString: "RU" }),
        }),
      ]),
    ]);

    assertName(name, "CN=Common Name+C=RU");
  });

  it("Hexadecimal representation", () => {
    const name = new asn1X509.Name([
      new asn1X509.RelativeDistinguishedName([
        new asn1X509.AttributeTypeAndValue({
          type: "1.2.3.4.5",
          value: new asn1X509.AttributeValue({
            anyValue: new Uint8Array([0x04, 0x02, 0x48, 0x69]).buffer,
          }),
        }),
      ]),
    ]);

    assertName(name, "1.2.3.4.5=#04024869");
  });

  describe("numeric OIDs", () => {
    it.each<[string, x509.JsonAttributeObject, string, string]>([
      ["UTF8String", { utf8String: "Hello" }, "1.2.3.4.5=#0c0548656c6c6f", "Hello"],
      ["PrintableString", { printableString: "Hello" }, "1.2.3.4.5=#130548656c6c6f", "Hello"],
      ["BMPString", { bmpString: "Hello" }, "1.2.3.4.5=#1e0a00480065006c006c006f", "Hello"],
      ["IA5String", { ia5String: "Hello" }, "1.2.3.4.5=#160548656c6c6f", "Hello"],
      ["empty UTF8String", { utf8String: "" }, "1.2.3.4.5=#0c00", ""],
    ])("encodes %s as BER hex and round-trips", (_, attrValue, expectedText, expectedField) => {
      const name = new x509.Name([{ "1.2.3.4.5": [attrValue] }]);
      expect(name.toString()).toBe(expectedText);

      const parsed = new x509.Name(expectedText);
      expect(parsed.toString()).toBe(expectedText);
      expect(hex.encode(parsed.toArrayBuffer())).toBe(hex.encode(name.toArrayBuffer()));
      expect(parsed.getField("1.2.3.4.5")).toEqual([expectedField]);
      expect(parsed.matchingKey).toBe(name.matchingKey);
    });

    it("round-trips raw anyValue (OCTET STRING)", () => {
      const asnName = new asn1X509.Name([
        new asn1X509.RelativeDistinguishedName([
          new asn1X509.AttributeTypeAndValue({
            type: "1.2.3.4.5",
            value: new asn1X509.AttributeValue({
              anyValue: toArrayBuffer(hex.decode("04024869")),
            }),
          }),
        ]),
      ]);
      const name = new x509.Name(asnName);
      expect(name.toString()).toBe("1.2.3.4.5=#04024869");

      const parsed = new x509.Name(name.toString());
      expect(parsed.toString()).toBe("1.2.3.4.5=#04024869");
      expect(hex.encode(parsed.toArrayBuffer())).toBe(hex.encode(name.toArrayBuffer()));
      expect(parsed.getField("1.2.3.4.5")).toEqual(["04024869"]);
      expect(parsed.matchingKey).toBe(name.matchingKey);
    });

    it("keeps readable text when extraNames maps the OID", () => {
      const name = new x509.Name([{ "1.2.3.4.5": [{ utf8String: "Hello, world" }] }], { Custom: "1.2.3.4.5" });
      expect(name.toString()).toBe("Custom=Hello\\, world");
    });

    it("encodes as BER hex and round-trips when extraNames maps the OID to itself", () => {
      const extraNames = { "1.2.3.4.5": "1.2.3.4.5" };
      const name = new x509.Name([{ "1.2.3.4.5": [{ utf8String: "Hello" }] }], extraNames);
      expect(name.toString()).toBe("1.2.3.4.5=#0c0548656c6c6f");

      const parsed = new x509.Name(name.toString(), extraNames);
      expect(parsed.toString()).toBe("1.2.3.4.5=#0c0548656c6c6f");
      expect(hex.encode(parsed.toArrayBuffer())).toBe(hex.encode(name.toArrayBuffer()));
      expect(parsed.getField("1.2.3.4.5")).toEqual(["Hello"]);
      expect(parsed.matchingKey).toBe(name.matchingKey);
    });

    it("encodes as BER hex for OID-prefixed and non-canonical numeric types", () => {
      const extraNames = { "OID.1.2.3.4.5": "1.2.3.4.5" };
      const prefixed = new x509.Name([{ "1.2.3.4.5": [{ utf8String: "Hello" }] }], extraNames);
      expect(prefixed.toString()).toBe("OID.1.2.3.4.5=#0c0548656c6c6f");

      const parsed = new x509.Name(prefixed.toString(), extraNames);
      expect(hex.encode(parsed.toArrayBuffer())).toBe(hex.encode(prefixed.toArrayBuffer()));

      const nonCanonical = new x509.Name([{ "1.2.03.4.5": [{ utf8String: "Hello" }] }]);
      expect(nonCanonical.toString()).toBe("1.2.03.4.5=#0c0548656c6c6f");
    });

    it("returns the hex from getField when the value is not valid BER", () => {
      const name = new x509.Name("1.2.3.4.5=#0c054865");
      expect(name.toString()).toBe("1.2.3.4.5=#0c054865");
      expect(name.getField("1.2.3.4.5")).toEqual(["0c054865"]);
    });

    it("does not decode hex values with trailing bytes", () => {
      const trailing = new x509.Name("1.2.3.4.5=#0c014100");
      const valid = new x509.Name("1.2.3.4.5=#0c0141");
      expect(trailing.getField("1.2.3.4.5")).toEqual(["0c014100"]);
      expect(trailing.matchingKey).not.toBe(valid.matchingKey);
    });

    it("does not decode ASN.1 NULL as an empty string", () => {
      const nullValue = new x509.Name("1.2.3.4.5=#0500");
      const emptyString = new x509.Name("1.2.3.4.5=#0c00");
      expect(nullValue.getField("1.2.3.4.5")).toEqual(["0500"]);
      expect(nullValue.matchingKey).not.toBe(emptyString.matchingKey);
    });
  });

  describe("Escaped chars", () => {
    it("# character at the beginning", () => {
      const name = new asn1X509.Name([
        new asn1X509.RelativeDistinguishedName([
          new asn1X509.AttributeTypeAndValue({
            type: "2.5.4.3",
            value: new asn1X509.AttributeValue({ printableString: "#tag" }),
          }),
        ]),
      ]);

      assertName(name, "CN=\\#tag");
    });

    it("space character at the beginning", () => {
      const name = new asn1X509.Name([
        new asn1X509.RelativeDistinguishedName([
          new asn1X509.AttributeTypeAndValue({
            type: "2.5.4.3",
            value: new asn1X509.AttributeValue({ printableString: " tag" }),
          }),
        ]),
      ]);

      assertName(name, "CN=\\ tag");
    });

    it("space character at the end", () => {
      const name = new asn1X509.Name([
        new asn1X509.RelativeDistinguishedName([
          new asn1X509.AttributeTypeAndValue({
            type: "2.5.4.3",
            value: new asn1X509.AttributeValue({ printableString: "tag " }),
          }),
        ]),
      ]);

      assertName(name, "CN=tag\\ ");
    });

    it("special characters", () => {
      const name = new asn1X509.Name([
        new asn1X509.RelativeDistinguishedName([
          new asn1X509.AttributeTypeAndValue({
            type: "2.5.4.3",
            value: new asn1X509.AttributeValue({ printableString: ',+"\\<>;' }),
          }),
        ]),
      ]);

      assertName(name, 'CN=\\,\\+\\"\\\\\\<\\>\\;');
    });

    it("unknown characters", () => {
      const name = new asn1X509.Name([
        new asn1X509.RelativeDistinguishedName([
          new asn1X509.AttributeTypeAndValue({
            type: "2.5.4.3",
            value: new asn1X509.AttributeValue({ printableString: "Hello\nworld" }),
          }),
        ]),
      ]);

      assertName(name, "CN=Hello\\0Aworld");
    });

    it("parse quoted value", () => {
      const text = 'CN="here is a test message with \\",\\" character"+CN=It includes \\< \\> \\+ escaped characters\\ ';
      const name = new x509.Name(text);
      expect(name.toString()).toBe('CN=here is a test message with \\"\\,\\" character+CN=It includes \\< \\> \\+ escaped characters\\ ');
    });

    it("escapes each character once", () => {
      expect(new x509.Name([{ CN: [{ utf8String: " " }] }]).toString()).toBe("CN=\\ ");
      expect(new x509.Name([{ CN: [{ utf8String: "a\n\r\tb\n" }] }]).toString()).toBe("CN=a\\0A\\0D\\09b\\0A");
      expect(new x509.Name([{ CN: [{ utf8String: "a\0b\0" }] }]).toString()).toBe("CN=a\\00b\\00");
    });

    it("round-trips values with special characters", () => {
      const values = [" ", "#", " # ", "  a  ", "\\", "a\\", "\\0a", "a\n\nb", "\t\t", "a\0b", 'say "hi"', '"quoted"', "#cafe", "a,b+c=d;e", "Привет\r\n"];
      for (const value of values) {
        const text = new x509.Name([{ CN: [{ utf8String: value }] }, { O: [{ utf8String: value }] }]).toString();
        const name = new x509.Name(text);
        expect(name.getField("CN")).toEqual([value]);
        expect(name.getField("O")).toEqual([value]);
        expect(new x509.Name(name.toJSON()).toString()).toBe(text);
      }
    });

    it("ends a value at a separator after an escaped backslash", () => {
      expect(new x509.Name("CN=a\\\\, O=b").toJSON()).toEqual([{ CN: ["a\\\\"] }, { O: ["b"] }]);
      expect(new x509.Name("CN=a\\\\+O=b").toJSON()).toEqual([{ CN: ["a\\\\"], O: ["b"] }]);
      expect(new x509.Name('CN="a\\\\", O=b').toJSON()).toEqual([{ CN: ["a\\\\"] }, { O: ["b"] }]);
    });

    it("decodes hex pairs as UTF-8", () => {
      expect(new x509.Name("CN=a\\09b\\0d\\0A").toJSON()).toEqual([{ CN: ["a\tb\r\n"] }]);
      expect(new x509.Name("CN=\\D0\\9F\\D1\\80\\D0\\B8").toJSON()).toEqual([{ CN: ["При"] }]);
      expect(new x509.Name("CN=\\4F\\2C").toJSON()).toEqual([{ CN: ["O,"] }]);
      expect(new x509.Name("CN=\\\\0a").getField("CN")).toEqual(["\\0a"]);
      expect(new x509.Name("CN=a\\EF\\BB\\BF").toJSON()).toEqual([{ CN: ["a﻿"] }]);
    });

    it("throws on hex pairs that are not UTF-8", () => {
      expect(() => new x509.Name("CN=Caf\\E9")).toThrow("Cannot decode '\\E9' as UTF-8");
    });

    it("keeps quotes inside an unquoted value", () => {
      expect(new x509.Name('CN=say "hi" there').toJSON()).toEqual([{ CN: ['say "hi" there'] }]);
    });

    it("throws on text that is not an attribute", () => {
      expect(() => new x509.Name("CN=a, garbage, O=b")).toThrow("at position 6");
      expect(() => new x509.Name("CN=a;b")).toThrow("at position 5");
      expect(() => new x509.Name("CN=a\\")).toThrow("at position 0");
      expect(() => new x509.Name("CN=a++O=b")).toThrow("at position 5");
      expect(() => new x509.Name("CN=a+")).toThrow("at position 5");
      expect(() => new x509.Name("CN=a+ ")).toThrow("at position 6");
    });

    it("accepts the RFC 2253 section 4 forms", () => {
      expect(new x509.Name("CN=a; O=b;C=c").toString()).toBe("CN=a, O=b, C=c");
      expect(new x509.Name("CN = a , O= b +OU =c").toJSON()).toEqual([{ CN: ["a"] }, { O: ["b"], OU: ["c"] }]);
      expect(new x509.Name('CN= "a, b" ; O=\\ b\\ ').toJSON()).toEqual([{ CN: ["a, b"] }, { O: [" b "] }]);
      expect(new x509.Name("CN=a\\\\ , O=b\\  ").toString()).toBe("CN=a\\\\, O=b\\ ");
    });

    it("throws on long values that end in a lone backslash", () => {
      for (const value of [" ", "a", '"', "\\\\", ' "', " =", " ;", "a "]) {
        expect(() => new x509.Name(`CN=${value.repeat(100000)}\\`)).toThrow("Cannot parse name");
      }
    });
  });

  it("json", () => {
    const text = "CN=name1, CN=name2+CN=name3+E=some@email.com, 1.2.3.4.5=#04020102+DC=some.com";
    const name = new x509.Name(text);

    const json: x509.JsonName = [
      { CN: ["name1"] },
      {
        CN: ["name2", "name3"],
        E: ["some@email.com"],
      },
      {
        "1.2.3.4.5": ["#04020102"],
        DC: ["some.com"],
      },
    ];
    expect(name.toJSON()).toEqual(json);

    const name2 = new x509.Name(json);
    expect(name2.toString()).toBe(text);

    expect(hex.encode(name.toArrayBuffer())).toBe(
      "3071310e300c060355040313056e616d65313139300c060355040313056e616d6532300c060355040313056e616d6533301b06092a864886f70d010901160e736f6d6540656d61696c2e636f6d3124300a06042a030405040201023016060a0992268993f22c6401191608736f6d652e636f6d",
    );
  });

  it("escapes JSON values the constructor would otherwise change", () => {
    const name = new x509.Name([{ CN: [{ utf8String: "#cafe" }] }, { O: [{ utf8String: '"quoted"' }] }, { OU: [{ utf8String: "C:\\dir" }] }]);
    const json = name.toJSON();
    expect(json).toEqual([{ CN: ["\\#cafe"] }, { O: ['\\"quoted"'] }, { OU: ["C:\\\\dir"] }]);
    expect(new x509.Name(json).toString()).toBe(name.toString());
  });

  it("parse with odd , marks", () => {
    const text = '  ,  , ,  CN=Some Name, O=Peculiar Ventures\\, LLC, O="Peculiar Ventures, LLC", CN=name2+O=Test+CN=name3+E=some@email.com, 1.2.3.4.5=#04020102+DC=some.com,, , ';
    const name = new x509.Name(text);

    expect(name.toString()).toBe("CN=Some Name, O=Peculiar Ventures\\, LLC, O=Peculiar Ventures\\, LLC, CN=name2+O=Test+CN=name3+E=some@email.com, 1.2.3.4.5=#04020102+DC=some.com");
  });

  // https://github.com/PeculiarVentures/x509/issues/139
  it("keeps an unescaped = inside a value (RFC 4514)", () => {
    const name = new x509.Name("CN=Test=Value, OU=Test Department");
    expect(name.toJSON()).toEqual([{ CN: ["Test=Value"] }, { OU: ["Test Department"] }]);
    expect(name.toString()).toBe("CN=Test=Value, OU=Test Department");

    const multiValued = new x509.Name("CN=A=B=C+OU=D=E");
    expect(multiValued.toJSON()).toEqual([{ CN: ["A=B=C"], OU: ["D=E"] }]);
    expect(multiValued.toString()).toBe("CN=A=B=C+OU=D=E");
  });

  // https://github.com/PeculiarVentures/x509/issues/172
  describe("RFC 4514 descriptors STREET and UID", () => {
    const der = "302e3114301206035504090c0b4d61696e2053747265657431163014060a0992268993f22c6401010c066a736d697468";

    it("parses and serializes from string", () => {
      const name = new x509.Name("STREET=Main Street, UID=jsmith");
      expect(name.toString()).toBe("STREET=Main Street, UID=jsmith");
      expect(name.getField("2.5.4.9")).toEqual(["Main Street"]);
      expect(name.getField("0.9.2342.19200300.100.1.1")).toEqual(["jsmith"]);
    });

    it("parses and looks up the descriptors case-insensitively", () => {
      const name = new x509.Name("street=Main Street, Uid=jsmith");
      expect(name.toString()).toBe("STREET=Main Street, UID=jsmith");
      expect(name.getField("street")).toEqual(["Main Street"]);
      expect(name.getField("STREET")).toEqual(["Main Street"]);
      expect(name.getField("UID")).toEqual(["jsmith"]);
      expect(name.getField("uid")).toEqual(["jsmith"]);
    });

    it("parses from JSON", () => {
      const name = new x509.Name([{ STREET: ["Main Street"] }, { uid: [{ utf8String: "jsmith" }] }]);
      expect(name.toString()).toBe("STREET=Main Street, UID=jsmith");
      expect(name.toJSON()).toEqual([{ STREET: ["Main Street"] }, { UID: ["jsmith"] }]);
    });

    it("serializes the OIDs with their descriptors", () => {
      const name = new x509.Name(toArrayBuffer(hex.decode(der)));
      expect(name.toString()).toBe("STREET=Main Street, UID=jsmith");
      expect(name.toJSON()).toEqual([{ STREET: ["Main Street"] }, { UID: ["jsmith"] }]);
      expect(new x509.Name("2.5.4.9=Main Street+0.9.2342.19200300.100.1.1=jsmith").toString()).toBe("STREET=Main Street+UID=jsmith");
    });

    it("round-trips through DER", () => {
      const name = new x509.Name(toArrayBuffer(hex.decode(der)));
      const parsed = new x509.Name(name.toString());
      expect(parsed.getField("STREET")).toEqual(["Main Street"]);
      expect(parsed.getField("UID")).toEqual(["jsmith"]);
      expect(new x509.Name(parsed.toArrayBuffer()).toString()).toBe(name.toString());
    });

    it("keeps extra names", () => {
      const name = new x509.Name("street=Main Street, email=some@email.com", { Email: "1.2.3.4.5.1" });
      expect(name.toString()).toBe("STREET=Main Street, Email=some@email.com");
      expect(name.getField("EMAIL")).toEqual(["some@email.com"]);
    });
  });

  it("extra names", () => {
    const text = "Email=some@email.com, IP=192.168.0.1, GUID={8ee13e53-2c1c-42bb-8df7-39927c0bdbb6}";
    const name = new x509.Name(text, {
      Email: "1.2.3.4.5.1",
      IP: "1.2.3.4.5.2",
      GUID: "1.2.3.4.5.3",
    });

    expect(hex.encode(name.toArrayBuffer())).toBe(
      "30663119301706052a030405010c0e736f6d6540656d61696c2e636f6d3116301406052a03040502130b3139322e3136382e302e313131302f06052a030405030c267b38656531336535332d326331632d343262622d386466372d3339393237633062646262367d",
    );
    expect(name.toJSON()).toEqual([{ Email: ["some@email.com"] }, { IP: ["192.168.0.1"] }, { GUID: ["{8ee13e53-2c1c-42bb-8df7-39927c0bdbb6}"] }]);
  });

  it("extra names with digits and hyphens", () => {
    const name = new x509.Name("GUID2=a, x-custom=b", { GUID2: "1.2.3.4.5.1", "x-custom": "1.2.3.4.5.2" });
    expect(name.toJSON()).toEqual([{ GUID2: ["a"] }, { "x-custom": ["b"] }]);
  });

  it("matches type names case-insensitively", () => {
    const name = new x509.Name("cn=a, Email=b", { EMAIL: "1.2.3.4.5.1" });
    expect(name.toString()).toBe("CN=a, EMAIL=b");
    expect(name.getField("Cn")).toEqual(["a"]);
  });

  it("accepts an OID prefix on OID types (RFC 2253)", () => {
    expect(new x509.Name("OID.2.5.4.3=a, oid.2.5.4.10=b").toString()).toBe("CN=a, O=b");
    expect(() => new x509.Name("OID.CN=a")).toThrow("at position 0");
  });

  it("throws on an unknown type name", () => {
    expect(() => new x509.Name("XX=a")).toThrow("Cannot get OID for name type 'XX'");
    expect(() => new x509.Name("constructor=a")).toThrow("Cannot get OID for name type 'constructor'");
    expect(() => new x509.Name([{ toString: ["a"] }])).toThrow("Cannot get OID for name type 'toString'");
  });

  it("use Utf8String for Common name", () => {
    const asnName = new asn1X509.Name([
      new asn1X509.RelativeDistinguishedName([
        new asn1X509.AttributeTypeAndValue({
          type: "2.5.4.3",
          value: new asn1X509.AttributeValue({ utf8String: "Some name" }),
        }),
      ]),
    ]);

    const name = new x509.Name(asn1Schema.AsnConvert.serialize(asnName));
    expect(name.toString()).toBe("CN=Some name");

    expect(hex.encode(name.toArrayBuffer())).toBe("30143112301006035504030c09536f6d65206e616d65");
  });

  describe("get thumbprint", () => {
    it("default", async () => {
      const name = new x509.Name("CN=Some");
      const hash = await name.getThumbprint();
      expect(hex.encode(hash)).toBe("4c19048809647a5cd443000c4b1b9d174164bf03");
    });

    it("SHA-256", async () => {
      const name = new x509.Name("CN=Some");
      const hash = await name.getThumbprint("SHA-256");
      expect(hex.encode(hash)).toBe("38e29244d77fb9f2735d034aba8a6ecaf5070f5fe18efb050424f96cecb0db03");
    });
  });

  describe("getField", () => {
    const dn = "CN=n1+CN=n2, CN=n3+O=o1, O=o2, 0.4.0.1862.1.1=e1";

    const tests: {
      name: string;
      args: string;
      want: string[];
    }[] = [
      {
        name: "use id:2.5.4.3",
        args: "2.5.4.3",
        want: ["n1", "n2", "n3"],
      },
      {
        name: "use name:CN",
        args: "CN",
        want: ["n1", "n2", "n3"],
      },
      {
        name: "use name in another case:cn",
        args: "cn",
        want: ["n1", "n2", "n3"],
      },
      {
        name: "use id with a 0 arc:0.4.0.1862.1.1",
        args: "0.4.0.1862.1.1",
        want: ["e1"],
      },
      {
        name: "use missed name:L",
        args: "L",
        want: [],
      },
      {
        name: "use unknown name:UNKNOWN",
        args: "UNKNOWN",
        want: [],
      },
    ];
    for (const t of tests) {
      it(t.name, () => {
        const name = new x509.Name(dn);
        const res = name.getField(t.args);
        expect(res).toEqual(t.want);
      });
    }
  });

  describe("from string", () => {
    it("CN is ASCII", () => {
      const name = new x509.Name("CN=Some");
      expect(name.toString()).toBe("CN=Some");
      expect(Buffer.from(name.toArrayBuffer()).toString("hex")).toBe("300f310d300b06035504031304536f6d65");
    });
    it("CN is UTF8", () => {
      const name = new x509.Name("CN=Привет");
      expect(name.toString()).toBe("CN=Привет");
      expect(Buffer.from(name.toArrayBuffer()).toString("hex")).toBe("30173115301306035504030c0cd09fd180d0b8d0b2d0b5d182");
    });
  });

  describe("from JSON", () => {
    it("CN is ASCII", () => {
      const name = new x509.Name([{ CN: ["Some"] }]);
      expect(name.toString()).toBe("CN=Some");
      expect(Buffer.from(name.toArrayBuffer()).toString("hex")).toBe("300f310d300b06035504031304536f6d65");
    });
    it("CN is UTF8", () => {
      const name = new x509.Name([{ CN: ["Привет"] }]);
      expect(name.toString()).toBe("CN=Привет");
      expect(Buffer.from(name.toArrayBuffer()).toString("hex")).toBe("30173115301306035504030c0cd09fd180d0b8d0b2d0b5d182");
    });
  });
});

describe("NameIdentifier", () => {
  describe("findId", () => {
    const names = new x509.NameIdentifier({ "2.5.4.3": "CN" });

    const tests: {
      name: string;
      args: string;
      want: string | null;
    }[] = [
      {
        name: "existing name",
        args: "CN",
        want: "2.5.4.3",
      },
      {
        name: "existing name in another case",
        args: "cn",
        want: "2.5.4.3",
      },
      {
        name: "missed name",
        args: "O",
        want: null,
      },
      {
        name: "id instead of name",
        args: "2.5.4.10",
        want: "2.5.4.10",
      },
      {
        name: "id with a 0 arc",
        args: "0.4.0.1862.1.1",
        want: "0.4.0.1862.1.1",
      },
    ];
    for (const t of tests) {
      it(t.name, () => {
        const name = names.findId(t.args);
        expect(name).toBe(t.want);
      });
    }
  });

  describe("isASCII", () => {
    it("should return true for ASCII text", () => {
      const result = x509.Name.isASCII("Hello, World!");
      expect(result).toBe(true);
    });

    it("should return false for non-ASCII text", () => {
      const result = x509.Name.isASCII("Привет, мир!");
      expect(result).toBe(false);
    });
  });
});
