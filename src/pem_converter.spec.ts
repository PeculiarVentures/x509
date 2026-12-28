import { describe, it, expect } from "vitest";
import { base64, toArrayBuffer } from "@peculiar/utils";
import * as src from "./index";

describe("PEM", () => {
  const base64_splitted =
    "LLrHB0eJzyhP+/fSStdW8okeEnv47jxe7SJ/iN72ohNcUk2jHEUSoH1nvNSIWL9M\n8tEjmF/zxB+bATMtPjCUWbz8Lr9wloXIkjHUlBLpvXR0UrUzYbkNpk0agV2IzUpk\nJ6UiRRGcDSvzrsoK+oNvqu6z7Xs5Xfz5rDqUcMlK1Z6720dcBWGGsDLpTpSCnpot\ndXd/H5LMDWnonNvPCwQUHg==";
  const base64Text = base64_splitted.replace(/\n/g, "");
  const rawData = toArrayBuffer(base64.decode(base64Text));

  describe("decodeWithHeaders", () => {
    interface PemTest {
      type: string;
      headers: src.PemHeader[];
      rawData: string;
    }

    function mapPemStruct(pem: src.PemStruct): PemTest {
      return {
        ...pem,
        rawData: base64.encode(pem.rawData),
      };
    }

    const tests: {
      name: string;
      pem: string;
      want: PemTest[] | Error;
    }[] = [
      {
        name: "simple pem",
        pem: ["-----BEGIN SOME-----", base64_splitted, "-----END SOME-----"].join("\n"),
        want: [
          {
            type: "SOME",
            headers: [],
            rawData: base64Text,
          },
        ],
      },
      {
        name: "simple pem with CRLF",
        pem: ["-----BEGIN SOME-----", base64_splitted.replace(/\n/g, "\r\n"), "-----END SOME-----"].join("\r\n"),
        want: [
          {
            type: "SOME",
            headers: [],
            rawData: base64Text,
          },
        ],
      },
      {
        name: "pem with blank line",
        pem: [
          "-----BEGIN SOME-----",
          "", // blank line
          base64_splitted,
          "-----END SOME-----",
        ].join("\n"),
        want: [
          {
            type: "SOME",
            headers: [],
            rawData: base64Text,
          },
        ],
      },
      {
        name: "pem with headers",
        pem: [
          "-----BEGIN PRIVACY-ENHANCED MESSAGE-----",
          "Proc-Type: 4,ENCRYPTED",
          "Content-Domain: RFC822",
          "DEK-Info: DES-CBC,F8143EDE5960C597",
          "Originator-ID-Symmetric: linn@zendia.enet.dec.com,,",
          "Recipient-ID-Symmetric: linn@zendia.enet.dec.com,ptf-kmc,3",
          "Key-Info: DES-ECB,RSA-MD2,9FD3AAD2F2691B9A,",
          "          B70665BB9BF7CBCDA60195DB94F727D3",
          "Recipient-ID-Symmetric: pem-dev@tis.com,ptf-kmc,4", // repeated headers
          "Key-Info: DES-ECB,RSA-MD2,161A3F75DC82EF26,",
          "          E2EF532C65CBCFF79F83A2658132DB47",
          "",
          base64_splitted,
          "-----END PRIVACY-ENHANCED MESSAGE-----",
        ].join("\n"),
        want: [
          {
            type: "PRIVACY-ENHANCED MESSAGE",
            headers: [
              {
                key: "Proc-Type",
                value: "4,ENCRYPTED",
              },
              {
                key: "Content-Domain",
                value: "RFC822",
              },
              {
                key: "DEK-Info",
                value: "DES-CBC,F8143EDE5960C597",
              },
              {
                key: "Originator-ID-Symmetric",
                value: "linn@zendia.enet.dec.com,,",
              },
              {
                key: "Recipient-ID-Symmetric",
                value: "linn@zendia.enet.dec.com,ptf-kmc,3",
              },
              {
                key: "Key-Info",
                value: "DES-ECB,RSA-MD2,9FD3AAD2F2691B9A,B70665BB9BF7CBCDA60195DB94F727D3",
              },
              {
                key: "Recipient-ID-Symmetric",
                value: "pem-dev@tis.com,ptf-kmc,4",
              },
              {
                key: "Key-Info",
                value: "DES-ECB,RSA-MD2,161A3F75DC82EF26,E2EF532C65CBCFF79F83A2658132DB47",
              },
            ],
            rawData: base64Text,
          },
        ],
      },
      {
        name: "multiple PEM blocks",
        pem: [
          "odd text",
          "-----BEGIN SOME1-----",
          base64_splitted,
          "-----END SOME1-----",
          "",
          "-----BEGIN SOME2-----",
          "Key1: Value1",
          "",
          base64_splitted,
          "-----END SOME2-----",
          "odd text",
          "-----BEGIN SOME1-----",
          "",
          base64_splitted,
          "-----END SOME2-----", // incorrect type
        ].join("\n"),
        want: [
          {
            type: "SOME1",
            headers: [],
            rawData: base64Text,
          },
          {
            type: "SOME2",
            headers: [
              {
                key: "Key1",
                value: "Value1",
              },
            ],
            rawData: base64Text,
          },
        ],
      },
      {
        name: "BEGIN and END types are not equal",
        pem: ["-----BEGIN SOME1-----", base64_splitted, "-----END SOME2-----"].join("\n"),
        want: [],
      },
      {
        name: "odd text before BEGIN",
        pem: ["Some: value", "-----BEGIN SOME-----", base64_splitted, "-----END SOME-----"].join("\n"),
        want: [
          {
            type: "SOME",
            headers: [],
            rawData: base64Text,
          },
        ],
      },
    ];
    tests.forEach((t) => {
      it(t.name, () => {
        if (t.want instanceof Error) {
          expect(() => {
            src.PemConverter.decodeWithHeaders(t.pem);
          }).toThrow(t.want);
        } else {
          const res = src.PemConverter.decodeWithHeaders(t.pem);

          expect(res.map(mapPemStruct)).toEqual(t.want);
        }
      });
    });
  });

  describe("block recognition", () => {
    const data = "AQID";
    const block = (label: string, payload = data) => [`-----BEGIN ${label}-----`, payload, `-----END ${label}-----`].join("\n");

    it.each(["A", "A/B", "FOO-BAR", "PRIVACY-ENHANCED MESSAGE"])("recognizes the existing label syntax: %s", (label) => {
      const pem = block(label);
      expect(src.PemConverter.isPem(pem)).toBe(true);
      expect(src.PemConverter.decodeWithHeaders(pem)).toEqual([{ type: label, headers: [], rawData: toArrayBuffer(Uint8Array.of(1, 2, 3)) }]);
    });

    it("preserves folded and repeated headers without a blank separator", () => {
      const pem = ["-----BEGIN A-----", "Key: first", "  continuation", "Key: second", data, "-----END A-----"].join("\n");
      expect(src.PemConverter.isPem(pem)).toBe(true);
      const [decoded] = src.PemConverter.decodeWithHeaders(pem);
      expect(decoded.headers).toEqual([
        { key: "Key", value: "firstcontinuation" },
        { key: "Key", value: "second" },
      ]);
      expect(base64.encode(decoded.rawData)).toBe(data);
    });

    it("preserves the order of complete blocks around malformed blocks", () => {
      const pem = [block("A"), "-----BEGIN BROKEN-----", data, "-----END DIFFERENT-----", block("B", "BAUG")].join("\n");
      expect(src.PemConverter.isPem(pem)).toBe(true);
      expect(src.PemConverter.decodeWithHeaders(pem).map((entry) => entry.type)).toEqual(["A", "B"]);
      expect(base64.encode(src.PemConverter.decodeFirst(pem))).toBe(data);
    });

    it("recognizes boundaries with surrounding text or adjacent blocks", () => {
      const pem = `prefix: ${block("A")}${block("B")} trailing text`;
      expect(src.PemConverter.isPem(pem)).toBe(true);
      expect(src.PemConverter.decodeWithHeaders(pem).map((entry) => entry.type)).toEqual(["A", "B"]);

      const withPrefixMarker = `-----BEGIN example: ${block("A")}`;
      expect(src.PemConverter.decodeWithHeaders(withPrefixMarker).map((entry) => entry.type)).toEqual(["A"]);
    });

    it.each([
      "-----BEGIN A-----\nAQID\n-----END B-----",
      "-----BEGIN A----- AQID -----END A-----",
      "-----BEGIN A-----\n AQID\n-----END A-----",
      "-----BEGIN A-----\n-----END A-----",
      "-----BEGIN A-----\nAQID",
    ])("does not recognize an incomplete or invalid block", (pem) => {
      expect(src.PemConverter.isPem(pem)).toBe(false);
      expect(src.PemConverter.decodeWithHeaders(pem)).toEqual([]);
      expect(() => src.PemConverter.decodeFirst(pem)).toThrow(RangeError);
    });

    it("recognizes the structure without validating or decoding Base64", () => {
      const pem = ["-----BEGIN A-----", "A", "-----END A-----"].join("\n");
      expect(src.PemConverter.isPem(pem)).toBe(true);
      expect(() => src.PemConverter.decode(pem)).toThrow(TypeError);
    });

    it.each([
      ["repeated BEGIN markers on one line", `${"-----BEGIN A".repeat(10_000)}-----\nAQID\n-----END ${"-----BEGIN A".repeat(10_000)}B-----`],
      ["header lines that also read as continuations", `-----BEGIN A-----\n${" a: b\n".repeat(29)}!\n`],
    ])(
      "rejects adversarial input quickly: %s",
      (_name, pem) => {
        expect(src.PemConverter.isPem(pem)).toBe(false);
      },
      1_000,
    );

    it("ignores a mismatched boundary after marker-like prefix text", () => {
      const pem = ["-----BEGIN example: -----BEGIN A-----", data, "-----END AB-----", block("B")].join("\n");
      expect(src.PemConverter.decodeWithHeaders(pem).map((entry) => entry.type)).toEqual(["B"]);
    });

    it.each(["Comment:", "Comment: ", "Comment:value", " continuation"])("rejects a malformed initial header: %s", (header) => {
      const pem = ["-----BEGIN A-----", header, data, "-----END A-----"].join("\n");
      expect(src.PemConverter.isPem(pem)).toBe(false);
      expect(src.PemConverter.decodeWithHeaders(pem)).toEqual([]);
    });

    it("does not decode a boundary-like value in a header as a second block", () => {
      const pem = ["-----BEGIN A-----", "Comment: -----BEGIN A-----", data, "-----END A-----"].join("\n");
      const decoded = src.PemConverter.decodeWithHeaders(pem);
      expect(decoded).toEqual([{ type: "A", headers: [{ key: "Comment", value: "-----BEGIN A-----" }], rawData: toArrayBuffer(Uint8Array.of(1, 2, 3)) }]);
    });

    it("does not reuse boundary-like text in a preceding END label", () => {
      const label = "ARCHIVE -----BEGIN A";
      const pem = [block(label), data, "-----END A-----", block("B")].join("\n");
      expect(src.PemConverter.decodeWithHeaders(pem).map((entry) => entry.type)).toEqual([label, "B"]);
    });

    it("round-trips a large valid PEM payload", () => {
      const bytes = new Uint8Array(6 * 1024 * 1024).fill(0xa5);
      const pem = src.PemConverter.encode(bytes, "DATA");
      expect(src.PemConverter.isPem(pem)).toBe(true);
      const decoded = new Uint8Array(src.PemConverter.decodeFirst(pem));
      expect(decoded.byteLength).toBe(bytes.byteLength);
      expect(decoded.every((value) => value === 0xa5)).toBe(true);
    });

    it("reads a large bundle in source order", () => {
      const labels = Array.from({ length: 1000 }, (_, i) => `DATA ${i}`);
      const pem = labels.map((label) => block(label)).join("\r\n");
      expect(src.PemConverter.isPem(pem)).toBe(true);
      expect(src.PemConverter.decodeWithHeaders(pem).map((entry) => entry.type)).toEqual(labels);
    });
  });

  describe("encode", () => {
    const tests: {
      name: string;
      args: { a: BufferSource | BufferSource[] | src.PemStructEncodeParams[]; b?: string };
      want: string | Error;
    }[] = [
      {
        name: "PEM without headers from PemStruct",
        args: {
          a: [
            {
              type: "SOME",
              rawData,
            },
          ],
        },
        want: ["-----BEGIN SOME-----", base64_splitted, "-----END SOME-----"].join("\n"),
      },
      {
        name: "PEM with headers from PemStruct",
        args: {
          a: [
            {
              type: "SOME",
              headers: [
                {
                  key: "Key1",
                  value: "Value1",
                },
                {
                  key: "Key2",
                  value: "Value2",
                },
                {
                  key: "Key1",
                  value: "Value3",
                }, // repeated key
              ],
              rawData,
            },
          ],
        },
        want: ["-----BEGIN SOME-----", "Key1: Value1", "Key2: Value2", "Key1: Value3", "", base64_splitted, "-----END SOME-----"].join("\n"),
      },
      {
        name: "multiple PEM blocks",
        args: {
          a: [
            {
              type: "SOME1",
              rawData,
            },
            {
              type: "SOME2",
              headers: [
                {
                  key: "Key1",
                  value: "Value1",
                },
              ],
              rawData,
            },
          ],
        },
        want: ["-----BEGIN SOME1-----", base64_splitted, "-----END SOME1-----", "-----BEGIN SOME2-----", "Key1: Value1", "", base64_splitted, "-----END SOME2-----"].join("\n"),
      },
      {
        name: "PEM from BufferSource",
        args: {
          a: rawData,
          b: "SOME",
        },
        want: ["-----BEGIN SOME-----", base64_splitted, "-----END SOME-----"].join("\n"),
      },
      {
        name: "PEM from BufferSource[]",
        args: {
          a: [rawData, rawData],
          b: "SOME",
        },
        want: ["-----BEGIN SOME-----", base64_splitted, "-----END SOME-----", "-----BEGIN SOME-----", base64_splitted, "-----END SOME-----"].join("\n"),
      },
    ];

    tests.forEach((t) => {
      it(t.name, () => {
        if (t.want instanceof Error) {
          expect(() => {
            src.PemConverter.encode.call<unknown, any[], unknown>(src.PemConverter, t.args.a, t.args.b);
          }).toThrow(t.want);
        } else {
          const pem = src.PemConverter.encode.call<unknown, any[], unknown>(src.PemConverter, t.args.a, t.args.b);
          expect(pem).toBe(t.want);
        }
      });
    });
  });

  describe("isPem", () => {
    const tests: {
      name: string;
      data: any;
      want: boolean;
    }[] = [
      {
        name: "valid PEM with Unix line endings",
        data: ["-----BEGIN SOME-----", base64_splitted, "-----END SOME-----"].join("\n"),
        want: true,
      },
      {
        name: "valid PEM with DOS line endings",
        data: ["-----BEGIN SOME-----", base64_splitted.replace(/\n/g, "\r\n"), "-----END SOME-----"].join("\r\n"),
        want: true,
      },
      {
        name: "invalid PEM - not a string",
        data: 123,
        want: false,
      },
      {
        name: "invalid PEM - wrong format",
        data: "This is not a PEM",
        want: false,
      },
      {
        name: "empty string",
        data: "",
        want: false,
      },
    ];

    tests.forEach((t) => {
      it(t.name, () => {
        const result = src.PemConverter.isPem(t.data);
        expect(result).toBe(t.want);
      });
    });
  });
});
