import { describe, it, expect, beforeAll, vi } from "vitest";
import { AsnConvert } from "@peculiar/asn1-schema";
import * as asn1X509 from "@peculiar/asn1-x509";
import { hex } from "@peculiar/utils";
import type { CertificateIdentifier, JsonGeneralNames } from "../index";
import { AuthorityInfoAccessExtension, AuthorityKeyIdentifierExtension, CRLDistributionPointsExtension, GeneralName, IssuerAlternativeNameExtension, cryptoProvider } from "../index";
import { PublicKey } from "../public_key";
import { selfProducedParseOptions } from "../utils";

describe("Extensions", () => {
  describe("CRLDistributionPointsExtension", () => {
    describe("create", () => {
      it("should create an instance from an array of URLs", () => {
        const urls = ["http://example.com"];
        const ext = new CRLDistributionPointsExtension(urls);
        expect(ext.toString("text")).toBe(["CRL Distribution Points:", "  Distribution Point:", "    URL: http://example.com"].join("\n"));
        expect(ext.toString("hex")).toBe("30230603551d1f041c301a3018a016a0148612687474703a2f2f6578616d706c652e636f6d");
      });
    });

    describe("toTextObject", () => {
      it("should print the CRL issuer names", () => {
        const crlIssuer = AsnConvert.parse(new GeneralName("dn", "CN=CRL Issuer").rawData, asn1X509.GeneralName);
        const ext = new CRLDistributionPointsExtension([
          new asn1X509.DistributionPoint({
            distributionPoint: new asn1X509.DistributionPointName({
              fullName: [new asn1X509.GeneralName({ uniformResourceIdentifier: "http://example.com/crl" })],
            }),
            cRLIssuer: [crlIssuer],
          }),
        ]);
        expect(ext.toString("text")).toBe(["CRL Distribution Points:", "  Distribution Point:", "    URL: http://example.com/crl", "    CRL Issuer: DN: CN=CRL Issuer"].join("\n"));
      });

      it.each([{ label: "default" }, { label: "explicit", options: { berOptions: { maxDepth: 64 } } }, { label: "self-produced", options: selfProducedParseOptions }])(
        "should preserve the $label parse options when formatting names",
        ({ label, options }) => {
          const name = AsnConvert.parse(new GeneralName("upn", "alice@example.com").rawData, asn1X509.GeneralName);
          const created = new CRLDistributionPointsExtension([
            new asn1X509.DistributionPoint({
              distributionPoint: new asn1X509.DistributionPointName({ fullName: [name] }),
              cRLIssuer: [name],
            }),
          ]);
          const ext = label === "self-produced" ? created : new CRLDistributionPointsExtension(created.rawData, options);
          const parse = vi.spyOn(AsnConvert, "parse");
          try {
            expect(ext.toString("text")).toBe(["CRL Distribution Points:", "  Distribution Point:", "    UPN: alice@example.com", "    CRL Issuer: UPN: alice@example.com"].join("\n"));
            expect(parse).toHaveBeenCalledTimes(2);
            expect(parse).toHaveBeenNthCalledWith(1, expect.any(ArrayBuffer), asn1X509.DirectoryString, options ?? {});
            expect(parse).toHaveBeenNthCalledWith(2, expect.any(ArrayBuffer), asn1X509.DirectoryString, options ?? {});
          } finally {
            parse.mockRestore();
          }
        },
      );

      it("should print a name that GeneralName does not support as hex", () => {
        // An otherName that is neither a GUID nor a UPN
        const otherName = new asn1X509.GeneralName({
          otherName: new asn1X509.OtherName({ typeId: "1.2.3.4", value: new Uint8Array([0x0c, 0x01, 0x78]).buffer }),
        });
        const ext = new CRLDistributionPointsExtension([
          new asn1X509.DistributionPoint({
            distributionPoint: new asn1X509.DistributionPointName({
              fullName: [new asn1X509.GeneralName({ uniformResourceIdentifier: "http://example.com/crl" })],
            }),
            cRLIssuer: [otherName],
          }),
        ]);
        expect(ext.toString("text")).toBe(
          ["CRL Distribution Points:", "  Distribution Point:", "    URL: http://example.com/crl", `    CRL Issuer: ${hex.encode(AsnConvert.serialize(otherName))}`].join("\n"),
        );
      });
    });
  });

  describe("AuthorityKeyIdentifierExtension", () => {
    let crypto: Crypto;
    let spki: BufferSource;

    beforeAll(async () => {
      crypto = cryptoProvider.get();
      const alg = {
        name: "ECDSA",
        namedCurve: "P-256",
      };
      const keys = await crypto.subtle.generateKey(alg, true, ["sign", "verify"]);
      spki = await crypto.subtle.exportKey("spki", keys.publicKey);
    });

    describe("create", () => {
      it("should create an instance from a PublicKeyType", async () => {
        const publicKey = await PublicKey.create(spki);
        const ext = await AuthorityKeyIdentifierExtension.create(publicKey);
        expect(ext instanceof AuthorityKeyIdentifierExtension).toBeTruthy();
      });

      it("should create an instance from a CertificateIdentifier", async () => {
        const certId: CertificateIdentifier = {
          name: [],
          serialNumber: "1234567890abcdef",
        };
        const ext = await AuthorityKeyIdentifierExtension.create(certId);
        expect(ext instanceof AuthorityKeyIdentifierExtension).toBeTruthy();
        expect(ext.certId).toEqual(certId);
      });
    });
  });

  describe("AuthorityInfoAccessExtension", () => {
    const raw = Buffer.from(
      "30818706082B06010505070101047B3079302406082B060105050730018618687474703A2F2F6F6373702E64696769636572742E636F6D305106082B060105050730028645687474703A2F2F636163657274732E64696769636572742E636F6D2F47656F5472757374476C6F62616C544C5352534134303936534841323536323032324341312E637274",
      "hex",
    );
    it("should parse", () => {
      const ext = new AuthorityInfoAccessExtension(raw);
      expect(ext.toString("text")).toBe(
        ["Authority Info Access:", "  OCSP: http://ocsp.digicert.com", "  CA Issuers: http://cacerts.digicert.com/GeoTrustGlobalTLSRSA4096SHA2562022CA1.crt"].join("\n"),
      );
    });

    it("should create", () => {
      const ext = new AuthorityInfoAccessExtension({
        ocsp: ["http://ocsp.digicert.com"],
        caIssuers: ["http://cacerts.digicert.com/GeoTrustGlobalTLSRSA4096SHA2562022CA1.crt"],
      });
      expect(ext.toString("hex")).toBe(
        "30818706082b06010505070101047b3079302406082b060105050730018618687474703a2f2f6f6373702e64696769636572742e636f6d305106082b060105050730028645687474703a2f2f636163657274732e64696769636572742e636f6d2f47656f5472757374476c6f62616c544c5352534134303936534841323536323032324341312e637274",
      );
    });

    it("should create with multiple values and check text", () => {
      const ext = new AuthorityInfoAccessExtension({
        ocsp: ["http://ocsp.digicert.com", "http://ocsp2.digicert.com"],
        caIssuers: ["http://cacerts.digicert.com/GeoTrustGlobalTLSRSA4096SHA2562022CA1.crt", "http://cacerts2.digicert.com/GeoTrustGlobalTLSRSA4096SHA2562022CA2.crt"],
        caRepository: ["http://crls.digicert.com/GeoTrustGlobalTLSRSA4096SHA2562022CA1.crl"],
        timeStamping: ["http://tsa.digicert.com/GeoTrustGlobalTLSRSA4096SHA2562022CA1"],
      });
      expect(ext.toString("text")).toBe(
        [
          "Authority Info Access:",
          "  OCSP:",
          "    URL 1: http://ocsp.digicert.com",
          "    URL 2: http://ocsp2.digicert.com",
          "  CA Issuers:",
          "    URL 1: http://cacerts.digicert.com/GeoTrustGlobalTLSRSA4096SHA2562022CA1.crt",
          "    URL 2: http://cacerts2.digicert.com/GeoTrustGlobalTLSRSA4096SHA2562022CA2.crt",
          "  Time Stamping: http://tsa.digicert.com/GeoTrustGlobalTLSRSA4096SHA2562022CA1",
          "  CA Repository: http://crls.digicert.com/GeoTrustGlobalTLSRSA4096SHA2562022CA1.crl",
        ].join("\n"),
      );
    });
  });

  describe("IssuerAlternativeNameExtension", () => {
    it("should create an instance from an array of names", () => {
      const names: JsonGeneralNames = [
        {
          type: "dns",
          value: "issuer.example.com",
        },
        {
          type: "email",
          value: "issuer@example.com",
        },
        {
          type: "ip",
          value: "192.168.1.1",
        },
      ];
      const ext = new IssuerAlternativeNameExtension(names);
      expect(ext.names.items.length).toBe(3);
      expect(ext.toString("text")).toContain("issuer.example.com");
      expect(ext.toString("text")).toContain("issuer@example.com");
      expect(ext.toString("text")).toContain("192.168.1.1");
    });

    it("should encode and decode DER correctly", () => {
      const names: JsonGeneralNames = [
        {
          type: "dns",
          value: "issuer.example.com",
        },
        {
          type: "email",
          value: "issuer@example.com",
        },
      ];
      const ext = new IssuerAlternativeNameExtension(names);
      const der = ext.rawData;
      const parsed = new IssuerAlternativeNameExtension(der);
      expect(parsed.names.items.length).toBe(2);
      expect(parsed.toString("text")).toContain("issuer.example.com");
      expect(parsed.toString("text")).toContain("issuer@example.com");
    });

    it("should output correct hex", () => {
      const names: JsonGeneralNames = [
        {
          type: "dns",
          value: "issuer.example.com",
        },
      ];
      const ext = new IssuerAlternativeNameExtension(names);
      expect(ext.toString("hex")).toMatch(/^[0-9a-f]+$/i);
    });
  });
});
