import { describe, it, expect, beforeAll, vi } from "vitest";
import { base64, base64url, hex } from "@peculiar/utils";
import * as asn1Schema from "@peculiar/asn1-schema";
import * as asn1CMS from "@peculiar/asn1-cms";
import * as x509 from "./index";

describe("crypto", () => {
  const crypto = x509.cryptoProvider.get();

  describe("X509Certificates", () => {
    const certs: x509.X509Certificates = new x509.X509Certificates();

    beforeAll(async () => {
      const alg: EcKeyGenParams & EcdsaParams = {
        name: "ECDSA",
        namedCurve: "P-256",
        hash: "SHA-256",
      };
      const keys = await crypto.subtle.generateKey(alg, false, ["sign", "verify"]);
      expect(keys.publicKey).toBeTruthy();
      expect(keys.privateKey).toBeTruthy();
      certs.push(
        await x509.X509CertificateGenerator.createSelfSigned({
          name: "CN=Test #1",
          notBefore: new Date("2020/01/01"),
          notAfter: new Date("2020/02/01"),
          keys,
          serialNumber: "01",
          signingAlgorithm: alg,
        }),
      );
      certs.push(
        await x509.X509CertificateGenerator.createSelfSigned({
          name: "CN=Test #2",
          notBefore: new Date("2020/01/01"),
          notAfter: new Date("2020/02/01"),
          keys,
          serialNumber: "02",
          signingAlgorithm: alg,
        }),
      );
    });

    it("retains a single certificate passed to the collection constructor", () => {
      const certificate = certs[0];
      const collection = new x509.X509Certificates(certificate);

      expect(collection).toHaveLength(1);
      expect(collection[0]).toBe(certificate);
    });

    it("retains a single certificate from another package copy", async () => {
      // The static import keeps the first module instance. Reload the package for a distinct certificate constructor.
      vi.resetModules();
      const otherCopy = await import("./index");
      expect(otherCopy.X509Certificate).not.toBe(x509.X509Certificate);
      const certificate = new otherCopy.X509Certificate(certs[0].rawData);

      const collection = new x509.X509Certificates(certificate);

      expect(collection).toHaveLength(1);
      expect(collection[0]).toBe(certificate);
      expect(new x509.X509Certificates(collection.export("raw"))[0].equal(certs[0])).toBe(true);
    });

    describe("import/export", () => {
      it("raw", async () => {
        const raw = await certs.export("raw");
        expect(raw instanceof ArrayBuffer).toBe(true);

        // check CMS structure
        const contentInfo = asn1Schema.AsnConvert.parse(raw, asn1CMS.ContentInfo);
        expect(contentInfo.contentType).toBe(asn1CMS.id_signedData);
        const signedData = asn1Schema.AsnConvert.parse(contentInfo.content, asn1CMS.SignedData);
        expect(signedData.version).toBe(1);
        expect(signedData.encapContentInfo.eContentType).toBe(asn1CMS.id_data);
        expect(signedData.encapContentInfo.eContent).toBeTruthy();
        if (signedData.encapContentInfo.eContent) {
          expect(signedData.encapContentInfo.eContent.single).toBeTruthy();
        }
        expect(signedData.certificates).toBeTruthy();
        if (signedData.certificates) {
          expect(signedData.certificates.length).toBe(2);
        }

        const certs2 = new x509.X509Certificates(raw);

        expect(certs2.length).toBe(2);
        expect(certs2[0].subject).toBe("CN=Test #1");
        expect(certs2[1].subject).toBe("CN=Test #2");
      });
      it("hex", async () => {
        const hexText = await certs.export("hex");
        expect(hex.is(hexText)).toBe(true);
        const certs2 = new x509.X509Certificates(hexText);

        expect(certs2.length).toBe(2);
        expect(certs2[0].subject).toBe("CN=Test #1");
        expect(certs2[1].subject).toBe("CN=Test #2");
      });
      it("pem", async () => {
        const pem = await certs.export("pem");
        expect(x509.PemConverter.isPem(pem)).toBe(true);
        const certs2 = new x509.X509Certificates(pem);

        expect(certs2.length).toBe(2);
        expect(certs2[0].subject).toBe("CN=Test #1");
        expect(certs2[1].subject).toBe("CN=Test #2");
      });
      it("base64", async () => {
        const base64Text = await certs.export("base64");
        expect(base64.is(base64Text)).toBe(true);
        const certs2 = new x509.X509Certificates(base64Text);

        expect(certs2.length).toBe(2);
        expect(certs2[0].subject).toBe("CN=Test #1");
        expect(certs2[1].subject).toBe("CN=Test #2");
      });
      it("base64url", async () => {
        const base64urlText = await certs.export("base64url");
        expect(base64url.is(base64urlText)).toBe(true);
        const certs2 = new x509.X509Certificates(base64urlText);

        expect(certs2.length).toBe(2);
        expect(certs2[0].subject).toBe("CN=Test #1");
        expect(certs2[1].subject).toBe("CN=Test #2");
      });
    });
  });
});
