import { describe, it, expect, beforeAll } from "vitest";
import * as x509 from "./index";

const crypto = x509.cryptoProvider.get();

const alg = {
  name: "ECDSA",
  hash: "SHA-256",
  namedCurve: "P-256",
};

const theTestX509CertificateGeneratorVector = [
  {
    certContents: {
      serialNumber: "01",
      name: "CN=Test, O=Дом",
      subject: "CN=Test, O=Дом",
      issuer: "CN=Test, O=Дом",
      notBefore: new Date(Date.UTC(2020, 0, 1, 8, 0, 0)), // UTCTime 2020-01-01 08:00:00 UTC
      notAfter: new Date(Date.UTC(2040, 0, 2, 8, 0, 0)), // UTCTime 2040-01-02 08:00:00 UTC
      signingAlgorithm: alg,
      extensions: [
        new x509.BasicConstraintsExtension(true, 2, true),
        new x509.ExtendedKeyUsageExtension(["1.2.3.4.5.6.7", "2.3.4.5.6.7.8"], true),
        new x509.KeyUsagesExtension(x509.KeyUsageFlags.keyCertSign | x509.KeyUsageFlags.cRLSign, true),
        new x509.CertificatePolicyExtension(["1.2.3.4.5", "1.2.3.4.5.6", "1.2.3.4.5.6.7"]),
      ],
    },

    testDate: new Date(Date.UTC(2040, 0, 1, 8, 0, 1)), // UTCTime 2040-01-01 08:00:01 UTC
    testAfter: new Date(Date.UTC(2040, 0, 2, 8, 0, 1)), // UTCTime 2040-01-02 08:00:01 UTC
    testBefore: new Date(Date.UTC(2020, 0, 1, 0, 0, 1)), // UTCTime 2020-01-01 00:00:01 UTC

    certPem: `-----BEGIN CERTIFICATE-----
MIIBmjCCAT+gAwIBAgIBATAKBggqhkjOPQQDAjAgMQ0wCwYDVQQDEwRUZXN0MQ8w
DQYDVQQKDAbQlNC+0LwwHhcNMjAwMTAxMDgwMDAwWhcNNDAwMTAyMDgwMDAwWjAg
MQ0wCwYDVQQDEwRUZXN0MQ8wDQYDVQQKDAbQlNC+0LwwWTATBgcqhkjOPQIBBggq
hkjOPQMBBwNCAAQYR3iB8GEm6pKJ9OJZRg7BJz6gePT+GGxwZZgLJEPEo3G1U318
Y/37xzjsmd+xR+Kuz46UBvXkua7LQq3pTacBo2owaDASBgNVHRMBAf8ECDAGAQH/
AgECMBwGA1UdJQEB/wQSMBAGBioDBAUGBwYGUwQFBgcIMA4GA1UdDwEB/wQEAwIB
BjAkBgNVHSAEHTAbMAYGBCoDBAUwBwYFKgMEBQYwCAYGKgMEBQYHMAoGCCqGSM49
BAMCA0kAMEYCIQDskjb7BN3ppaQKIZdJJ5617PoFFfluQ3NuGPj6ljK7vAIhAKRc
4iVJsJUDSiCw1upeannIYgmJcKWmLBKjGmOyLa+O
-----END CERTIFICATE-----`,
    certDer:
      "3082019a3082013fa003020102020101300a06082a8648ce3d0403023020310d300b0603550403130454657374310f300d060355040a0c06d094d0bed0bc301e170d3230303130313038303030305a170d3430303130323038303030305a3020310d300b0603550403130454657374310f300d060355040a0c06d094d0bed0bc3059301306072a8648ce3d020106082a8648ce3d0301070342000418477881f06126ea9289f4e259460ec1273ea078f4fe186c7065980b2443c4a371b5537d7c63fdfbc738ec99dfb147e2aecf8e9406f5e4b9aecb42ade94da701a36a306830120603551d130101ff040830060101ff020102301c0603551d250101ff0412301006062a03040506070606530405060708300e0603551d0f0101ff04040302010630240603551d20041d301b300606042a030405300706052a03040506300806062a0304050607300a06082a8648ce3d0403020349003046022100ec9236fb04dde9a5a40a219749279eb5ecfa0515f96e43736e18f8fa9632bbbc022100a45ce22549b095034a20b0d6ea5e6a79c862098970a5a62c12a31a63b22daf8e",
    privateKey:
      "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b02010104201823f412a803f2cfbae8574e00fb8993b17683057e099e6b9fd0e2d7da40c97ca1440342000418477881f06126ea9289f4e259460ec1273ea078f4fe186c7065980b2443c4a371b5537d7c63fdfbc738ec99dfb147e2aecf8e9406f5e4b9aecb42ade94da701",
    publicKey: "3059301306072a8648ce3d020106082a8648ce3d0301070342000418477881f06126ea9289f4e259460ec1273ea078f4fe186c7065980b2443c4a371b5537d7c63fdfbc738ec99dfb147e2aecf8e9406f5e4b9aecb42ade94da701",
    signatureDer: "3046022100ec9236fb04dde9a5a40a219749279eb5ecfa0515f96e43736e18f8fa9632bbbc022100a45ce22549b095034a20b0d6ea5e6a79c862098970a5a62c12a31a63b22daf8e",
    signature: "ec9236fb04dde9a5a40a219749279eb5ecfa0515f96e43736e18f8fa9632bbbca45ce22549b095034a20b0d6ea5e6a79c862098970a5a62c12a31a63b22daf8e",
  },
  {
    certContents: {
      serialNumber: "01",
      name: [{ CN: [{ universalString: "Test" }] }, { O: [{ utf8String: "Дом" }] }, { L: [{ ia5String: "EU" }] }, { C: [{ printableString: "UK" }] }, { ST: [{ bmpString: "England" }] }],
      subject: [{ CN: [{ universalString: "Test" }] }, { O: [{ utf8String: "Дом" }] }, { L: [{ ia5String: "EU" }] }, { C: [{ printableString: "UK" }] }, { ST: [{ bmpString: "England" }] }],
      issuer: [{ CN: [{ universalString: "Test" }] }, { O: [{ utf8String: "Дом" }] }, { L: [{ ia5String: "EU" }] }, { C: [{ printableString: "UK" }] }, { ST: [{ bmpString: "England" }] }],
      notBefore: new Date(Date.UTC(2020, 0, 1, 0, 0, 0)), // UTCTime 2020-01-01 00:00:00 UTC
      notAfter: new Date(Date.UTC(2039, 11, 31, 23, 59, 59)), // UTCTime 2039-12-31 23:59:59 UTC
      signingAlgorithm: alg,
    },

    testDate: new Date(Date.UTC(2020, 0, 1, 0, 0, 1)), // UTCTime 2020-01-01 00:00:01 UTC
    testAfter: new Date(Date.UTC(2040, 0, 1, 0, 0, 0)), // UTCTime 2040-01-01 00:00:00 UTC
    testBefore: new Date(Date.UTC(219, 0, 1, 0, 0, 0)), // UTCTime 2019-01-01 00:00:00 UTC

    certPem: `-----BEGIN CERTIFICATE-----
MIIBsDCCAVWgAwIBAgIBATAKBggqhkjOPQQDAjBfMRkwFwYDVQQDHBAAAABUAAAA
ZQAAAHMAAAB0MQ8wDQYDVQQKDAbQlNC+0LwxCzAJBgNVBAcWAkVVMQswCQYDVQQG
EwJVSzEXMBUGA1UECB4OAEUAbgBnAGwAYQBuAGQwHhcNMjAwMTAxMDAwMDAwWhcN
MzkxMjMxMjM1OTU5WjBfMRkwFwYDVQQDHBAAAABUAAAAZQAAAHMAAAB0MQ8wDQYD
VQQKDAbQlNC+0LwxCzAJBgNVBAcWAkVVMQswCQYDVQQGEwJVSzEXMBUGA1UECB4O
AEUAbgBnAGwAYQBuAGQwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATTQ7lhblKy
W57HwCVLzQOTDxHdf8ZN1QTOk251sg6qUlHPN0Yhr5ukrrhzZ9AdYPBGHnJXUsAf
VvBLnvOwW7+PowIwADAKBggqhkjOPQQDAgNJADBGAiEAlsqFQK35bWk9uqPNu4kS
Bfp5lfmhMuxCDqYsA6LdNHMCIQCni/xiuUKJUszyDs5CU8HSd7E8XtvCH5bSVZPh
dbm0dg==
-----END CERTIFICATE-----`,
    certDer:
      "308201b030820155a003020102020101300a06082a8648ce3d040302305f3119301706035504031c1000000054000000650000007300000074310f300d060355040a0c06d094d0bed0bc310b3009060355040716024555310b300906035504061302554b3117301506035504081e0e0045006e0067006c0061006e0064301e170d3230303130313030303030305a170d3339313233313233353935395a305f3119301706035504031c1000000054000000650000007300000074310f300d060355040a0c06d094d0bed0bc310b3009060355040716024555310b300906035504061302554b3117301506035504081e0e0045006e0067006c0061006e00643059301306072a8648ce3d020106082a8648ce3d03010703420004d343b9616e52b25b9ec7c0254bcd03930f11dd7fc64dd504ce936e75b20eaa5251cf374621af9ba4aeb87367d01d60f0461e725752c01f56f04b9ef3b05bbf8fa3023000300a06082a8648ce3d040302034900304602210096ca8540adf96d693dbaa3cdbb891205fa7995f9a132ec420ea62c03a2dd3473022100a78bfc62b9428952ccf20ece4253c1d277b13c5edbc21f96d25593e175b9b476",
    privateKey:
      "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b0201010420706a3781c771ef2d067b655335e2eac8aeee1b268800d0e9769c7adeea56b2d1a14403420004d343b9616e52b25b9ec7c0254bcd03930f11dd7fc64dd504ce936e75b20eaa5251cf374621af9ba4aeb87367d01d60f0461e725752c01f56f04b9ef3b05bbf8f",
    publicKey: "3059301306072a8648ce3d020106082a8648ce3d03010703420004d343b9616e52b25b9ec7c0254bcd03930f11dd7fc64dd504ce936e75b20eaa5251cf374621af9ba4aeb87367d01d60f0461e725752c01f56f04b9ef3b05bbf8f",
    signatureDer: "304602210096ca8540adf96d693dbaa3cdbb891205fa7995f9a132ec420ea62c03a2dd3473022100a78bfc62b9428952ccf20ece4253c1d277b13c5edbc21f96d25593e175b9b476",
    signature: "96ca8540adf96d693dbaa3cdbb891205fa7995f9a132ec420ea62c03a2dd3473a78bfc62b9428952ccf20ece4253c1d277b13c5edbc21f96d25593e175b9b476",
  },
];

let testCertSelfSignCounter = 1;
function testCertSelfSign(testEntry: any) {
  it(`Test X509CertificateGenerator.create self-signed #${testCertSelfSignCounter++}`, async () => {
    const keys = await crypto.subtle.generateKey(alg, true, ["sign", "verify"]);
    expect(keys.publicKey).toBeTruthy();
    expect(keys.privateKey).toBeTruthy();
    const cert = await x509.X509CertificateGenerator.createSelfSigned({
      keys: keys,

      ...testEntry.certContents,
    });
    const ok = await cert.verify({ date: testEntry.testDate });
    expect(ok).toBe(true);
  });
}

let testCertPreSignedCounter = 1;
function testCertPreSigned(testEntry: any) {
  it(`Test X509CertificateGenerator.create pre-signed #${testCertPreSignedCounter++}`, async () => {
    const signature = Buffer.from(testEntry.signature, "hex");
    const extractable = true;
    const publicKeyRaw = Buffer.from(testEntry.publicKey, "hex");
    const publicKey = await crypto.subtle.importKey("spki", publicKeyRaw, alg, extractable, ["verify"]);
    expect(publicKey).toBeTruthy();

    const cert = await x509.X509CertificateGenerator.create({
      publicKey: publicKey,
      signature: signature,

      ...testEntry.certContents,
    });

    expect(cert.toString("hex")).toBe(testEntry.certDer);
    expect(cert.toString("pem")).toBe(testEntry.certPem);

    const ok = await cert.verify({ date: testEntry.testDate });
    expect(ok).toBe(true);

    const validAfter = await cert.verify({ date: testEntry.testAfter });
    expect(validAfter).toBe(false);

    const validBefore = await cert.verify({ date: testEntry.testBefore });
    expect(validBefore).toBe(false);
  });
}

describe("X509CertificateGenerator", () => {
  theTestX509CertificateGeneratorVector.forEach((testEntry) => {
    testCertSelfSign(testEntry);
    testCertPreSigned(testEntry);
  });

  describe("create", () => {
    let keys: CryptoKeyPair;

    beforeAll(async () => {
      keys = await crypto.subtle.generateKey(alg, true, ["sign", "verify"]);
    });

    it("should handle PublicKey instance", async () => {
      const spki = await crypto.subtle.exportKey("spki", keys.publicKey);
      const publicKey = new x509.PublicKey(spki);
      const cert = await x509.X509CertificateGenerator.create({
        publicKey,
        signingKey: keys.privateKey,
      });
      expect(cert).toBeTruthy();
    });

    it("should handle object with publicKey property", async () => {
      const certWithPublicKey = await x509.X509CertificateGenerator.create({
        publicKey: keys.publicKey,
        signingKey: keys.privateKey,
      });
      const cert = await x509.X509CertificateGenerator.create({
        publicKey: certWithPublicKey,
        signingKey: keys.privateKey,
      });
      expect(cert).toBeTruthy();
    });

    it("should handle BufferSource publicKey", async () => {
      const spki = await crypto.subtle.exportKey("spki", keys.publicKey);
      const cert = await x509.X509CertificateGenerator.create({
        publicKey: spki,
        signingKey: keys.privateKey,
      });
      expect(cert).toBeTruthy();
    });
  });

  describe("createSelfSigned", () => {
    it("should throw an error if privateKey is empty", async () => {
      await expect(
        x509.X509CertificateGenerator.createSelfSigned({
          keys: {
            privateKey: null,
            publicKey: {},
          } as any,
          // other parameters...
        }),
      ).rejects.toThrow("Bad field 'keys' in 'params' argument. 'privateKey' is empty");
    });

    it("should throw an error if publicKey is empty", async () => {
      await expect(
        x509.X509CertificateGenerator.createSelfSigned({
          keys: {
            privateKey: {},
            publicKey: null,
          } as any,
          // other parameters...
        }),
      ).rejects.toThrow("Bad field 'keys' in 'params' argument. 'publicKey' is empty");
    });

    it("should create RSA-PSS self-signed certificate", async () => {
      const keys = await crypto.subtle.generateKey(
        {
          name: "RSA-PSS",
          hash: "SHA-256",
          modulusLength: 2048,
          publicExponent: new Uint8Array([1, 0, 1]),
          saltLength: 32,
        } as RsaHashedKeyGenParams,
        true,
        ["sign", "verify"],
      );
      const cert = await x509.X509CertificateGenerator.createSelfSigned({
        keys,
        name: "CN=Test, O=Дом",
        signingAlgorithm: {
          name: "RSA-PSS",
          saltLength: 32,
        } as Algorithm,
      });
      expect(cert).toBeTruthy();

      const ok = await cert.verify();
      expect(ok).toBe(true);
    });
  });

  // https://github.com/PeculiarVentures/x509/issues/122
  it("encodes validity dates in whole seconds", async () => {
    const keys = await crypto.subtle.generateKey(alg, true, ["sign", "verify"]);
    const cert = await x509.X509CertificateGenerator.createSelfSigned({
      serialNumber: "01",
      name: "CN=Whole seconds",
      notBefore: new Date("2026-01-01T00:00:00.789Z"),
      // From 2050 on the date is a GeneralizedTime, which RFC 5280 forbids to carry fractional seconds
      notAfter: new Date("2051-06-01T10:20:30.456Z"),
      keys,
    });

    const der = new TextDecoder("latin1").decode(cert.rawData);
    expect(der).toContain("260101000000Z");
    expect(der).toContain("20510601102030Z");
    expect(der).not.toMatch(/\d{14}\.\d+Z/);
    expect(new x509.X509Certificate(cert.rawData).notAfter.toISOString()).toBe("2051-06-01T10:20:30.000Z");
  });

  describe("serial number normalization", () => {
    it("should remove leading zeros from serial number", async () => {
      // Serial: 00 00 01 (should become 01)
      const keys = await crypto.subtle.generateKey(alg, true, ["sign", "verify"]);
      const cert = await x509.X509CertificateGenerator.createSelfSigned({
        serialNumber: "000001",
        name: "CN=ZeroTest",
        keys,
      });
      expect(cert.serialNumber.toLowerCase()).toBe("01");
    });

    it("should generate random serial if all zeros provided", async () => {
      const keys = await crypto.subtle.generateKey(alg, true, ["sign", "verify"]);
      const cert = await x509.X509CertificateGenerator.createSelfSigned({
        serialNumber: "000000",
        name: "CN=ZeroTest2",
        keys,
      });
      // Серийный номер не должен быть "00"
      expect(cert.serialNumber).not.toBe("00");
      expect(cert.serialNumber).not.toBe("000000");
    });
  });
});

describe("crypto", () => {
  const crypto = x509.cryptoProvider.get();

  describe("X509 certificate generator", () => {
    it("generate certificate with generalized time", async () => {
      const alg: RsaHashedKeyGenParams = {
        name: "RSASSA-PKCS1-v1_5",
        hash: "SHA-256",
        publicExponent: new Uint8Array([1, 0, 1]),
        modulusLength: 2048,
      };
      const keys = await crypto.subtle.generateKey(alg, false, ["sign", "verify"]);
      expect(keys.publicKey).toBeTruthy();
      expect(keys.privateKey).toBeTruthy();
      const cert = await x509.X509CertificateGenerator.createSelfSigned({
        serialNumber: "01",
        name: "CN=Test, O=Дом",
        notBefore: new Date("2020-01-01"),
        notAfter: new Date("2060-01-01"),
        signingAlgorithm: alg,
        keys: keys,
        extensions: [
          new x509.BasicConstraintsExtension(true, 2, true),
          new x509.ExtendedKeyUsageExtension(["1.2.3.4.5.6.7", "2.3.4.5.6.7.8"], true),
          new x509.KeyUsagesExtension(x509.KeyUsageFlags.keyCertSign | x509.KeyUsageFlags.cRLSign, true),
          new x509.CertificatePolicyExtension(["1.2.3.4.5", "1.2.3.4.5.6", "1.2.3.4.5.6.7"]),
          await x509.SubjectKeyIdentifierExtension.create(keys.publicKey),
        ],
      });
      // console.log(cert.toString("pem"));
      const ok = await cert.verify({ date: new Date("2020/01/01 12:00") });
      expect(ok).toBe(true);
    });

    it("generate self-signed certificate", async () => {
      const alg: RsaHashedKeyGenParams = {
        name: "RSASSA-PKCS1-v1_5",
        hash: "SHA-256",
        publicExponent: new Uint8Array([1, 0, 1]),
        modulusLength: 2048,
      };
      const keys = await crypto.subtle.generateKey(alg, false, ["sign", "verify"]);
      expect(keys.publicKey).toBeTruthy();
      expect(keys.privateKey).toBeTruthy();
      const cert = await x509.X509CertificateGenerator.createSelfSigned({
        serialNumber: "01",
        name: "CN=Test, O=Дом",
        notBefore: new Date("2020/01/01"),
        notAfter: new Date("2020/01/02"),
        signingAlgorithm: alg,
        keys: keys,
        extensions: [
          new x509.BasicConstraintsExtension(true, 2, true),
          new x509.ExtendedKeyUsageExtension(["1.2.3.4.5.6.7", "2.3.4.5.6.7.8"], true),
          new x509.KeyUsagesExtension(x509.KeyUsageFlags.keyCertSign | x509.KeyUsageFlags.cRLSign, true),
          new x509.CertificatePolicyExtension(["1.2.3.4.5", "1.2.3.4.5.6", "1.2.3.4.5.6.7"]),
          await x509.SubjectKeyIdentifierExtension.create(keys.publicKey),
        ],
      });
      const ok = await cert.verify({ date: new Date("2020/01/01 12:00") });
      expect(ok).toBe(true);
    });

    it("generate self-signed certificate with EC `brainpoolP256r1` curve", async () => {
      const alg: EcKeyImportParams = {
        name: "ECDSA",
        namedCurve: "brainpoolP256r1",
      };
      const keys = await crypto.subtle.generateKey(alg, false, ["sign", "verify"]);
      expect(keys.publicKey).toBeTruthy();
      expect(keys.privateKey).toBeTruthy();
      const cert = await x509.X509CertificateGenerator.createSelfSigned({
        serialNumber: "01",
        name: "CN=Test, O=Дом",
        notBefore: new Date("2020/01/01"),
        notAfter: new Date("2020/01/02"),
        signingAlgorithm: {
          name: "ECDSA",
          hash: "SHA-256",
        },
        keys: keys,
        extensions: [
          new x509.BasicConstraintsExtension(true, 2, true),
          new x509.ExtendedKeyUsageExtension(["1.2.3.4.5.6.7", "2.3.4.5.6.7.8"], true),
          new x509.KeyUsagesExtension(x509.KeyUsageFlags.keyCertSign | x509.KeyUsageFlags.cRLSign, true),
          await x509.SubjectKeyIdentifierExtension.create(keys.publicKey),
        ],
      });
      const ok = await cert.verify({ date: new Date("2020/01/01 12:00") });
      expect(ok).toBe(true);
    });

    it.each(["brainpoolP160r1", "brainpoolP256r1", "brainpoolP384t1", "brainpoolP512r1"])("self-signed certificate with %s", async (namedCurve) => {
      const alg = { name: "ECDSA", namedCurve, hash: "SHA-256" };
      const keys = await crypto.subtle.generateKey(alg, false, ["sign", "verify"]);
      const cert = await x509.X509CertificateGenerator.createSelfSigned({
        signingAlgorithm: alg,
        keys,
      });

      expect(await cert.verify({ signatureOnly: true })).toBe(true);
    });

    it("generate ca and user certificate", async () => {
      const alg: EcdsaParams & EcKeyGenParams = {
        name: "ECDSA",
        hash: "SHA-256",
        namedCurve: "P-256",
      };
      const caKeys = await crypto.subtle.generateKey(alg, false, ["sign", "verify"]);
      expect(caKeys.publicKey).toBeTruthy();
      expect(caKeys.privateKey).toBeTruthy();
      const caCert = await x509.X509CertificateGenerator.create({
        serialNumber: "01",
        subject: "CN=Test CA",
        issuer: "CN=Test CA",
        notBefore: new Date("2020/01/01"),
        notAfter: new Date("2020/01/03"),
        signingAlgorithm: alg,
        publicKey: caKeys.publicKey,
        signingKey: caKeys.privateKey,
      });

      let ok = await caCert.verify({ date: new Date("2020/01/01 12:00") });
      expect(ok).toBe(true);

      const userKeys = (await crypto.subtle.generateKey(alg, false, ["sign", "verify"])) as CryptoKeyPair;
      expect(userKeys.publicKey).toBeTruthy();
      expect(userKeys.privateKey).toBeTruthy();
      const userCert = await x509.X509CertificateGenerator.create({
        serialNumber: "01",
        subject: "CN=Test",
        issuer: caCert.issuer,
        notBefore: new Date("2020/01/01"),
        notAfter: new Date("2020/01/02"),
        signingAlgorithm: alg,
        publicKey: userKeys.publicKey,
        signingKey: caKeys.privateKey,
        extensions: [await x509.SubjectKeyIdentifierExtension.create(userKeys.publicKey)],
      });

      ok = await userCert.verify({
        date: new Date("2020/01/01 12:00"),
        publicKey: await caCert.publicKey.export(),
      });
      expect(ok).toBe(true);
    });
  });

  it("Create X448 certificate", async () => {
    const alg: EcKeyGenParams = {
      name: "EdDSA",
      namedCurve: "Ed448",
    };
    const keys = await crypto.subtle.generateKey(alg, false, ["sign", "verify"]);
    expect(keys.publicKey).toBeTruthy();
    expect(keys.privateKey).toBeTruthy();
    const spki = await crypto.subtle.exportKey("spki", keys.publicKey);
    const publicKey = await crypto.subtle.importKey(
      "spki",
      spki,
      {
        name: "ECDH-ES",
        namedCurve: "X448",
      } as EcKeyGenParams,
      true,
      ["verify"],
    );
    const cert = await x509.X509CertificateGenerator.createSelfSigned({
      serialNumber: "01",
      name: "CN=Test",
      notBefore: new Date("2020/01/01"),
      notAfter: new Date("2024/01/02"),
      signingAlgorithm: alg,
      keys: {
        ...keys,
        publicKey,
      },
    });

    const ok = await cert.verify({ signatureOnly: true });
    expect(ok).toBe(true);
  });
});
