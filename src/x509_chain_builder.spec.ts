import { AsnConvert } from "@peculiar/asn1-schema";
import { Certificate, Extension, GeneralName, GeneralNames, id_ce_authorityKeyIdentifier, id_ce_basicConstraints, id_ce_keyUsage, id_ce_subjectKeyIdentifier, Name } from "@peculiar/asn1-x509";
import { describe, it, expect, expectTypeOf, beforeAll, afterEach, vi } from "vitest";
import * as x509 from "./index";

function corruptSignature(certificate: x509.X509Certificate) {
  const bytes = new Uint8Array(certificate.rawData.slice(0));
  // Decrease a trailing signature byte: preserve the TBS/key and make DER sort before the original.
  let index = bytes.length - 1;
  while (!bytes[index]) {
    index--;
  }
  bytes[index]--;
  return new x509.X509Certificate(bytes);
}

const ids = (path: readonly x509.X509Certificate[]) => Array.from(path, (certificate) => certificate.toString("hex"));

describe("crypto", () => {
  const crypto = x509.cryptoProvider.get();

  describe("chain", () => {
    const alg: RsaHashedKeyGenParams = {
      name: "RSASSA-PKCS1-v1_5",
      hash: "SHA-384",
      publicExponent: new Uint8Array([1, 0, 1]),
      modulusLength: 2048,
    };

    async function createCert(name: string, cert?: x509.X509Certificate, useKeyId = false) {
      const keys = await crypto.subtle.generateKey(alg, false, ["sign", "verify"]);
      expect(keys.publicKey).toBeTruthy();
      expect(keys.privateKey).toBeTruthy();

      const extensions: x509.Extension[] = [];
      const skiExt = await x509.SubjectKeyIdentifierExtension.create(keys.publicKey);
      extensions.push(skiExt);
      if (useKeyId) {
        const akiExt = await x509.AuthorityKeyIdentifierExtension.create(cert ? await cert.publicKey.export() : keys.publicKey);
        extensions.push(akiExt);
      }

      const res = await x509.X509CertificateGenerator.create({
        serialNumber: "01",
        subject: `CN=${name}`,
        issuer: cert ? cert.subject : `CN=${name}`,
        notBefore: new Date("2020/01/01"),
        notAfter: new Date("2020/01/02"),
        signingAlgorithm: alg,
        publicKey: keys.publicKey,
        signingKey: cert && cert.privateKey ? cert.privateKey : keys.privateKey,
        extensions,
      });
      res.privateKey = keys.privateKey;

      return res;
    }

    const certs = new x509.X509Certificates();

    beforeAll(async () => {
      certs.push(await createCert("Root CA")); // 0
      const root2 = await createCert("Root CA #2");
      certs.push(await createCert("Intermediate CA #1", certs[0], true)); // 1
      certs.push(await createCert("Intermediate CA #2", certs[0])); // 2
      certs.push(await createCert("Intermediate CA #1.1", certs[1], true)); // 3
      certs.push(await createCert("Intermediate CA #2.1", certs[2])); // 4
      certs.push(await createCert("Intermediate CA #1.1.1", certs[3], true)); // 5
      certs.push(await createCert("Client #1", certs[5], true)); // 6
      certs.push(await createCert("Client #2", certs[4])); // 7
      certs.push(await createCert("Odd cert", undefined, true)); // 8
      certs.push(await createCert("Intermediate CA #3", root2, true)); // 9
      certs.push(await createCert("Intermediate CA #3.1", certs[9], true)); // 10
      certs.push(await createCert("User #3.1.1", certs[10], true)); // 11
      certs.push(await createCert("Root CA #3")); // 12
      certs.push(await createCert("Intermediate CA same name")); // 13
      certs.push(await createCert("Intermediate CA same name", certs[12])); // 14
      certs.push(await createCert("Client same name", certs[14])); // 15
    });

    it("without key identifiers", async () => {
      const chain = new x509.X509ChainBuilder({ certificates: certs });
      const items = await chain.build(certs[7]);
      expect(items.length).toBe(4);
      expect(items.map((o) => o.subject).join(",")).toBe("CN=Client #2,CN=Intermediate CA #2.1,CN=Intermediate CA #2,CN=Root CA");
    });

    it("with key identifiers", async () => {
      const chain = new x509.X509ChainBuilder({ certificates: certs });
      const items = await chain.build(certs[6]);
      expect(items.length).toBe(5);
      expect(items.map((o) => o.subject).join(",")).toBe("CN=Client #1,CN=Intermediate CA #1.1.1,CN=Intermediate CA #1.1,CN=Intermediate CA #1,CN=Root CA");
    });

    it("uncompleted path", async () => {
      const chain = new x509.X509ChainBuilder({ certificates: certs });
      const items = await chain.build(certs[11]);
      expect(items.length).toBe(3);
      expect(items.map((o) => o.subject).join(",")).toBe("CN=User #3.1.1,CN=Intermediate CA #3.1,CN=Intermediate CA #3");
    });

    it("single cert", async () => {
      const chain = new x509.X509ChainBuilder({ certificates: certs });
      const items = await chain.build(certs[8]);
      expect(items.length).toBe(1);
      expect(items.map((o) => o.subject).join(", ")).toBe("CN=Odd cert");
    });

    it("self-signed cert", async () => {
      const chain = new x509.X509ChainBuilder({ certificates: certs });
      const items = await chain.build(certs[0]);
      expect(items.length).toBe(1);
      expect(items.map((o) => o.subject).join(", ")).toBe("CN=Root CA");
    });

    it("ca with the same name and serial number (without kid)", async () => {
      const chain = new x509.X509ChainBuilder({ certificates: certs });
      const items = await chain.build(certs[15]);
      expect(items.length).toBe(3);
      expect(items.map((o) => o.subject).join(",")).toBe("CN=Client same name,CN=Intermediate CA same name,CN=Root CA #3");
    });
  });
});

describe("X509ChainBuilder.buildToAnchor", () => {
  const crypto = x509.cryptoProvider.get();
  const algorithm = { name: "ECDSA", namedCurve: "P-256", hash: "SHA-256" };
  let rootKeys: CryptoKeyPair;
  let issuerKeys: CryptoKeyPair;
  let leafKeys: CryptoKeyPair;
  let otherKeys: CryptoKeyPair;
  let root: x509.X509Certificate;
  let otherRoot: x509.X509Certificate;
  let issuer: x509.X509Certificate;
  let leaf: x509.X509Certificate;
  let damagedIssuer: x509.X509Certificate;
  let serial = 0;

  function anchorProtocol(anchor = root) {
    return {
      rawData: anchor.rawData,
      subject: anchor.subject,
      issuer: anchor.issuer,
      publicKey: anchor.publicKey,
      signatureAlgorithm: anchor.signatureAlgorithm,
      getExtension: anchor.getExtension.bind(anchor),
      verify: anchor.verify.bind(anchor),
      toString: anchor.toString.bind(anchor),
    };
  }

  async function issue(subject: string, keys: CryptoKeyPair, parent?: { subject: string; keys: CryptoKeyPair }, extensions: x509.Extension[] = []) {
    return x509.X509CertificateGenerator.create(
      {
        serialNumber: (++serial).toString(16).padStart(4, "0"),
        subject: `CN=${subject}`,
        issuer: parent ? `CN=${parent.subject}` : `CN=${subject}`,
        publicKey: keys.publicKey,
        signingKey: parent?.keys.privateKey || keys.privateKey,
        signingAlgorithm: algorithm,
        // Expired certificates deliberately demonstrate signature-only chain construction.
        notBefore: new Date("2020-01-01T00:00:00Z"),
        notAfter: new Date("2021-01-01T00:00:00Z"),
        extensions,
      },
      crypto,
    );
  }

  async function issueNamed(subject: x509.JsonNameParams, keys: CryptoKeyPair, issuerName: x509.JsonNameParams, signer: CryptoKeyPair) {
    return x509.X509CertificateGenerator.create(
      { subject: new x509.Name(subject), issuer: new x509.Name(issuerName), publicKey: keys.publicKey, signingKey: signer.privateKey, signingAlgorithm: algorithm },
      crypto,
    );
  }

  beforeAll(async () => {
    [rootKeys, issuerKeys, leafKeys, otherKeys] = await Promise.all(Array.from({ length: 4 }, () => crypto.subtle.generateKey(algorithm, false, ["sign", "verify"])));
    root = await issue("Root", rootKeys, undefined, [new x509.SubjectKeyIdentifierExtension("aa")]);
    otherRoot = await issue("Other Root", otherKeys);
    issuer = await issue("Issuer", issuerKeys, { subject: "Root", keys: rootKeys }, [new x509.SubjectKeyIdentifierExtension("01")]);
    leaf = await issue("Leaf", leafKeys, { subject: "Issuer", keys: issuerKeys }, [new x509.AuthorityKeyIdentifierExtension("01")]);
    damagedIssuer = corruptSignature(issuer);
  });

  afterEach(() => vi.restoreAllMocks());

  it("requires a limit only for LIMIT_EXCEEDED error parameters", () => {
    expectTypeOf<{ code: "NO_PATH" }>().toExtend<x509.X509ChainBuildErrorParams>();
    expectTypeOf<{ code: "LIMIT_EXCEEDED"; limit: "maxDepth" }>().toExtend<x509.X509ChainBuildErrorParams>();
    expectTypeOf<{ code: "LIMIT_EXCEEDED" }>().not.toExtend<x509.X509ChainBuildErrorParams>();
    expectTypeOf<{ code: "NO_PATH"; limit: "maxDepth" }>().not.toExtend<x509.X509ChainBuildErrorParams>();
  });

  it("constructs errors with named parameters and optional diagnostics", () => {
    const noPath = new x509.X509ChainBuildError({ code: "NO_PATH" });
    expect(noPath).toBeInstanceOf(Error);
    expect(noPath).toMatchObject({ name: "X509ChainBuildError", code: "NO_PATH", limit: undefined, rejections: [], rejectionsTruncated: false });

    const rejections: x509.X509ChainRejection[] = [{ certificate: leaf, candidate: issuer, reason: "DEPTH" }];
    const limited = new x509.X509ChainBuildError({ code: "LIMIT_EXCEEDED", limit: "maxDepth", rejections, rejectionsTruncated: true });
    rejections.length = 0;
    expect(limited).toMatchObject({ code: "LIMIT_EXCEEDED", limit: "maxDepth", rejectionsTruncated: true });
    expect(limited.message).toBe("Cannot build a certificate chain to a trusted anchor. Limit exceeded: maxDepth.");
    expect(limited.rejections).toEqual([{ certificate: leaf, candidate: issuer, reason: "DEPTH" }]);
    expect(Object.isFrozen(limited.rejections)).toBe(true);
  });

  it("matches decoded DN strings across PrintableString and UTF8String encodings", async () => {
    const printable = new x509.Name([{ CN: [{ printableString: "Root" }] }]);
    const utf8 = new x509.Name([{ CN: [{ utf8String: "Root" }] }]);
    const signer = await x509.X509CertificateGenerator.create(
      { subject: "CN=Signer", issuer: utf8, publicKey: leafKeys.publicKey, signingKey: rootKeys.privateKey, signingAlgorithm: algorithm },
      crypto,
    );
    const anchor = await x509.X509CertificateGenerator.createSelfSigned({ name: printable, keys: rootKeys, signingAlgorithm: algorithm }, crypto);
    expect(new Uint8Array(signer.issuerName.toArrayBuffer())).not.toEqual(new Uint8Array(anchor.subjectName.toArrayBuffer()));
    expect(signer.issuer).toBe(anchor.subject);
    expect(ids(await new x509.X509ChainBuilder().buildToAnchor(signer, { trustAnchors: anchor }))).toEqual(ids([signer, anchor]));
  });

  describe("distinguished name matching (RFC 5280 section 7.1)", () => {
    it.each<[string, x509.JsonNameParams, x509.JsonNameParams]>([
      ["case", [{ C: ["US"] }, { CN: ["Example CA"] }], [{ C: ["us"] }, { CN: ["example ca"] }]],
      ["spaces", [{ CN: ["Example CA"] }], [{ CN: [{ printableString: "  Example   CA " }] }]],
      ["string type and case", [{ CN: [{ printableString: "Example CA" }] }], [{ CN: [{ utf8String: "EXAMPLE CA" }] }]],
      ["order in a multi-valued RDN", [{ O: ["Example"], CN: ["CA"] }], [{ CN: ["CA"], O: ["Example"] }]],
    ])("finds an issuer whose subject differs only in %s", async (_, subject, issuerName) => {
      const ca = await issueNamed(subject, issuerKeys, [{ CN: ["ROOT"] }], rootKeys);
      const signer = await issueNamed([{ CN: ["Signer"] }], leafKeys, issuerName, issuerKeys);
      const builder = new x509.X509ChainBuilder({ certificates: [otherRoot, ca, root] });
      expect(ids(await builder.build(signer, crypto))).toEqual(ids([signer, ca, root]));
      expect(ids(await builder.buildToAnchor(signer, { trustAnchors: root }))).toEqual(ids([signer, ca, root]));
    });

    it("does not use an issuer with another name, even if its key fits", async () => {
      const ca = await issueNamed([{ CN: ["Example CA"] }, { O: ["Example"] }], issuerKeys, [{ CN: ["Root"] }], rootKeys);
      const signer = await issueNamed([{ CN: ["Signer"] }], leafKeys, [{ O: ["Example"] }, { CN: ["Example CA"] }], issuerKeys);
      const builder = new x509.X509ChainBuilder({ certificates: [ca, root] });
      expect(ids(await builder.build(signer, crypto))).toEqual(ids([signer]));
      await expect(builder.buildToAnchor(signer, { trustAnchors: root })).rejects.toMatchObject({ code: "NO_PATH", rejections: [{ certificate: signer, reason: "NO_ISSUER" }] });
    });

    it("ends the chain at a self-signed certificate whose subject and issuer differ only in case", async () => {
      const anchor = await issueNamed([{ CN: ["Root"] }], rootKeys, [{ CN: ["ROOT"] }], rootKeys);
      expect(anchor.subject).not.toBe(anchor.issuer);
      expect(await anchor.isSelfSigned(crypto)).toBe(true);
      const builder = new x509.X509ChainBuilder({ certificates: [issuer, anchor] });
      expect(ids(await builder.build(leaf, crypto))).toEqual(ids([leaf, issuer, anchor]));
    });

    it("ends the chain at such a certificate from an older package copy, which compares its names as strings", async () => {
      const anchor = await issueNamed([{ CN: ["Root"] }], rootKeys, [{ CN: ["ROOT"] }], rootKeys);
      const legacy = {
        ...anchorProtocol(anchor),
        serialNumber: anchor.serialNumber,
        getThumbprint: anchor.getThumbprint.bind(anchor),
        isSelfSigned: async () => anchor.subject === anchor.issuer && (await anchor.verify({ signatureOnly: true }, crypto)),
      } as unknown as x509.X509Certificate;
      expect(await legacy.isSelfSigned(crypto)).toBe(false);
      const builder = new x509.X509ChainBuilder({ certificates: [issuer, legacy] });
      expect(ids(await builder.build(leaf, crypto))).toEqual(ids([leaf, issuer, anchor]));
    });
  });

  it("includes an anchor supplied outside the pool and uses the explicit crypto provider", async () => {
    const builder = new x509.X509ChainBuilder({ certificates: [issuer] });
    const verify = vi.spyOn(leaf, "verify");
    const path = await builder.buildToAnchor(leaf, { trustAnchors: root }, crypto);
    expect(path).toBeInstanceOf(x509.X509Certificates);
    expect(ids(path)).toEqual(ids([leaf, issuer, root]));
    expect(verify).toHaveBeenCalledWith(expect.objectContaining({ signatureOnly: true }), crypto);
  });

  it("backtracks after a signature-valid issuer leads to a dead end, preserving build() behavior", async () => {
    const builder = new x509.X509ChainBuilder({ certificates: [damagedIssuer, issuer, root] });
    expect(ids(await builder.build(leaf, crypto))).toEqual(ids([leaf, damagedIssuer]));
    const damagedVerify = vi.spyOn(damagedIssuer, "verify");
    expect(ids(await builder.buildToAnchor(leaf, { trustAnchors: root }, crypto))).toEqual(ids([leaf, issuer, root]));
    expect(damagedVerify).toHaveBeenCalledOnce();
    builder.certificates.reverse();
    expect(ids(await builder.buildToAnchor(leaf, { trustAnchors: root }))).toEqual(ids([leaf, issuer, root]));
  });

  it("deduplicates DER copies, including anchors already in the pool", async () => {
    const builder = new x509.X509ChainBuilder({ certificates: [root, issuer, new x509.X509Certificate(issuer.rawData), leaf, new x509.X509Certificate(root.rawData)] });
    expect(ids(await builder.buildToAnchor(leaf, { trustAnchors: [root, new x509.X509Certificate(root.rawData)] }))).toEqual(ids([leaf, issuer, root]));
  });

  it("keeps the same DER path while retaining the first-added duplicate instances", async () => {
    const rootCopy = new x509.X509Certificate(root.rawData);
    const issuerCopy = new x509.X509Certificate(issuer.rawData);
    const start = new x509.X509Certificate(leaf.rawData);
    const builder = new x509.X509ChainBuilder({ certificates: [rootCopy, issuer, issuerCopy, leaf] });
    const first = await builder.buildToAnchor(start, { trustAnchors: [root, rootCopy] });
    builder.certificates = [root, issuerCopy, issuer, leaf];
    const second = await builder.buildToAnchor(start, { trustAnchors: [rootCopy, root] });
    expect(ids(first)).toEqual(ids(second));
    expect(first[0]).toBe(start);
    expect(second[0]).toBe(start);
    expect(first[1]).toBe(issuer);
    expect(second[1]).toBe(issuerCopy);
    expect(first[2]).toBe(root);
    expect(second[2]).toBe(rootCopy);
  });

  it("returns the starting certificate when its DER equals an anchor without checking signatures", async () => {
    const copy = new x509.X509Certificate(root.rawData);
    const verify = vi.spyOn(copy, "verify");
    const path = await new x509.X509ChainBuilder().buildToAnchor(copy, { trustAnchors: root, limits: { maxDepth: 1, maxSearchSteps: 1 } });
    expect(path.length).toBe(1);
    expect(path[0]).toBe(copy);
    expect(verify).not.toHaveBeenCalled();
  });

  it("does not require a trusted anchor's self-signature", async () => {
    const anchor = corruptSignature(root);
    expect(await anchor.isSelfSigned(crypto)).toBe(false);
    const verify = vi.spyOn(anchor, "verify");
    const path = await new x509.X509ChainBuilder({ certificates: [issuer] }).buildToAnchor(leaf, { trustAnchors: anchor });
    expect(ids(path)).toEqual(ids([leaf, issuer, anchor]));
    expect(verify).not.toHaveBeenCalled();
  });

  it("does not equate an anchor with another certificate having the same subject and public key", async () => {
    const sameKey = await issue("Root", rootKeys, { subject: "Missing", keys: otherKeys });
    await expect(new x509.X509ChainBuilder().buildToAnchor(sameKey, { trustAnchors: root })).rejects.toMatchObject({ code: "NO_PATH", limit: undefined });
  });

  it("rejects partial paths and unrelated self-signed roots", async () => {
    const builder = new x509.X509ChainBuilder({ certificates: [issuer, root, otherRoot] });
    await expect(builder.buildToAnchor(leaf, { trustAnchors: otherRoot })).rejects.toMatchObject({ code: "NO_PATH" });
    await expect(builder.buildToAnchor(otherRoot, { trustAnchors: root })).rejects.toMatchObject({ code: "NO_PATH" });
    await expect(new x509.X509ChainBuilder().buildToAnchor(leaf, { trustAnchors: root })).rejects.toMatchObject({
      code: "NO_PATH",
      rejections: [expect.objectContaining({ certificate: leaf, reason: "NO_ISSUER" })],
    });
  });

  it("handles self-issued key rollover and skips an immediate issuer with the wrong key", async () => {
    const rollover = await issue("Root", issuerKeys, { subject: "Root", keys: rootKeys });
    const signer = await issue("Signer", leafKeys, { subject: "Root", keys: issuerKeys });
    expect(rollover.subject).toBe(rollover.issuer);
    expect(await rollover.isSelfSigned(crypto)).toBe(false);
    const builder = new x509.X509ChainBuilder({ certificates: [rollover, root] });
    expect(ids(await builder.buildToAnchor(signer, { trustAnchors: root }))).toEqual(ids([signer, rollover, root]));
  });

  it("continues from an untrusted self-signed certificate through a cross-certificate", async () => {
    const selfSigned = await issue("Cross", issuerKeys);
    const cross = await issue("Cross", issuerKeys, { subject: "Root", keys: rootKeys });
    expect(await selfSigned.isSelfSigned(crypto)).toBe(true);
    const builder = new x509.X509ChainBuilder({ certificates: [selfSigned, cross] });
    expect(ids(await builder.buildToAnchor(selfSigned, { trustAnchors: root }))).toEqual(ids([selfSigned, cross, root]));
  });

  it("rejects cycles without excluding alternative certificates having the same DN and key", async () => {
    const a = await issue("A", issuerKeys, { subject: "B", keys: leafKeys });
    const b = await issue("B", leafKeys, { subject: "A", keys: issuerKeys });
    const builder = new x509.X509ChainBuilder({ certificates: [a, b] });
    await expect(builder.build(a, crypto)).rejects.toThrow("Circular dependency");
    await expect(builder.buildToAnchor(a, { trustAnchors: root })).rejects.toMatchObject({
      code: "NO_PATH",
      rejections: [{ certificate: b, candidate: a, reason: "CYCLE" }],
    });
    const exit = await issue("A", issuerKeys, { subject: "Root", keys: rootKeys });
    builder.certificates.push(exit);
    expect(ids(await builder.buildToAnchor(a, { trustAnchors: root }))).toEqual(ids([a, b, exit, root]));
  });

  it("prioritizes anchors over matching identifiers", async () => {
    const crossRoot = await issue("Root", rootKeys, { subject: "Other Root", keys: otherKeys }, [new x509.SubjectKeyIdentifierExtension("01")]);
    const signer = await issue("Signer", leafKeys, { subject: "Root", keys: rootKeys }, [new x509.AuthorityKeyIdentifierExtension("01")]);
    const verify = vi.spyOn(signer, "verify");
    const builder = new x509.X509ChainBuilder({ certificates: [crossRoot, otherRoot] });
    expect(ids(await builder.buildToAnchor(signer, { trustAnchors: root }))).toEqual(ids([signer, root]));
    expect(verify).toHaveBeenCalledOnce();
  });

  it("prioritizes matching AKI/SKI but permits missing or mismatched identifiers", async () => {
    const mismatch = await issue("Issuer", issuerKeys, { subject: "Root", keys: rootKeys }, [new x509.SubjectKeyIdentifierExtension("02")]);
    const missing = await issue("Issuer", issuerKeys, { subject: "Root", keys: rootKeys });
    const builder = new x509.X509ChainBuilder({ certificates: [missing, mismatch, issuer] });
    expect(ids(await builder.buildToAnchor(leaf, { trustAnchors: root }))).toEqual(ids([leaf, issuer, root]));
    await Promise.all(
      [mismatch, missing].map(async (candidate) => {
        const builder = new x509.X509ChainBuilder({ certificates: [candidate] });
        expect(ids(await builder.buildToAnchor(leaf, { trustAnchors: root }))).toEqual(ids([leaf, candidate, root]));
      }),
    );
  });

  it.each(["missing", "unreadable"] as const)("ranks %s SKI before a readable mismatch when AKI is usable", async (status) => {
    const parent = { subject: "Root", keys: rootKeys };
    const mismatch = await issue("Issuer", issuerKeys, parent, [new x509.SubjectKeyIdentifierExtension("02")]);
    const extensions: x509.Extension[] = [new x509.BasicConstraintsExtension(true), new x509.KeyUsagesExtension(x509.KeyUsageFlags.keyCertSign)];
    if (status === "unreadable") {
      extensions.push(new x509.SubjectKeyIdentifierExtension("03"));
    }
    const unidentified = await issue("Issuer", issuerKeys, parent, extensions);
    expect(mismatch.toString("hex") < unidentified.toString("hex")).toBe(true);
    const withoutAki = await issue("Leaf", leafKeys, { subject: "Issuer", keys: issuerKeys });
    const create = x509.ExtensionFactory.create.bind(x509.ExtensionFactory);
    vi.spyOn(x509.ExtensionFactory, "create").mockImplementation((raw, options) => {
      const extension = create(raw, options);
      if (extension instanceof x509.SubjectKeyIdentifierExtension && extension.keyId === "03") {
        throw new Error("SKI could not be read");
      }
      return extension;
    });
    const builder = new x509.X509ChainBuilder({ certificates: [unidentified, mismatch] });
    const params = { trustAnchors: root, limits: { maxSearchSteps: 2 } };
    expect(ids(await builder.buildToAnchor(leaf, params))).toEqual(ids([leaf, unidentified, root]));
    expect(ids(await builder.buildToAnchor(withoutAki, params))).toEqual(ids([withoutAki, mismatch, root]));
  });

  it("decodes only the identifiers needed for an anchored choice", async () => {
    const preferred = await issue("Issuer", issuerKeys, { subject: "Root", keys: rootKeys }, [new x509.SubjectKeyIdentifierExtension("01"), new x509.BasicConstraintsExtension(true)]);
    const alternate = await issue("Issuer", issuerKeys, { subject: "Root", keys: rootKeys }, [new x509.SubjectKeyIdentifierExtension("02"), new x509.BasicConstraintsExtension(true)]);
    const unrelated = await issue("Unrelated", otherKeys, undefined, [new x509.SubjectKeyIdentifierExtension("01")]);
    const decode = vi.spyOn(x509.ExtensionFactory, "create");
    const builder = new x509.X509ChainBuilder({ certificates: [preferred, unrelated] });
    expect(ids(await builder.buildToAnchor(leaf, { trustAnchors: root }))).toEqual(ids([leaf, preferred, root]));
    expect(decode).not.toHaveBeenCalled();

    builder.certificates.push(alternate);
    expect(ids(await builder.buildToAnchor(leaf, { trustAnchors: root }))).toEqual(ids([leaf, preferred, root]));
    expect(decode.mock.calls.map(([raw]) => AsnConvert.parse(raw, Extension).extnID)).toEqual([id_ce_authorityKeyIdentifier, id_ce_subjectKeyIdentifier, id_ce_subjectKeyIdentifier]);
    for (const [, options] of decode.mock.calls) {
      expect(options?.berOptions).toEqual({ maxDepth: 100, maxNodes: 10_000, maxContentLength: 16 * 1024 * 1024, parseEmbedded: false });
    }
  });

  it.each(["build", "buildToAnchor"] as const)("reuses the foreign DER parse and name keys during %s", async (method) => {
    const alternate = await issue("Issuer", issuerKeys, { subject: "Root", keys: rootKeys }, [new x509.SubjectKeyIdentifierExtension("02")]);
    const getExtension = vi.fn();
    const protocol = { ...anchorProtocol(issuer), getExtension };
    const foreign = protocol as unknown as x509.X509Certificate;
    const builder = new x509.X509ChainBuilder({ certificates: [alternate, foreign, root] });
    const localNames = new Set([leaf, alternate, root].flatMap((certificate) => [certificate.subjectName, certificate.issuerName]));
    const parse = vi.spyOn(AsnConvert, "parse");
    const matchingKey = vi.spyOn(x509.Name.prototype, "matchingKey", "get");

    const assertCallCounts = async (calls: number) => {
      const path = method === "build" ? await builder.build(leaf, crypto) : await builder.buildToAnchor(leaf, { trustAnchors: root }, crypto);
      expect(ids(path)).toEqual(ids([leaf, issuer, root]));
      expect(path[1]).toBe(foreign);
      expect(parse.mock.calls.filter(([raw, schema]) => raw === protocol.rawData && schema === Certificate)).toHaveLength(calls);
      expect(matchingKey.mock.contexts.filter((name) => !localNames.has(name as x509.Name))).toHaveLength(2 * calls);
    };
    await assertCallCounts(1);
    await assertCallCounts(2);
    expect(getExtension).not.toHaveBeenCalled();
  });

  it.each(["build", "buildToAnchor"] as const)("skips an unreadable foreign pool candidate during %s", async (method) => {
    const rawData = issuer.rawData.slice(0);
    const foreign = { ...anchorProtocol(issuer), rawData } as unknown as x509.X509Certificate;
    const parse = AsnConvert.parse.bind(AsnConvert);
    const error = new Error("foreign certificate is unreadable");
    const read = vi.spyOn(AsnConvert, "parse").mockImplementation((raw, schema, options) => {
      if (raw === rawData && schema === Certificate) {
        throw error;
      }
      return parse(raw, schema, options);
    });
    const builder = new x509.X509ChainBuilder({ certificates: [foreign, foreign, issuer, root] });
    const path = method === "build" ? await builder.build(leaf, crypto) : await builder.buildToAnchor(leaf, { trustAnchors: root }, crypto);
    expect(ids(path)).toEqual(ids([leaf, issuer, root]));
    expect(path[1]).toBe(issuer);
    expect(read.mock.calls.filter(([raw, schema]) => raw === rawData && schema === Certificate)).toHaveLength(1);

    if (method === "build") {
      await expect(builder.build(leaf, crypto, { limits: { maxSearchSteps: 2 } })).rejects.toMatchObject({ code: "LIMIT_EXCEEDED", limit: "maxSearchSteps" });
      await expect(builder.build(foreign, crypto)).rejects.toBe(error);
    } else {
      await expect(builder.buildToAnchor(foreign, { trustAnchors: root }, crypto)).rejects.toBe(error);
      await expect(builder.buildToAnchor(leaf, { trustAnchors: [foreign, root] }, crypto)).rejects.toBe(error);
    }
  });

  it.each([new x509.X509ChainBuildError({ code: "LIMIT_EXCEEDED", limit: "maxTotalBytes" }), new DOMException("Cancelled", "AbortError")])(
    "propagates %s raised during foreign pool parsing",
    async (error) => {
      const rawData = issuer.rawData.slice(0);
      const foreign = { ...anchorProtocol(issuer), rawData } as unknown as x509.X509Certificate;
      const parse = AsnConvert.parse.bind(AsnConvert);
      vi.spyOn(AsnConvert, "parse").mockImplementation((raw, schema, options) => {
        if (raw === rawData && schema === Certificate) {
          throw error;
        }
        return parse(raw, schema, options);
      });
      const builder = new x509.X509ChainBuilder({ certificates: [foreign, issuer, root] });
      await expect(builder.build(leaf, crypto)).rejects.toBe(error);
      await expect(builder.buildToAnchor(leaf, { trustAnchors: root }, crypto)).rejects.toBe(error);
    },
  );

  it("chooses the same DER-ordered path regardless of pool and anchor order", async () => {
    const cross = await issue("Issuer", issuerKeys, { subject: "Other Root", keys: otherKeys }, [new x509.SubjectKeyIdentifierExtension("01")]);
    const builder = new x509.X509ChainBuilder({ certificates: [cross, issuer] });
    const baseline = await builder.buildToAnchor(leaf, { trustAnchors: [root, otherRoot] });
    const expectedIssuer = [cross, issuer].sort((a, b) => (a.toString("hex") < b.toString("hex") ? -1 : 1))[0];
    expect(baseline[1]).toBe(expectedIssuer);
    await Promise.all(
      [
        [issuer, cross],
        [cross, issuer],
      ].flatMap((pool) =>
        [
          [root, otherRoot],
          [otherRoot, root],
        ].map(async (anchors) => {
          const builder = new x509.X509ChainBuilder({ certificates: pool });
          expect(ids(await builder.buildToAnchor(leaf, { trustAnchors: anchors }))).toEqual(ids(baseline));
        }),
      ),
    );
  });

  it("accepts the exact depth/step boundary and distinguishes depth truncation from a complete failure", async () => {
    const builder = new x509.X509ChainBuilder({ certificates: [issuer] });
    expect(ids(await builder.buildToAnchor(leaf, { trustAnchors: root, limits: { maxDepth: 3, maxSearchSteps: 2 } }))).toEqual(ids([leaf, issuer, root]));
    await expect(builder.buildToAnchor(leaf, { trustAnchors: root, limits: { maxDepth: 2 } })).rejects.toMatchObject({
      code: "LIMIT_EXCEEDED",
      limit: "maxDepth",
      rejections: expect.arrayContaining([expect.objectContaining({ certificate: issuer, candidate: root, reason: "DEPTH" })]),
    });
    await expect(builder.buildToAnchor(leaf, { trustAnchors: root, limits: { maxSearchSteps: 1 } })).rejects.toMatchObject({ code: "LIMIT_EXCEEDED", limit: "maxSearchSteps" });
    await expect(new x509.X509ChainBuilder().buildToAnchor(leaf, { trustAnchors: root, limits: { maxDepth: 1, maxSearchSteps: 1 } })).rejects.toMatchObject({ code: "NO_PATH" });
  });

  it("counts all input entries and bytes even when the starting certificate is already trusted", async () => {
    const builder = new x509.X509ChainBuilder({ certificates: [issuer, issuer] });
    const maxTotalBytes = root.rawData.byteLength * 3 + issuer.rawData.byteLength * 2;
    const params = { trustAnchors: [root, root], limits: { maxCertificates: 5, maxTotalBytes, maxVerificationBytes: 1 } };
    const subjectName = vi.spyOn(issuer, "subjectName", "get");
    const getExtension = vi.spyOn(issuer, "getExtension");
    const verify = vi.spyOn(root, "verify");
    expect(ids(await builder.buildToAnchor(root, params))).toEqual(ids([root]));
    await expect(builder.buildToAnchor(root, { ...params, limits: { maxCertificates: 4 } })).rejects.toMatchObject({ code: "LIMIT_EXCEEDED", limit: "maxCertificates" });
    await expect(builder.buildToAnchor(root, { ...params, limits: { maxTotalBytes: maxTotalBytes - 1 } })).rejects.toMatchObject({ code: "LIMIT_EXCEEDED", limit: "maxTotalBytes" });
    expect(subjectName).not.toHaveBeenCalled();
    expect(getExtension).not.toHaveBeenCalled();
    expect(verify).not.toHaveBeenCalled();
  });

  it("checks input count before copying the pool or reading DER in either build method", async () => {
    const certificates = [issuer];
    const anchors = [root];
    const poolSlice = vi.spyOn(certificates, "slice");
    const anchorSlice = vi.spyOn(anchors, "slice");
    const rawData = vi.spyOn(leaf, "rawData", "get");
    const builder = new x509.X509ChainBuilder({ certificates });
    const limits = { maxCertificates: 1 };
    await expect(builder.build(leaf, crypto, { limits })).rejects.toMatchObject({ code: "LIMIT_EXCEEDED", limit: "maxCertificates" });
    await expect(builder.buildToAnchor(leaf, { trustAnchors: anchors, limits })).rejects.toMatchObject({ code: "LIMIT_EXCEEDED", limit: "maxCertificates" });
    expect(poolSlice).not.toHaveBeenCalled();
    expect(anchorSlice).not.toHaveBeenCalled();
    expect(rawData).not.toHaveBeenCalled();
  });

  it("charges each uncached verification pair and retains earlier anchored rejections on exhaustion", async () => {
    const builder = new x509.X509ChainBuilder({ certificates: [issuer] });
    const maxVerificationBytes = leaf.rawData.byteLength + 2 * issuer.rawData.byteLength + root.rawData.byteLength;
    expect(ids(await builder.buildToAnchor(leaf, { trustAnchors: root, limits: { maxVerificationBytes } }))).toEqual(ids([leaf, issuer, root]));

    builder.certificates.unshift(damagedIssuer);
    await expect(
      builder.buildToAnchor(leaf, {
        trustAnchors: root,
        limits: { maxVerificationBytes: leaf.rawData.byteLength + 2 * damagedIssuer.rawData.byteLength + root.rawData.byteLength },
      }),
    ).rejects.toMatchObject({
      code: "LIMIT_EXCEEDED",
      limit: "maxVerificationBytes",
      rejections: [{ certificate: damagedIssuer, candidate: root, reason: "SIGNATURE_INVALID" }],
    });
  });

  it("charges failed key imports and retains the anchored error and its rejection", async () => {
    const candidate = await issue("Issuer", issuerKeys);
    const builder = new x509.X509ChainBuilder({ certificates: [issuer] });
    const cause = new Error("provider could not import the issuer key");
    const exportKey = vi.spyOn(candidate.publicKey, "export").mockRejectedValue(cause);
    const verify = vi.spyOn(leaf, "verify");
    const params = { trustAnchors: [candidate, root] };
    await expect(builder.buildToAnchor(leaf, { ...params, limits: { maxVerificationAttempts: 1 } })).rejects.toMatchObject({
      code: "LIMIT_EXCEEDED",
      limit: "maxVerificationAttempts",
      message: "Cannot build a certificate chain to a trusted anchor. Limit exceeded: maxVerificationAttempts.",
      rejections: [{ certificate: leaf, candidate, reason: "VERIFICATION_ERROR", cause }],
    });
    expect(exportKey).toHaveBeenCalledOnce();
    expect(verify).not.toHaveBeenCalled();
    expect(ids(await builder.buildToAnchor(leaf, { ...params, limits: { maxVerificationAttempts: 3 } }))).toEqual(ids([leaf, issuer, root]));
  });

  it("continues to a shorter alternative after a longer branch hits maxDepth", async () => {
    const bridge = await issue("Bridge", otherKeys, { subject: "Root", keys: rootKeys });
    const long = await issue("Issuer", issuerKeys, { subject: "Bridge", keys: otherKeys }, [new x509.SubjectKeyIdentifierExtension("01")]);
    const short = await issue("Issuer", issuerKeys, { subject: "Root", keys: rootKeys });
    const longVerify = vi.spyOn(long, "verify");
    const builder = new x509.X509ChainBuilder({ certificates: [short, long, bridge] });
    expect(ids(await builder.buildToAnchor(leaf, { trustAnchors: root, limits: { maxDepth: 3 } }))).toEqual(ids([leaf, short, root]));
    expect(longVerify).toHaveBeenCalledOnce();
  });

  it("caches pair verification per call while charging repeated edges to the step budget", async () => {
    const shared = await issue("Shared", rootKeys, { subject: "Dead", keys: otherKeys });
    const dead = await issue("Dead", otherKeys, { subject: "Absent", keys: leafKeys });
    const first = await issue("Issuer", issuerKeys, { subject: "Shared", keys: rootKeys });
    const second = await issue("Issuer", issuerKeys, { subject: "Shared", keys: rootKeys });
    const builder = new x509.X509ChainBuilder({ certificates: [first, second, shared, dead] });
    const verify = vi.spyOn(shared, "verify");
    const maxVerificationBytes = 2 * (leaf.rawData.byteLength + first.rawData.byteLength + second.rawData.byteLength) + 3 * shared.rawData.byteLength + dead.rawData.byteLength;
    await expect(builder.buildToAnchor(leaf, { trustAnchors: root, limits: { maxSearchSteps: 6, maxVerificationBytes, maxVerificationAttempts: 5 } })).rejects.toMatchObject({ code: "NO_PATH" });
    expect(verify).toHaveBeenCalledOnce();
    verify.mockClear();
    await expect(builder.buildToAnchor(leaf, { trustAnchors: root, limits: { maxSearchSteps: 5 } })).rejects.toMatchObject({ code: "LIMIT_EXCEEDED", limit: "maxSearchSteps" });
    expect(verify).toHaveBeenCalledOnce();
  });

  it("records verification exceptions separately and continues searching", async () => {
    const cause = new Error("provider cannot verify this pair");
    vi.spyOn(damagedIssuer, "verify").mockRejectedValue(cause);
    const builder = new x509.X509ChainBuilder({ certificates: [damagedIssuer] });
    await expect(builder.buildToAnchor(leaf, { trustAnchors: root })).rejects.toMatchObject({
      code: "NO_PATH",
      rejections: expect.arrayContaining([expect.objectContaining({ certificate: damagedIssuer, candidate: root, reason: "VERIFICATION_ERROR", cause })]),
    });
    builder.certificates.push(issuer);
    expect(ids(await builder.buildToAnchor(leaf, { trustAnchors: root }))).toEqual(ids([leaf, issuer, root]));
  });

  it.each([
    ["Basic Constraints cA=false", new x509.BasicConstraintsExtension(false)],
    ["Key Usage without keyCertSign", new x509.KeyUsagesExtension(x509.KeyUsageFlags.digitalSignature)],
  ])("skips an issuer with %s only when requested", async (_label, extension) => {
    const candidate = await issue("Issuer", issuerKeys, { subject: "Root", keys: rootKeys }, [extension]);
    const builder = new x509.X509ChainBuilder({ certificates: [candidate] });
    expect(ids(await builder.buildToAnchor(leaf, { trustAnchors: root }))).toEqual(ids([leaf, candidate, root]));

    const verify = vi.spyOn(leaf, "verify");
    const params = { trustAnchors: root, checkIssuerConstraints: true };
    const pending = builder.buildToAnchor(leaf, params);
    params.checkIssuerConstraints = false;
    await expect(pending).rejects.toMatchObject({
      code: "NO_PATH",
      rejections: [{ certificate: leaf, candidate, reason: "VERIFICATION_ERROR", cause: expect.any(Error) }],
    });
    expect(verify).not.toHaveBeenCalled();
    expect(ids(await builder.buildToAnchor(leaf, params))).toEqual(ids([leaf, candidate, root]));
  });

  it("tries the next same-name issuer when the AKI-matched issuer fails the constraint check", async () => {
    const suitable = await issue("Issuer", issuerKeys, { subject: "Root", keys: rootKeys });
    const unsuitable = await issue("Issuer", issuerKeys, { subject: "Root", keys: rootKeys }, [new x509.SubjectKeyIdentifierExtension("01"), new x509.BasicConstraintsExtension(false)]);
    const builder = new x509.X509ChainBuilder({ certificates: [suitable, unsuitable] });
    expect(ids(await builder.buildToAnchor(leaf, { trustAnchors: root }))).toEqual(ids([leaf, unsuitable, root]));
    expect(ids(await builder.buildToAnchor(leaf, { trustAnchors: root, checkIssuerConstraints: true }))).toEqual(ids([leaf, suitable, root]));
  });

  it("backtracks from a cycle reached after skipping an unsuitable issuer", async () => {
    const unsuitable = await issue("Issuer", issuerKeys, undefined, [new x509.BasicConstraintsExtension(false)]);
    const cyclic = await issue("Issuer", issuerKeys, { subject: "Leaf", keys: leafKeys }, [new x509.SubjectKeyIdentifierExtension("01")]);
    const suitable = await issue("Issuer", issuerKeys, { subject: "Root", keys: rootKeys });
    const builder = new x509.X509ChainBuilder({ certificates: [suitable, cyclic] });
    const params = { trustAnchors: [root, unsuitable], checkIssuerConstraints: true };
    await expect(builder.buildToAnchor(leaf, { ...params, limits: { maxSearchSteps: 3 } })).rejects.toMatchObject({
      code: "LIMIT_EXCEEDED",
      rejections: [
        { certificate: leaf, candidate: unsuitable, reason: "VERIFICATION_ERROR" },
        { certificate: cyclic, candidate: leaf, reason: "CYCLE" },
      ],
    });
    expect(ids(await builder.buildToAnchor(leaf, params))).toEqual(ids([leaf, suitable, root]));
  });

  it("checks an anchor used as an issuer and accepts it as the starting certificate", async () => {
    const anchor = await issue("Root", rootKeys, undefined, [new x509.BasicConstraintsExtension(false)]);
    const trustAnchor = { ...anchorProtocol(anchor), getExtension: () => null } as unknown as x509.X509Certificate;
    const builder = new x509.X509ChainBuilder({ certificates: [issuer] });
    const params = { trustAnchors: trustAnchor, checkIssuerConstraints: true };
    await expect(builder.buildToAnchor(leaf, params)).rejects.toMatchObject({
      code: "NO_PATH",
      rejections: [{ certificate: issuer, candidate: trustAnchor, reason: "VERIFICATION_ERROR", cause: expect.any(Error) }],
    });
    expect(ids(await builder.buildToAnchor(anchor, params))).toEqual(ids([anchor]));
  });

  it("accepts cA=true with keyCertSign without checking path length", async () => {
    const anchor = await issue("Root", rootKeys, undefined, [new x509.BasicConstraintsExtension(true, 0), new x509.KeyUsagesExtension(x509.KeyUsageFlags.keyCertSign)]);
    const builder = new x509.X509ChainBuilder({ certificates: [issuer] });
    expect(ids(await builder.buildToAnchor(leaf, { trustAnchors: anchor, checkIssuerConstraints: true }))).toEqual(ids([leaf, issuer, anchor]));
  });

  it.each([
    ["unparseable Basic Constraints", id_ce_basicConstraints, [0x05, 0x00]],
    ["unparseable Key Usage", id_ce_keyUsage, [0x05, 0x00]],
    // Bits 0–4 and 57 are set. Conversion to a number rounds 2^57 + 31 to 2^57 + 32, setting bit 5.
    ["overlong Key Usage without keyCertSign", id_ce_keyUsage, [0x03, 0x09, 0x06, 0xf8, 0, 0, 0, 0, 0, 0, 0x40]],
  ])("rejects an issuer with %s", async (_label, oid, value) => {
    const candidate = await issue("Issuer", issuerKeys, { subject: "Root", keys: rootKeys }, [new x509.Extension(oid, false, new Uint8Array(value))]);
    const builder = new x509.X509ChainBuilder({ certificates: [candidate] });
    await expect(builder.buildToAnchor(leaf, { trustAnchors: root, checkIssuerConstraints: true })).rejects.toMatchObject({
      code: "NO_PATH",
      rejections: [{ certificate: leaf, candidate, reason: "VERIFICATION_ERROR", cause: expect.any(Error) }],
    });
  });

  it("skips an issuer that exceeds the default ASN.1 limits and tries the next one", async () => {
    // A SEQUENCE of 20,000 NULLs: more nodes than the parser reads by default
    const value = new Uint8Array([0x30, 0x82, 0x9c, 0x40, ...Array.from({ length: 20_000 }, () => [0x05, 0x00]).flat()]);
    const oversized = await issue("Issuer", issuerKeys, undefined, [new x509.BasicConstraintsExtension(true), new x509.Extension("1.2.3.4", false, value)]);
    const builder = new x509.X509ChainBuilder({ certificates: [issuer] });
    const trustAnchors = [root, oversized];
    expect(ids(await builder.buildToAnchor(leaf, { trustAnchors }))).toEqual(ids([leaf, oversized]));
    expect(ids(await builder.buildToAnchor(leaf, { trustAnchors, checkIssuerConstraints: true }))).toEqual(ids([leaf, issuer, root]));
  });

  it("bounds rejection diagnostics and explicitly reports truncation", async () => {
    const candidates = await Promise.all(Array.from({ length: 70 }, () => issue("Issuer", otherKeys)));
    const builder = new x509.X509ChainBuilder({ certificates: candidates });
    const failure = await builder.buildToAnchor(leaf, { trustAnchors: root }).catch((error: unknown) => error);
    expect(failure).toBeInstanceOf(x509.X509ChainBuildError);
    if (!(failure instanceof x509.X509ChainBuildError)) {
      throw failure;
    }
    expect(failure.rejections).toHaveLength(64);
    expect(failure.rejectionsTruncated).toBe(true);
    expect(failure.rejections.every((event) => event.reason === "SIGNATURE_INVALID")).toBe(true);
    expect(Object.isFrozen(failure.rejections)).toBe(true);
    builder.certificates = candidates.slice(0, 63);
    const shorter = await builder.buildToAnchor(leaf, { trustAnchors: root }).catch((error: unknown) => error);
    expect(shorter).toBeInstanceOf(x509.X509ChainBuildError);
    if (!(shorter instanceof x509.X509ChainBuildError)) {
      throw shorter;
    }
    expect(shorter.rejectionsTruncated).toBe(false);
    expect(shorter.rejections).toHaveLength(63);
    expect(shorter.rejections.every((event) => event.reason === "SIGNATURE_INVALID")).toBe(true);
  });

  it("snapshots the pool and anchors without mutating caller-owned arrays", async () => {
    const certificates = [issuer];
    const anchors = [root];
    const builder = new x509.X509ChainBuilder({ certificates });
    const pending = builder.buildToAnchor(leaf, { trustAnchors: anchors });
    certificates.length = 0;
    anchors.length = 0;
    expect(ids(await pending)).toEqual(ids([leaf, issuer, root]));
    await expect(builder.buildToAnchor(leaf, { trustAnchors: root })).rejects.toMatchObject({ code: "NO_PATH" });
    const frozen = Object.freeze([root]);
    builder.certificates = [issuer];
    expect(ids(await builder.buildToAnchor(leaf, { trustAnchors: frozen }))).toEqual(ids([leaf, issuer, root]));
  });

  it("exports frozen defaults and rejects empty anchors", async () => {
    expect(x509.X509ChainBuilder.defaultLimits).toEqual({
      maxDepth: 16,
      maxSearchSteps: 10_000,
      maxCertificates: 1_024,
      maxTotalBytes: 4 * 1024 * 1024,
      maxVerificationBytes: 64 * 1024 * 1024,
      maxVerificationAttempts: 128,
    });
    expect(Object.isFrozen(x509.X509ChainBuilder.defaultLimits)).toBe(true);
    await expect(new x509.X509ChainBuilder().buildToAnchor(leaf, { trustAnchors: [] })).rejects.toBeInstanceOf(TypeError);
  });

  it.each<[string, () => unknown, string]>([
    ["missing", () => undefined, "At least one trust anchor is required."],
    ["null", () => null, "At least one trust anchor is required."],
    ["string", () => root.toString("pem"), "trustAnchors[0] must be an X509Certificate."],
    ["DER buffer", () => root.rawData, "trustAnchors[0] must be an X509Certificate."],
    ["Set", () => new Set([root]), "trustAnchors[0] must be an X509Certificate."],
    ["undefined entry", () => [undefined], "trustAnchors[0] must be an X509Certificate."],
    ["null entry", () => [null], "trustAnchors[0] must be an X509Certificate."],
    [
      "sparse array",
      () => {
        const entries: unknown[] = [];
        entries.length = 1;
        return entries;
      },
      "trustAnchors[0] must be an X509Certificate.",
    ],
    ["plain object", () => ({ rawData: root.rawData }), "trustAnchors[0] must be an X509Certificate."],
    ["incomplete public protocol", () => ({ rawData: root.rawData, getExtension: root.getExtension.bind(root), verify: root.verify.bind(root) }), "trustAnchors[0] must be an X509Certificate."],
    ["undefined subject", () => ({ ...anchorProtocol(), subject: undefined }), "trustAnchors[0] must be an X509Certificate."],
    ["null issuer", () => ({ ...anchorProtocol(), issuer: null }), "trustAnchors[0] must be an X509Certificate."],
    ["missing public key export", () => ({ ...anchorProtocol(), publicKey: {} }), "trustAnchors[0] must be an X509Certificate."],
    ["undefined signature algorithm", () => ({ ...anchorProtocol(), signatureAlgorithm: undefined }), "trustAnchors[0] must be an X509Certificate."],
    ["mixed entries", () => [root, undefined], "trustAnchors[1] must be an X509Certificate."],
    ["invalid entry after an already-trusted start", () => [leaf, undefined], "trustAnchors[1] must be an X509Certificate."],
  ])("rejects malformed trust anchors: %s", async (_label, input, message) => {
    const verify = vi.spyOn(leaf, "verify");
    const pending = new x509.X509ChainBuilder({ certificates: [issuer] }).buildToAnchor(leaf, { trustAnchors: input() as x509.X509ChainBuildToAnchorParams["trustAnchors"] });
    await expect(pending).rejects.toBeInstanceOf(TypeError);
    await expect(pending).rejects.toThrow(message);
    expect(verify).not.toHaveBeenCalled();
  });

  it("accepts the certificate public protocol without depending on constructor identity", async () => {
    // A second package copy can expose the same protocol without sharing this copy's constructor.
    const anchor = anchorProtocol() as unknown as x509.X509Certificate;
    expect(anchor).not.toBeInstanceOf(x509.X509Certificate);
    const path = await new x509.X509ChainBuilder({ certificates: [issuer] }).buildToAnchor(leaf, { trustAnchors: anchor });
    expect(ids(path)).toEqual(ids([leaf, issuer, root]));
    expect(path[2]).toBe(anchor);
  });

  it("does not evaluate an anchor's own signature algorithm during validation", async () => {
    const algorithm = vi.spyOn(root, "signatureAlgorithm", "get").mockImplementation(() => {
      throw new Error("unsupported anchor signature algorithm");
    });
    const path = await new x509.X509ChainBuilder({ certificates: [issuer] }).buildToAnchor(leaf, { trustAnchors: root });
    expect(ids(path)).toEqual(ids([leaf, issuer, root]));
    expect(algorithm).not.toHaveBeenCalled();
  });

  it("does not evaluate an already-trusted starting certificate's public key during validation", async () => {
    const publicKey = vi.spyOn(root, "publicKey", "get").mockImplementation(() => {
      throw new Error("unsupported public key algorithm");
    });
    const path = await new x509.X509ChainBuilder().buildToAnchor(root, { trustAnchors: root });
    expect(path).toHaveLength(1);
    expect(path[0]).toBe(root);
    expect(publicKey).not.toHaveBeenCalled();
  });

  for (const limit of ["maxDepth", "maxSearchSteps", "maxCertificates", "maxTotalBytes", "maxVerificationBytes", "maxVerificationAttempts"] as const) {
    it.each([0, -1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1])(`rejects invalid ${limit}: %s`, async (value) => {
      const builder = new x509.X509ChainBuilder();
      const limits = { [limit]: value };
      await expect(builder.buildToAnchor(leaf, { trustAnchors: root, limits })).rejects.toBeInstanceOf(RangeError);
      await expect(builder.build(leaf, crypto, { limits })).rejects.toBeInstanceOf(RangeError);
    });
  }

  it("preserves the reason of an already-aborted signal", async () => {
    const controller = new AbortController();
    const reason = new Error("cancelled before preparation");
    controller.abort(reason);
    const verify = vi.spyOn(leaf, "verify");
    await expect(new x509.X509ChainBuilder({ certificates: [issuer] }).buildToAnchor(leaf, { trustAnchors: root, signal: controller.signal })).rejects.toBe(reason);
    expect(verify).not.toHaveBeenCalled();
  });

  it("preserves cancellation during preparation even when the starting certificate is already trusted", async () => {
    const controller = new AbortController();
    const reason = new Error("cancelled while preparing an already-trusted certificate");
    const pending = new x509.X509ChainBuilder().buildToAnchor(root, { trustAnchors: root, signal: controller.signal });
    controller.abort(reason);
    await expect(pending).rejects.toBe(reason);
  });

  it("preserves cancellation before reporting an exhausted search", async () => {
    const controller = new AbortController();
    const reason = new Error("cancelled before NO_PATH");
    const { issuerName } = leaf;
    vi.spyOn(leaf, "issuerName", "get").mockImplementationOnce(() => {
      // Schedule cancellation after preparation, at the first traversal checkpoint.
      queueMicrotask(() => controller.abort(reason));
      return issuerName;
    });
    await expect(new x509.X509ChainBuilder().buildToAnchor(leaf, { trustAnchors: root, signal: controller.signal })).rejects.toBe(reason);
  });

  it("propagates cancellation during verification instead of recording a rejection", async () => {
    const controller = new AbortController();
    const reason = { cancelled: true };
    const verify = leaf.verify.bind(leaf);
    vi.spyOn(leaf, "verify").mockImplementationOnce(async (...args) => {
      const ok = await verify(...args);
      controller.abort(reason);
      return ok;
    });
    await expect(new x509.X509ChainBuilder({ certificates: [issuer] }).buildToAnchor(leaf, { trustAnchors: root, signal: controller.signal })).rejects.toBe(reason);
  });

  it("yields to timer cancellation even when verification resolves only through microtasks", async () => {
    const certificates = await Promise.all(Array.from({ length: 8 }, () => issue("Loop", issuerKeys)));
    for (const certificate of certificates) {
      vi.spyOn(certificate, "verify").mockResolvedValue(true);
    }
    const controller = new AbortController();
    const reason = new Error("timer cancellation");
    const timer = setTimeout(() => controller.abort(reason), 0);
    try {
      await expect(new x509.X509ChainBuilder({ certificates }).buildToAnchor(certificates[0], { trustAnchors: root, signal: controller.signal })).rejects.toBe(reason);
    } finally {
      clearTimeout(timer);
    }
  });

  it.each(["build", "buildToAnchor"] as const)("yields from a small %s when the monotonic time slice expires", async (method) => {
    vi.spyOn(performance, "now").mockReturnValueOnce(0).mockReturnValue(11);
    const builder = new x509.X509ChainBuilder({ certificates: [otherRoot] });
    let timerRan = false;
    const timer = setTimeout(() => {
      timerRan = true;
    }, 0);
    try {
      if (method === "build") {
        expect(ids(await builder.build(leaf, crypto))).toEqual(ids([leaf]));
      } else {
        await expect(builder.buildToAnchor(leaf, { trustAnchors: root }, crypto)).rejects.toMatchObject({ code: "NO_PATH" });
      }
      expect(timerRan).toBe(true);
    } finally {
      clearTimeout(timer);
    }
  });

  it("preserves cancellation at an elapsed-time checkpoint", async () => {
    vi.spyOn(performance, "now").mockReturnValueOnce(0).mockReturnValue(11);
    const controller = new AbortController();
    const reason = new Error("timer cancelled the build");
    const verify = vi.spyOn(leaf, "verify");
    const timer = setTimeout(() => controller.abort(reason), 0);
    try {
      const builder = new x509.X509ChainBuilder({ certificates: [issuer] });
      await expect(builder.buildToAnchor(leaf, { trustAnchors: root, signal: controller.signal })).rejects.toBe(reason);
      expect(verify).not.toHaveBeenCalled();
    } finally {
      clearTimeout(timer);
    }
  });

  it.each(["build", "buildToAnchor"] as const)("lets a timer run during %s without a signal", async (method) => {
    const builder = new x509.X509ChainBuilder({ certificates: Array.from({ length: 256 }, () => otherRoot) });
    let timerRan = false;
    const timer = setTimeout(() => {
      timerRan = true;
    }, 0);
    try {
      if (method === "build") {
        expect(ids(await builder.build(leaf, crypto))).toEqual(ids([leaf]));
      } else {
        await expect(builder.buildToAnchor(leaf, { trustAnchors: root }, crypto)).rejects.toMatchObject({ code: "NO_PATH" });
      }
      expect(timerRan).toBe(true);
    } finally {
      clearTimeout(timer);
    }
  });

  describe("build", () => {
    it("charges duplicate entries, with inclusive input limits", async () => {
      const builder = new x509.X509ChainBuilder({ certificates: [issuer, issuer] });
      const maxTotalBytes = leaf.rawData.byteLength + 2 * issuer.rawData.byteLength;
      expect(ids(await builder.build(leaf, crypto, { limits: { maxCertificates: 3, maxTotalBytes } }))).toEqual(ids([leaf, issuer]));
      const subjectName = vi.spyOn(leaf, "subjectName", "get");
      await expect(builder.build(leaf, crypto, { limits: { maxTotalBytes: maxTotalBytes - 1 } })).rejects.toMatchObject({ code: "LIMIT_EXCEEDED", limit: "maxTotalBytes" });
      expect(subjectName).not.toHaveBeenCalled();
    });

    it("charges every scanned entry, including name and AKI rejections", async () => {
      const mismatch = await issue("Issuer", issuerKeys, { subject: "Root", keys: rootKeys }, [new x509.SubjectKeyIdentifierExtension("02")]);
      const builder = new x509.X509ChainBuilder({ certificates: [otherRoot, mismatch, issuer] });
      const verify = vi.spyOn(leaf, "verify");
      await expect(builder.build(leaf, crypto, { limits: { maxSearchSteps: 2 } })).rejects.toMatchObject({ code: "LIMIT_EXCEEDED", limit: "maxSearchSteps" });
      expect(verify).not.toHaveBeenCalled();
      const limits = { maxDepth: 2, maxSearchSteps: 6 };
      expect(ids(await builder.build(leaf, crypto, { limits }))).toEqual(ids([leaf, issuer]));
      expect(verify).toHaveBeenCalledOnce();
      await expect(builder.build(leaf, crypto, { limits: { ...limits, maxSearchSteps: 5 } })).rejects.toMatchObject({ code: "LIMIT_EXCEEDED", limit: "maxSearchSteps" });
    });

    it("decodes only selected identifiers and honors stricter certificate parse options", async () => {
      const strictOptions = { maxDepth: 40, maxNodes: 500, maxContentLength: 64 * 1024 };
      const start = new x509.X509Certificate(leaf.rawData, { berOptions: strictOptions });
      const candidate = await issue("Issuer", issuerKeys, { subject: "Root", keys: rootKeys }, [new x509.SubjectKeyIdentifierExtension("01"), new x509.BasicConstraintsExtension(true)]);
      const decode = vi.spyOn(x509.ExtensionFactory, "create");
      const builder = new x509.X509ChainBuilder({ certificates: [otherRoot, candidate, root] });
      expect(ids(await builder.build(start, crypto))).toEqual(ids([start, candidate, root]));
      expect(decode.mock.calls.map(([raw]) => AsnConvert.parse(raw, Extension).extnID)).toEqual([id_ce_authorityKeyIdentifier, id_ce_subjectKeyIdentifier]);
      expect(decode.mock.calls[0][1]?.berOptions).toEqual({ ...strictOptions, parseEmbedded: false });
    });

    describe("with the issuer and serial number of the issuer certificate in the AKI", () => {
      const issuerId = (certificate: x509.X509Certificate, serialNumber = certificate.serialNumber) =>
        new x509.AuthorityKeyIdentifierExtension({
          name: new GeneralNames([new GeneralName({ directoryName: AsnConvert.parse(certificate.issuerName.toArrayBuffer(), Name) })]),
          serialNumber,
        });
      const san = new x509.SubjectAlternativeNameExtension([{ type: "email", value: "ca@issuer.example" }]);
      const issueLeaf = (aki: x509.Extension) => issue("Leaf", leafKeys, { subject: "Issuer", keys: issuerKeys }, [aki]);

      it("finds an issuer with a SAN", async () => {
        const candidate = await issue("Issuer", issuerKeys, { subject: "Root", keys: rootKeys }, [san]);
        const start = await issueLeaf(issuerId(candidate));
        const decode = vi.spyOn(x509.ExtensionFactory, "create");
        const builder = new x509.X509ChainBuilder({ certificates: [candidate, root] });
        expect(ids(await builder.build(start, crypto))).toEqual(ids([start, candidate, root]));
        expect(decode.mock.calls.map(([raw]) => AsnConvert.parse(raw, Extension).extnID)).toEqual([id_ce_authorityKeyIdentifier]);
      });

      it.each([0, 1, 2])("prefers the identified certificate to others with the same name and key (%i)", async (index) => {
        const candidates = [issuer, await issue("Issuer", issuerKeys, { subject: "Root", keys: rootKeys }, [san]), await issue("Issuer", issuerKeys, { subject: "Other Root", keys: otherKeys })];
        const start = await issueLeaf(issuerId(candidates[index]));
        const builder = new x509.X509ChainBuilder({ certificates: [...candidates, root, otherRoot] });
        expect(ids(await builder.build(start, crypto))).toEqual(ids([start, candidates[index], index === 2 ? otherRoot : root]));
      });

      it("ignores the sign padding of the serial number", async () => {
        const [first, candidate] = await Promise.all(
          ["01", "80"].map((serialNumber) =>
            x509.X509CertificateGenerator.create(
              { serialNumber, subject: "CN=Issuer", issuer: "CN=Root", publicKey: issuerKeys.publicKey, signingKey: rootKeys.privateKey, signingAlgorithm: algorithm },
              crypto,
            ),
          ),
        );
        const start = await issueLeaf(issuerId(candidate, "0080"));
        const builder = new x509.X509ChainBuilder({ certificates: [first, candidate, root] });
        expect(ids(await builder.build(start, crypto))).toEqual(ids([start, candidate, root]));
      });

      it.each(["name", "serial number"])("tries the issuers in pool order if no certificate has the %s", async (field) => {
        const wrongKey = await issue("Issuer", otherKeys, { subject: "Root", keys: rootKeys });
        const candidate = await issue("Issuer", issuerKeys, { subject: "Root", keys: rootKeys }, [san]);
        const otherName = new GeneralNames([new GeneralName({ dNSName: "issuer.example" })]);
        const aki = field === "name" ? new x509.AuthorityKeyIdentifierExtension({ name: otherName, serialNumber: candidate.serialNumber }) : issuerId(candidate, "ff");
        const start = await issueLeaf(aki);
        const builder = new x509.X509ChainBuilder({ certificates: [wrongKey, candidate, issuer, root] });
        expect(ids(await builder.build(start, crypto))).toEqual(ids([start, candidate, root]));
      });
    });

    it("charges a failed key import and reports the legacy limit message", async () => {
      const candidate = await issue("Issuer", issuerKeys);
      const exportKey = vi.spyOn(candidate.publicKey, "export").mockRejectedValue(new Error("provider could not import the issuer key"));
      const verify = vi.spyOn(leaf, "verify");
      const builder = new x509.X509ChainBuilder({ certificates: [candidate, issuer, root] });
      await expect(builder.build(leaf, crypto, { limits: { maxVerificationAttempts: 1 } })).rejects.toMatchObject({
        code: "LIMIT_EXCEEDED",
        limit: "maxVerificationAttempts",
        message: "Cannot build a certificate chain. Limit exceeded: maxVerificationAttempts.",
      });
      expect(exportKey).toHaveBeenCalledOnce();
      expect(verify).not.toHaveBeenCalled();
      expect(ids(await builder.build(leaf, crypto, { limits: { maxVerificationAttempts: 4 } }))).toEqual(ids([leaf, issuer, root]));
    });

    it("reports depth exhaustion only when another issuer is confirmed", async () => {
      const builder = new x509.X509ChainBuilder({ certificates: [otherRoot] });
      const limits = { maxDepth: 1 };
      expect(ids(await builder.build(leaf, crypto, { limits }))).toEqual(ids([leaf]));
      builder.certificates.push(issuer);
      await expect(builder.build(leaf, crypto, { limits })).rejects.toMatchObject({ code: "LIMIT_EXCEEDED", limit: "maxDepth" });
    });

    it("charges a self-signature by its DER size and builds without certificate thumbprints", async () => {
      const builder = new x509.X509ChainBuilder({ certificates: [issuer, root] });
      const leafThumbprint = vi.spyOn(leaf, "getThumbprint");
      const issuerThumbprint = vi.spyOn(issuer, "getThumbprint");
      const rootThumbprint = vi.spyOn(root, "getThumbprint");
      const verify = vi.spyOn(root, "verify");
      const maxVerificationBytes = leaf.rawData.byteLength + 2 * (issuer.rawData.byteLength + root.rawData.byteLength);
      // Three pool entries are scanned; the root self-signature uses verification bytes only.
      const limits = { maxSearchSteps: 3, maxVerificationBytes, maxVerificationAttempts: 3 };
      expect(ids(await builder.build(leaf, crypto, { limits }))).toEqual(ids([leaf, issuer, root]));
      expect(leafThumbprint).not.toHaveBeenCalled();
      expect(issuerThumbprint).not.toHaveBeenCalled();
      expect(rootThumbprint).not.toHaveBeenCalled();
      expect(verify).toHaveBeenCalledOnce();
      await expect(builder.build(leaf, crypto, { limits: { ...limits, maxVerificationBytes: maxVerificationBytes - 1 } })).rejects.toMatchObject({
        code: "LIMIT_EXCEEDED",
        limit: "maxVerificationBytes",
      });
      await expect(builder.build(leaf, crypto, { limits: { ...limits, maxVerificationAttempts: 2 } })).rejects.toMatchObject({ code: "LIMIT_EXCEEDED", limit: "maxVerificationAttempts" });
      expect(verify).toHaveBeenCalledOnce();
    });

    it("snapshots the pool and limits before yielding", async () => {
      const certificates = [issuer, root];
      const limits = { maxDepth: 3 };
      const builder = new x509.X509ChainBuilder({ certificates });
      const pending = builder.build(leaf, crypto, { limits });
      certificates.length = 0;
      limits.maxDepth = 1;
      expect(ids(await pending)).toEqual(ids([leaf, issuer, root]));
      expect(ids(await builder.build(leaf, crypto, { limits }))).toEqual(ids([leaf]));
    });

    it("propagates the original reason before preparation and during verification", async () => {
      const certificates = [issuer];
      const slice = vi.spyOn(certificates, "slice");
      const builder = new x509.X509ChainBuilder({ certificates });
      const reason = new Error("cancelled");
      await expect(builder.build(leaf, crypto, { signal: AbortSignal.abort(reason) })).rejects.toBe(reason);
      expect(slice).not.toHaveBeenCalled();
      const controller = new AbortController();
      vi.spyOn(leaf, "verify").mockImplementationOnce(async () => {
        controller.abort(reason);
        throw new Error("interrupted verification");
      });
      await expect(builder.build(leaf, crypto, { signal: controller.signal })).rejects.toBe(reason);
    });
  });

  it.each(["build", "buildToAnchor"] as const)("keeps %s verification and budgets local to concurrent providers", async (method) => {
    const builder = new x509.X509ChainBuilder({ certificates: [issuer, root] });
    const alternateProvider: Crypto = { subtle: crypto.subtle, getRandomValues: crypto.getRandomValues.bind(crypto), randomUUID: crypto.randomUUID.bind(crypto) };
    const verify = vi.spyOn(leaf, "verify");
    const run = (provider: Crypto, limits?: x509.X509ChainSearchLimits) =>
      method === "build" ? builder.build(leaf, provider, { limits }) : builder.buildToAnchor(leaf, { trustAnchors: root, limits }, provider);
    const maxVerificationBytes = leaf.rawData.byteLength + issuer.rawData.byteLength;
    const [limited, full] = await Promise.allSettled([run(crypto, { maxVerificationBytes }), run(alternateProvider)]);
    expect(limited).toMatchObject({ status: "rejected", reason: { code: "LIMIT_EXCEEDED", limit: "maxVerificationBytes" } });
    expect(full).toEqual({ status: "fulfilled", value: new x509.X509Certificates([leaf, issuer, root]) });
    expect(verify).toHaveBeenCalledTimes(2);
    expect(verify).toHaveBeenCalledWith(expect.objectContaining({ signatureOnly: true }), crypto);
    expect(verify).toHaveBeenCalledWith(expect.objectContaining({ signatureOnly: true }), alternateProvider);
  });
});
