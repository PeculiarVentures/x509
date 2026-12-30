import { beforeAll, describe, expect, it, vi } from "vitest";
import * as x509 from "./index";

describe("X509ChainBuilder with a starting certificate from another package copy", () => {
  const crypto = x509.cryptoProvider.get();
  const algorithm = { name: "ECDSA", namedCurve: "P-256", hash: "SHA-256" };
  let root: x509.X509Certificate;
  let foreignLeaf: x509.X509Certificate;
  let foreignRoot: x509.X509Certificate;

  beforeAll(async () => {
    const [rootKeys, leafKeys] = await Promise.all([crypto.subtle.generateKey(algorithm, false, ["sign", "verify"]), crypto.subtle.generateKey(algorithm, false, ["sign", "verify"])]);
    root = await x509.X509CertificateGenerator.createSelfSigned({ name: "CN=Root", keys: rootKeys, signingAlgorithm: algorithm }, crypto);
    const leaf = await x509.X509CertificateGenerator.create(
      { subject: "CN=Leaf", issuer: root.subject, publicKey: leafKeys.publicKey, signingKey: rootKeys.privateKey, signingAlgorithm: algorithm },
      crypto,
    );

    // The static import keeps the first module instance. Reload the package for distinct certificate constructors.
    vi.resetModules();
    const otherCopy = await import("./index");
    expect(otherCopy.X509Certificate).not.toBe(x509.X509Certificate);
    foreignLeaf = new otherCopy.X509Certificate(leaf.rawData);
    foreignRoot = new otherCopy.X509Certificate(root.rawData);
  });

  function expectTextExport(path: x509.X509Certificates, ...subjects: string[]) {
    const text = path.toString("text");
    for (const subject of subjects) {
      expect(text).toContain(`Subject: ${subject}`);
    }
    expect(path.export("text")).toBe(text);
  }

  it("keeps the starting certificate in a chain built in pool order", async () => {
    const builder = new x509.X509ChainBuilder({ certificates: [root] });
    const path = await builder.build(foreignLeaf, crypto);
    expect(path).toBeInstanceOf(x509.X509Certificates);
    expect(path).toHaveLength(2);
    expectTextExport(path, "CN=Leaf", "CN=Root");
    expect(path[0]).toBe(foreignLeaf);
    expect(path[1]).toBe(root);
  });

  it("keeps the starting certificate in a chain to a trusted anchor", async () => {
    const builder = new x509.X509ChainBuilder();
    const path = await builder.buildToAnchor(foreignLeaf, { trustAnchors: root }, crypto);
    expect(path).toBeInstanceOf(x509.X509Certificates);
    expect(path).toHaveLength(2);
    expectTextExport(path, "CN=Leaf", "CN=Root");
    expect(path[0]).toBe(foreignLeaf);
    expect(path[1]).toBe(root);
  });

  it("keeps a self-signed starting certificate", async () => {
    const path = await new x509.X509ChainBuilder().build(foreignRoot, crypto);
    expect(path).toBeInstanceOf(x509.X509Certificates);
    expect(path).toHaveLength(1);
    expectTextExport(path, "CN=Root");
    expect(path[0]).toBe(foreignRoot);
  });

  it("keeps an already-trusted starting certificate instead of its DER-identical anchor", async () => {
    const path = await new x509.X509ChainBuilder().buildToAnchor(foreignRoot, { trustAnchors: root }, crypto);
    expect(path).toBeInstanceOf(x509.X509Certificates);
    expect(path).toHaveLength(1);
    expectTextExport(path, "CN=Root");
    expect(path[0]).toBe(foreignRoot);
  });
});
