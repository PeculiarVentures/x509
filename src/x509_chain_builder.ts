import { AsnConvert } from "@peculiar/asn1-schema";
import * as asn1X509 from "@peculiar/asn1-x509";
import { equal, hex, isBufferSource } from "@peculiar/utils";
import type { AuthorityKeyIdentifierExtension, SubjectKeyIdentifierExtension } from "./extensions";
import { Name } from "./name";
import { cryptoProvider } from "./provider";
import { selfProducedParseOptions } from "./utils";
import type { X509Certificate } from "./x509_cert";
import { X509Certificates } from "./x509_certs";

export interface X509ChainBuilderParams {
  certificates?: X509Certificate[];
}

/** Resource limits for a single search to an explicitly trusted certificate. */
export interface X509ChainSearchLimits {
  /** Maximum certificates in a path, including the starting certificate and anchor. Default: 16. */
  maxDepth?: number;
  /** Maximum child/issuer pairs considered, including cache hits and rejected pairs. Default: 10,000. */
  maxSearchSteps?: number;
}

/** Options for {@link X509ChainBuilder.buildToAnchor}. */
export interface X509ChainBuildToAnchorParams {
  /** One or more trusted endpoint certificates, matched by their complete DER encoding. Must not be empty. */
  trustAnchors: X509Certificate | readonly X509Certificate[];
  /** Overrides for {@link X509ChainBuilder.defaultLimits}. These do not bound input parsing or pool preparation. */
  limits?: X509ChainSearchLimits;
  /** Cooperative cancellation, checked during preparation and between search operations. */
  signal?: AbortSignal;
  /**
   * Skip issuers, trust anchors included, whose Basic Constraints have cA=false, whose Key Usage lacks keyCertSign,
   * or that can't be parsed for this check within the default ASN.1 limits. Issuers without these extensions are
   * still used, and path length constraints aren't checked. Default: false.
   */
  checkIssuerConstraints?: boolean;
}

/** One rejected connection or exhausted certificate encountered during a chain search. */
export interface X509ChainRejection {
  /** Certificate whose issuer was being sought. */
  certificate: X509Certificate;
  /** Candidate issuer, when the event concerns a connection. */
  candidate?: X509Certificate;
  /** Why the connection or branch could not be used. NO_ISSUER means no same-name issuer candidates exist. */
  reason: "NO_ISSUER" | "SIGNATURE_INVALID" | "VERIFICATION_ERROR" | "CYCLE" | "DEPTH";
  /** For VERIFICATION_ERROR, the original verification exception or an Error describing an issuer constraint rejection. */
  cause?: unknown;
}

/** Named parameters for constructing an {@link X509ChainBuildError}. */
export type X509ChainBuildErrorParams = {
  /** Recorded rejection events. Defaults to an empty list; at most 64 events are retained. */
  rejections?: readonly X509ChainRejection[];
  /** Whether additional rejection events were omitted. Default: false. */
  rejectionsTruncated?: boolean;
} & (
  | {
      /** All available branches were exhausted without a confirmed path. */
      code: "NO_PATH";
      /** An exhausted search has no limiting constraint. */
      limit?: never;
    }
  | {
      /** A resource limit prevented the search from completing. */
      code: "LIMIT_EXCEEDED";
      /** Resource limit that prevented completion. */
      limit: keyof X509ChainSearchLimits;
    }
);

/** A completed search without a confirmed path, or a search stopped by a resource limit. */
export class X509ChainBuildError extends Error {
  /** NO_PATH means all available branches were exhausted; LIMIT_EXCEEDED leaves existence of a path unknown. */
  public readonly code: "NO_PATH" | "LIMIT_EXCEEDED";
  /** Limit that prevented completion, present only for LIMIT_EXCEEDED. */
  public readonly limit?: keyof X509ChainSearchLimits;
  /** First 64 rejection events, in deterministic traversal order. */
  public readonly rejections: readonly X509ChainRejection[];
  /** Whether further rejection events were omitted. */
  public readonly rejectionsTruncated: boolean;

  /**
   * Creates a chain search error.
   * @param params Search outcome, optional diagnostics, and the resource limit that stopped the search
   */
  public constructor(params: X509ChainBuildErrorParams) {
    const { code, rejections = [], rejectionsTruncated = false, limit } = params;
    super(code === "NO_PATH" ? "Cannot build a certificate chain to a trusted anchor. No path found." : `Cannot build a certificate chain to a trusted anchor. Limit exceeded: ${limit}.`);
    this.name = "X509ChainBuildError";
    this.code = code;
    this.limit = limit;
    this.rejections = Object.freeze(rejections.slice(0, 64).map((item) => Object.freeze({ ...item })));
    this.rejectionsTruncated = rejectionsTruncated || rejections.length > 64;
  }
}

/** Returns the key that finds issuers: it is the same for names that match by RFC 5280 section 7.1. */
function getNameKey(certificate: X509Certificate, field: "subject" | "issuer"): string {
  const name = certificate[`${field}Name`] as Name | undefined;
  if (name instanceof Name) {
    return name.matchingKey;
  }

  // A certificate from another package copy has a different Name class, so read the name from its DER.
  // That copy has already applied its own parse limits.
  const { tbsCertificate } = AsnConvert.parse(certificate.rawData, asn1X509.Certificate, selfProducedParseOptions);
  return new Name(tbsCertificate[field]).matchingKey;
}

/** Returns `false` if Basic Constraints or Key Usage is present and rules out signing certificates, or parsing fails. */
function canSignCertificates(certificate: X509Certificate): boolean {
  try {
    // The candidate isn't verified yet, so keep the default ASN.1 limits for the certificate and both values.
    const { tbsCertificate } = AsnConvert.parse(certificate.rawData, asn1X509.Certificate);
    for (const { extnID, extnValue } of tbsCertificate.extensions ?? []) {
      if (extnID === asn1X509.id_ce_basicConstraints) {
        if (!AsnConvert.parse(extnValue, asn1X509.BasicConstraints).cA) {
          return false;
        }
      } else if (extnID === asn1X509.id_ce_keyUsage) {
        // keyCertSign is bit 5, counting from the most significant bit. Not toNumber(): it rounds long values.
        const { value, unusedBits } = AsnConvert.parse(extnValue, asn1X509.KeyUsage);
        if (value.byteLength * 8 - unusedBits <= 5 || !(new Uint8Array(value)[0] & 0x04)) {
          return false;
        }
      }
    }
    return true;
  } catch {
    return false;
  }
}

/**
 * Represents a chain-building engine for X509Certificate certificates
 * @example
 * ```js
 * const chain = new x509.X509ChainBuilder({
 *   certificates: [
 *     new x509.X509Certificate(raw1),
 *     new x509.X509Certificate(raw2),
 *     // ...
 *     new x509.X509Certificate(rawN),
 *   ],
 * });
 *
 * const cert = x509.X509Certificate(raw);
 * const items = await chain.build(cert);
 * ```
 */
export class X509ChainBuilder {
  /** Frozen defaults for buildToAnchor(); existing build() calls do not use these limits. */
  public static readonly defaultLimits: Readonly<Required<X509ChainSearchLimits>> = Object.freeze({ maxDepth: 16, maxSearchSteps: 10_000 });

  public certificates: X509Certificate[] = [];

  public constructor(params: X509ChainBuilderParams = {}) {
    if (params.certificates) {
      this.certificates = params.certificates;
    }
  }

  public async build(cert: X509Certificate, crypto = cryptoProvider.get()) {
    const chain = new X509Certificates([cert]);

    let current: X509Certificate | null = cert;
    // eslint-disable-next-line no-cond-assign
    while ((current = await this.findIssuer(current, crypto))) {
      // check out circular dependency
      const thumbprint = await current.getThumbprint(crypto);
      for (const item of chain) {
        const thumbprint2 = await item.getThumbprint(crypto);
        if (equal(thumbprint, thumbprint2)) {
          throw new Error("Cannot build a certificate chain. Circular dependency.");
        }
      }

      chain.push(current);
    }

    return chain;
  }

  /**
   * Finds a signature-verified path from cert to any explicitly trusted anchor, including both endpoints.
   * Searches alternative branches in deterministic depth-first order: anchors, AKI/SKI matches, then other
   * same-name issuers, with complete DER as the tie-breaker. Identifiers are hints, not hard constraints.
   * Determinism applies to the DER path; DER-identical objects are represented by the first instance added.
   * Subject and issuer names are matched by the rules of RFC 5280 section 7.1.
   * Does not validate dates, CA constraints, usage, policies, or revocation, except for the issuer checks that
   * {@link X509ChainBuildToAnchorParams.checkIssuerConstraints} turns on. Partial paths are never returned.
   * @param cert Starting certificate
   * @param params Trusted endpoints and options for issuer constraints, resource limits, and cancellation
   * @param crypto WebCrypto provider. Default is from CryptoProvider
   * @throws {@link X509ChainBuildError} when no confirmed path is found or a limit prevents completion
   * @throws {@link TypeError} for missing, empty, or malformed anchors; {@link RangeError} for invalid limits
   * @throws The signal's reason on cancellation. An in-flight WebCrypto operation is not interrupted.
   */
  public async buildToAnchor(cert: X509Certificate, params: X509ChainBuildToAnchorParams, crypto = cryptoProvider.get()): Promise<X509Certificates> {
    // Snapshot the mutable pool before the first await. Anchors and budgets belong only to this call.
    return buildChainToAnchor(cert, this.certificates.slice(), params, crypto);
  }

  private async findIssuer(cert: X509Certificate, crypto = cryptoProvider.get()) {
    // Not cert.isSelfSigned(): in a certificate from an older package copy it compares the names in another way
    const issuerKey = getNameKey(cert, "issuer");
    if (!(getNameKey(cert, "subject") === issuerKey && (await cert.verify({ signatureOnly: true }, crypto)))) {
      const akiExt = cert.getExtension<AuthorityKeyIdentifierExtension>(asn1X509.id_ce_authorityKeyIdentifier);
      for (const item of this.certificates) {
        if (getNameKey(item, "subject") !== issuerKey) {
          continue;
        }

        if (akiExt) {
          if (akiExt.keyId) {
            const skiExt = item.getExtension<SubjectKeyIdentifierExtension>(asn1X509.id_ce_subjectKeyIdentifier);
            if (skiExt && skiExt.keyId !== akiExt.keyId) {
              continue;
            }
          } else if (akiExt.certId) {
            const sanExt = item.getExtension<SubjectKeyIdentifierExtension>(asn1X509.id_ce_subjectAltName);
            if (sanExt && !(akiExt.certId.serialNumber === item.serialNumber && equal(AsnConvert.serialize(akiExt.certId.name), AsnConvert.serialize(sanExt)))) {
              continue;
            }
          }
        }
        try {
          const algorithm = {
            ...item.publicKey.algorithm,
            ...cert.signatureAlgorithm,
          };
          const publicKey = await item.publicKey.export(algorithm, ["verify"], crypto);
          const ok = await cert.verify(
            {
              publicKey,
              signatureOnly: true,
            },
            crypto,
          );
          if (!ok) {
            continue;
          }
        } catch {
          continue;
        }

        return item;
      }
    }

    return null;
  }
}

interface ChainSearchNode {
  certificate: X509Certificate;
  id: string;
  anchor: boolean;
  aki?: string;
  ski?: string;
  canSignCertificates?: boolean;
}

type ChainVerification = { ok: true } | { ok: false; reason: "SIGNATURE_INVALID" | "VERIFICATION_ERROR"; cause?: unknown };

interface ChainSearchFrame {
  node: ChainSearchNode;
  candidates: ChainSearchNode[];
  next: number;
}

function isChainCertificate(value: unknown): value is X509Certificate {
  if (!value || typeof value !== "object") {
    return false;
  }
  // Check the public protocol, not constructor identity: another package copy can supply certificates too.
  const certificate = value as Partial<X509Certificate>;
  const hasMember = (name: keyof X509Certificate, accepts: (member: unknown) => boolean) => {
    for (let owner: object | null = value; owner; owner = Object.getPrototypeOf(owner)) {
      const descriptor = Object.getOwnPropertyDescriptor(owner, name);
      if (descriptor) {
        // Real certificate accessors are lazy; reading an algorithm here would require support for it.
        return typeof descriptor.get === "function" || ("value" in descriptor && accepts(descriptor.value));
      }
    }
    return false;
  };
  return (
    isBufferSource(certificate.rawData) &&
    typeof certificate.getExtension === "function" &&
    typeof certificate.verify === "function" &&
    hasMember("subject", (member) => typeof member === "string") &&
    hasMember("issuer", (member) => typeof member === "string") &&
    hasMember("publicKey", (member) => !!member && typeof member === "object" && "export" in member && typeof member.export === "function") &&
    hasMember("signatureAlgorithm", (member) => !!member && typeof member === "object")
  );
}

/* eslint-disable no-await-in-loop -- Preparation checkpoints and budgeted depth-first traversal must run sequentially. */
async function buildChainToAnchor(cert: X509Certificate, certificates: readonly X509Certificate[], params: X509ChainBuildToAnchorParams, crypto: Crypto): Promise<X509Certificates> {
  const input: unknown = params?.trustAnchors;
  if (input == null || (Array.isArray(input) && !input.length)) {
    throw new TypeError("At least one trust anchor is required.");
  }
  const anchors: readonly unknown[] = Array.isArray(input) ? input.slice() : [input];

  const limits = { ...X509ChainBuilder.defaultLimits };
  for (const name of ["maxDepth", "maxSearchSteps"] as const) {
    const value = params.limits?.[name];
    if (value !== undefined) {
      if (!Number.isSafeInteger(value) || value <= 0) {
        throw new RangeError(`${name} must be a positive safe integer.`);
      }
      limits[name] = value;
    }
  }

  const signal = params.signal;
  const checkIssuerConstraints = params.checkIssuerConstraints ?? false;
  let work = 0;
  const checkpoint = async () => {
    signal?.throwIfAborted();
    // Yield a task, rather than only a microtask, so timers/UI can abort even during cache-only traversal.
    if (signal && ++work % 64 === 0) {
      await new Promise<void>((resolve) => setTimeout(resolve, 0));
      signal.throwIfAborted();
    }
  };
  signal?.throwIfAborted();

  const nodes = new Map<string, ChainSearchNode>();
  const add = (certificate: X509Certificate, anchor = false) => {
    // Hex preserves bytewise DER ordering and exact identity, without a hash collision assumption.
    const id = hex.encode(certificate.rawData);
    let node = nodes.get(id);
    if (!node) {
      node = { certificate, id, anchor };
      nodes.set(id, node);
    } else if (anchor) {
      node.anchor = true;
    }
    return node;
  };

  const start = add(cert);
  for (const [index, anchor] of anchors.entries()) {
    await checkpoint();
    signal?.throwIfAborted();
    if (!isChainCertificate(anchor)) {
      throw new TypeError(`trustAnchors[${index}] must be an X509Certificate.`);
    }
    add(anchor, true);
  }
  if (start.anchor) {
    signal?.throwIfAborted();
    return new X509Certificates([cert]);
  }
  for (const certificate of certificates) {
    await checkpoint();
    add(certificate);
  }

  const bySubject = new Map<string, ChainSearchNode[]>();
  for (const node of nodes.values()) {
    await checkpoint();
    // Identifier extensions only rank candidates. A malformed hint must not prevent signature-based search.
    try {
      node.aki = node.certificate.getExtension<AuthorityKeyIdentifierExtension>(asn1X509.id_ce_authorityKeyIdentifier)?.keyId;
      node.ski = node.certificate.getExtension<SubjectKeyIdentifierExtension>(asn1X509.id_ce_subjectKeyIdentifier)?.keyId;
    } catch {
      // Full extension validation is outside the chain builder's contract.
    }
    const subject = getNameKey(node.certificate, "subject");
    const group = bySubject.get(subject);
    if (group) {
      group.push(node);
    } else {
      bySubject.set(subject, [node]);
    }
  }

  const candidates = new Map<ChainSearchNode, ChainSearchNode[]>();
  const frame = (node: ChainSearchNode): ChainSearchFrame => {
    let issuers = candidates.get(node);
    if (!issuers) {
      const priority = (issuer: ChainSearchNode) => (issuer.anchor ? 0 : node.aki && node.aki === issuer.ski ? 1 : 2);
      issuers = (bySubject.get(getNameKey(node.certificate, "issuer")) || []).slice().sort((a, b) => priority(a) - priority(b) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
      candidates.set(node, issuers);
    }
    return { node, candidates: issuers, next: 0 };
  };

  const rejections: X509ChainRejection[] = [];
  let truncated = false;
  const reject = (event: X509ChainRejection) => {
    if (rejections.length < 64) {
      rejections.push(event);
    } else {
      truncated = true;
    }
  };
  const failure = (limit?: keyof X509ChainSearchLimits) =>
    new X509ChainBuildError(limit ? { code: "LIMIT_EXCEEDED", limit, rejections, rejectionsTruncated: truncated } : { code: "NO_PATH", rejections, rejectionsTruncated: truncated });
  const verified = new Map<ChainSearchNode, Map<ChainSearchNode, ChainVerification>>();
  const verify = async (child: ChainSearchNode, issuer: ChainSearchNode): Promise<ChainVerification> => {
    let cache = verified.get(child);
    if (!cache) {
      cache = new Map();
      verified.set(child, cache);
    }
    let result = cache.get(issuer);
    if (!result) {
      try {
        const algorithm = { ...issuer.certificate.publicKey.algorithm, ...child.certificate.signatureAlgorithm };
        const publicKey = await issuer.certificate.publicKey.export(algorithm, ["verify"], crypto);
        signal?.throwIfAborted();
        const ok = await child.certificate.verify({ publicKey, signatureOnly: true }, crypto);
        result = ok ? { ok: true } : { ok: false, reason: "SIGNATURE_INVALID" };
      } catch (cause) {
        signal?.throwIfAborted();
        result = { ok: false, reason: "VERIFICATION_ERROR", cause };
      }
      signal?.throwIfAborted();
      cache.set(issuer, result);
    }
    return result;
  };

  const path = [start];
  const active = new Set(path);
  const stack = [frame(start)];
  let steps = 0;
  let depthExceeded = false;
  while (stack.length) {
    await checkpoint();
    signal?.throwIfAborted();
    const current = stack[stack.length - 1];
    if (current.next === current.candidates.length) {
      if (!current.candidates.length) {
        reject({ certificate: current.node.certificate, reason: "NO_ISSUER" });
      }
      stack.pop();
      active.delete(current.node);
      path.pop();
      continue;
    }
    if (steps === limits.maxSearchSteps) {
      throw failure("maxSearchSteps");
    }
    steps++;
    const issuer = current.candidates[current.next++];
    const event = { certificate: current.node.certificate, candidate: issuer.certificate };
    if (active.has(issuer)) {
      reject({ ...event, reason: "CYCLE" });
      continue;
    }
    if (checkIssuerConstraints && !(issuer.canSignCertificates ??= canSignCertificates(issuer.certificate))) {
      reject({ ...event, reason: "VERIFICATION_ERROR", cause: new Error("Candidate issuer does not satisfy Basic Constraints or Key Usage requirements.") });
      continue;
    }
    const result = await verify(current.node, issuer);
    signal?.throwIfAborted();
    if (!result.ok) {
      reject({ ...event, reason: result.reason, cause: result.cause });
      continue;
    }
    if (path.length === limits.maxDepth) {
      depthExceeded = true;
      reject({ ...event, reason: "DEPTH" });
      continue;
    }
    path.push(issuer);
    if (issuer.anchor) {
      return new X509Certificates(path.map((node) => node.certificate));
    }
    active.add(issuer);
    stack.push(frame(issuer));
  }

  throw failure(depthExceeded ? "maxDepth" : undefined);
}
/* eslint-enable no-await-in-loop */
