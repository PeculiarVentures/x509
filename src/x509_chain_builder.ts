import { AsnConvert } from "@peculiar/asn1-schema";
import * as asn1X509 from "@peculiar/asn1-x509";
import { hex, isBufferSource } from "@peculiar/utils";
import type { Extension } from "./extension";
import type { AuthorityKeyIdentifierExtension, SubjectKeyIdentifierExtension } from "./extensions";
import { ExtensionFactory } from "./extensions/extension_factory";
import { Name } from "./name";
import { cryptoProvider } from "./provider";
import type { ParseOptions } from "./types";
import { getCertificateSerialNumber } from "./utils";
import { getCertificateChainData, X509Certificate } from "./x509_cert";
import { X509Certificates } from "./x509_certs";

export interface X509ChainBuilderParams {
  certificates?: X509Certificate[];
}

/** Resource limits for a single chain build. */
export interface X509ChainSearchLimits {
  /** Maximum certificates in a path, including the starting certificate and any anchor. Default: 16. */
  maxDepth?: number;
  /** Maximum issuer entries examined by build(), or same-name child/issuer pairs considered by buildToAnchor(), including rejections and cache hits. Default: 10,000. */
  maxSearchSteps?: number;
  /** Maximum input certificates, including the start and every pool and anchor entry. Duplicates count. Default: 1,024. */
  maxCertificates?: number;
  /** Maximum total encoded bytes across the same inputs counted by maxCertificates. Default: 4 MiB. */
  maxTotalBytes?: number;
  /** Maximum cumulative encoded bytes of the child and issuer in uncached verification attempts. Self-signature attempts count one certificate. Default: 64 MiB. */
  maxVerificationBytes?: number;
  /** Maximum uncached signature verification attempts, including self-signature checks and failed key imports. Default: 128. */
  maxVerificationAttempts?: number;
}

/** Options for {@link X509ChainBuilder.build} and {@link X509ChainBuilder.buildToAnchor}. */
export interface X509ChainBuildParams {
  /** Overrides for {@link X509ChainBuilder.defaultLimits}. Each limit must be a positive safe integer. */
  limits?: X509ChainSearchLimits;
  /** Cooperative cancellation, checked during preparation and between search operations. */
  signal?: AbortSignal;
}

/** Options for {@link X509ChainBuilder.buildToAnchor}. */
export interface X509ChainBuildToAnchorParams extends X509ChainBuildParams {
  /** One or more trusted endpoint certificates, matched by their complete DER encoding. Must not be empty. */
  trustAnchors: X509Certificate | readonly X509Certificate[];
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

type CertificateNameField = "subject" | "issuer";
type ChainExtensionResult = { extension: Extension | null } | { error: unknown };
type ForeignCertificateResult = { tbs: asn1X509.TBSCertificate } | { error: Error };

interface ChainExtensionWrapper {
  wrapper?: asn1X509.Extension;
  parseOptions?: ParseOptions;
}

interface ChainCertificateData {
  rawData: BufferSource;
  keys: Partial<Record<CertificateNameField, string>>;
  foreignCertificate?: ForeignCertificateResult;
  extensionWrappers?: Map<string, ChainExtensionWrapper>;
  extensions?: Map<string, ChainExtensionResult>;
}

function monotonicTime(): number {
  return globalThis.performance?.now?.() ?? 0;
}

function capParseLimit(limit: number | undefined, maximum: number): number {
  return limit !== undefined && limit < maximum ? limit : maximum;
}

function chainExtensionParseOptions(options?: ParseOptions): ParseOptions {
  const berOptions = options?.berOptions;
  // Match the ASN.1 parser's default limits unless the caller supplied stricter ones.
  return {
    berOptions: {
      ...berOptions,
      maxDepth: capParseLimit(berOptions?.maxDepth, 100),
      maxNodes: capParseLimit(berOptions?.maxNodes, 10_000),
      maxContentLength: capParseLimit(berOptions?.maxContentLength, 16 * 1024 * 1024),
      parseEmbedded: false,
    },
  };
}

class ChainBuildContext {
  public readonly limits = { ...X509ChainBuilder.defaultLimits };
  public readonly signal?: AbortSignal;
  private readonly inputs = new Map<X509Certificate, ChainCertificateData>();
  private remainingBytes: number;
  private remainingVerificationBytes: number;
  private remainingVerificationAttempts: number;
  private steps = 0;
  private work = 0;
  private sliceStartedAt = monotonicTime();

  public constructor(
    params: X509ChainBuildParams,
    private readonly legacy = false,
  ) {
    this.signal = params.signal;
    this.signal?.throwIfAborted();
    for (const name of ["maxDepth", "maxSearchSteps", "maxCertificates", "maxTotalBytes", "maxVerificationBytes", "maxVerificationAttempts"] as const) {
      const value = params.limits?.[name];
      if (value !== undefined) {
        if (!Number.isSafeInteger(value) || value <= 0) {
          throw new RangeError(`${name} must be a positive safe integer.`);
        }
        this.limits[name] = value;
      }
    }
    this.remainingBytes = this.limits.maxTotalBytes;
    this.remainingVerificationBytes = this.limits.maxVerificationBytes;
    this.remainingVerificationAttempts = this.limits.maxVerificationAttempts;
  }

  public limitExceeded(limit: keyof X509ChainSearchLimits): X509ChainBuildError {
    const error = new X509ChainBuildError({ code: "LIMIT_EXCEEDED", limit });
    if (this.legacy) {
      error.message = `Cannot build a certificate chain. Limit exceeded: ${limit}.`;
    }
    return error;
  }

  public checkCertificateCount(count: number): void {
    this.signal?.throwIfAborted();
    if (count > this.limits.maxCertificates) {
      throw this.limitExceeded("maxCertificates");
    }
  }

  public get hasSearchSteps(): boolean {
    return this.steps < this.limits.maxSearchSteps;
  }

  public takeStep(): boolean {
    if (!this.hasSearchSteps) {
      return false;
    }
    this.steps++;
    return true;
  }

  public checkpoint(): Promise<void> | undefined {
    this.signal?.throwIfAborted();
    // Yield to timers and the UI periodically, even if all verification results are cached.
    const elapsed = monotonicTime() - this.sliceStartedAt;
    if (++this.work === (this.signal ? 64 : 512) || elapsed >= 10) {
      this.work = 0;
      return new Promise<void>((resolve) => setTimeout(resolve, 0)).then(() => {
        this.signal?.throwIfAborted();
        this.sliceStartedAt = monotonicTime();
      });
    }
    return this.signal ? Promise.resolve() : undefined;
  }

  public charge(certificate: X509Certificate, rawData?: BufferSource): void {
    this.signal?.throwIfAborted();
    const data = this.inputs.get(certificate);
    rawData ??= data?.rawData ?? certificate.rawData;
    this.signal?.throwIfAborted();
    if (rawData.byteLength > this.remainingBytes) {
      throw this.limitExceeded("maxTotalBytes");
    }
    this.remainingBytes -= rawData.byteLength;
    if (!data) {
      this.inputs.set(certificate, { rawData, keys: {} });
    }
  }

  public getRawData(certificate: X509Certificate): BufferSource {
    return this.inputs.get(certificate)!.rawData;
  }

  public chargeVerification(child: X509Certificate, issuer?: X509Certificate): "maxVerificationAttempts" | "maxVerificationBytes" | undefined {
    this.signal?.throwIfAborted();
    if (!this.remainingVerificationAttempts) {
      return "maxVerificationAttempts";
    }
    const bytes = this.getRawData(child).byteLength + (issuer ? this.getRawData(issuer).byteLength : 0);
    if (bytes > this.remainingVerificationBytes) {
      return "maxVerificationBytes";
    }
    this.remainingVerificationAttempts--;
    this.remainingVerificationBytes -= bytes;
  }

  private readForeignCertificate(data: ChainCertificateData): ForeignCertificateResult {
    if (!data.foreignCertificate) {
      try {
        data.foreignCertificate = { tbs: AsnConvert.parse(data.rawData, asn1X509.Certificate, { berOptions: { parseEmbedded: false } }).tbsCertificate };
      } catch (error) {
        this.signal?.throwIfAborted();
        if (!(error instanceof Error) || error.name === "X509ChainBuildError" || error.name === "AbortError") {
          throw error;
        }
        data.foreignCertificate = { error };
      }
    }
    this.signal?.throwIfAborted();
    return data.foreignCertificate;
  }

  private getForeignTbs(data: ChainCertificateData): asn1X509.TBSCertificate {
    const result = this.readForeignCertificate(data);
    if ("error" in result) {
      throw result.error;
    }
    return result.tbs;
  }

  public canReadPoolCertificate(certificate: X509Certificate): boolean {
    return certificate instanceof X509Certificate || "tbs" in this.readForeignCertificate(this.inputs.get(certificate)!);
  }

  /** Returns the name comparison key used to find issuers. */
  public getNameKey(certificate: X509Certificate, field: CertificateNameField): string {
    const data = this.inputs.get(certificate)!;
    const key = data.keys[field];
    if (key !== undefined) {
      return key;
    }

    const localName = certificate instanceof X509Certificate ? certificate[`${field}Name`] : undefined;
    const name = localName instanceof Name ? localName : new Name(this.getForeignTbs(data)[field]);
    return (data.keys[field] = name.matchingKey);
  }

  public findExtension(certificate: X509Certificate, oid: string): ChainExtensionWrapper {
    const data = this.inputs.get(certificate)!;
    const cache = (data.extensionWrappers ??= new Map());
    let result = cache.get(oid);
    if (!result) {
      const source = certificate instanceof X509Certificate ? getCertificateChainData(certificate) : { extensions: this.getForeignTbs(data).extensions };
      result = { wrapper: source.extensions?.find(({ extnID }) => extnID === oid), parseOptions: source.parseOptions };
      cache.set(oid, result);
    }
    return result;
  }

  public getExtension<T extends Extension>(certificate: X509Certificate, oid: string): T | null {
    const data = this.inputs.get(certificate)!;
    const cache = (data.extensions ??= new Map());
    let result = cache.get(oid);
    if (!result) {
      try {
        const { wrapper, parseOptions } = this.findExtension(certificate, oid);
        result = { extension: wrapper ? ExtensionFactory.create(AsnConvert.serialize(wrapper), chainExtensionParseOptions(parseOptions)) : null };
      } catch (error) {
        result = { error };
      }
      cache.set(oid, result);
    }
    if ("error" in result) {
      throw result.error;
    }
    return result.extension as T | null;
  }
}

/** Returns `false` if Basic Constraints or Key Usage is present and rules out signing certificates, or parsing fails. */
function canSignCertificates(rawData: BufferSource): boolean {
  try {
    // The candidate isn't verified yet, so keep the default ASN.1 limits for the certificate and both values.
    const { tbsCertificate } = AsnConvert.parse(rawData, asn1X509.Certificate);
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
  /** Frozen defaults shared by build() and buildToAnchor(). */
  public static readonly defaultLimits: Readonly<Required<X509ChainSearchLimits>> = Object.freeze({
    maxDepth: 16,
    maxSearchSteps: 10_000,
    maxCertificates: 1_024,
    maxTotalBytes: 4 * 1024 * 1024,
    maxVerificationBytes: 64 * 1024 * 1024,
    maxVerificationAttempts: 128,
  });

  public certificates: X509Certificate[] = [];

  public constructor(params: X509ChainBuilderParams = {}) {
    if (params.certificates) {
      this.certificates = params.certificates;
    }
  }

  /**
   * Follows the first signature-verified issuer at each step in pool order. If the authority key identifier has no key
   * identifier but names the issuer certificate by its issuer and serial number, that certificate comes first.
   * Returns the chain found when the current certificate is self-signed or its issuer cannot be found.
   * @param cert Starting certificate
   * @param crypto WebCrypto provider. Default is from CryptoProvider
   * @param params Resource limits and cancellation
   * @throws {@link X509ChainBuildError} when a resource limit prevents completion
   * @throws The signal's reason on cancellation. An in-flight WebCrypto operation is not interrupted.
   */
  public async build(cert: X509Certificate, crypto = cryptoProvider.get(), params: X509ChainBuildParams = {}): Promise<X509Certificates> {
    const context = new ChainBuildContext(params, true);
    const certificates = this.certificates;
    context.checkCertificateCount(1 + certificates.length);
    return buildChain(cert, certificates.slice(), context, crypto);
  }

  /**
   * Finds a signature-verified path from cert to any explicitly trusted anchor, including both endpoints.
   * Searches alternative branches in deterministic depth-first order. Same-name anchors come first.
   * When the child has a usable AKI key identifier, matching SKIs rank ahead of absent or unreadable SKIs,
   * followed by mismatched SKIs. Complete DER breaks ties. Identifiers only rank candidates.
   * Determinism applies to the DER path; DER-identical objects are represented by the first instance added.
   * Both build methods match subject and issuer names using RFC 5280 section 7.1, with exact comparison for case-ignore
   * values longer than 1024 UTF-16 code units.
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
    const input: unknown = params?.trustAnchors;
    if (input == null || (Array.isArray(input) && !input.length)) {
      throw new TypeError("At least one trust anchor is required.");
    }
    const context = new ChainBuildContext(params);
    const certificates = this.certificates;
    context.checkCertificateCount(1 + certificates.length + (Array.isArray(input) ? input.length : 1));
    // Snapshot the mutable arrays and options before the first await.
    const anchors = Array.isArray(input) ? input.slice() : [input];
    return buildChainToAnchor(cert, certificates.slice(), anchors, params.checkIssuerConstraints ?? false, context, crypto);
  }
}

/* eslint-disable no-await-in-loop -- Preparation and budgeted traversal must run sequentially. */
async function chargeInputs(cert: X509Certificate, certificates: readonly X509Certificate[], context: ChainBuildContext, anchors: readonly unknown[] = []): Promise<X509Certificate[]> {
  const { signal } = context;
  const trusted: X509Certificate[] = [];
  context.charge(cert);
  for (const [index, anchor] of anchors.entries()) {
    const pause = context.checkpoint();
    if (pause) {
      await pause;
      signal?.throwIfAborted();
    }
    if (!isChainCertificate(anchor)) {
      throw new TypeError(`trustAnchors[${index}] must be an X509Certificate.`);
    }
    const rawData = anchor.rawData;
    if (!isBufferSource(rawData)) {
      throw new TypeError(`trustAnchors[${index}] must be an X509Certificate.`);
    }
    context.charge(anchor, rawData);
    trusted.push(anchor);
  }
  for (const certificate of certificates) {
    const pause = context.checkpoint();
    if (pause) {
      await pause;
    }
    context.charge(certificate);
  }
  return trusted;
}

async function buildChain(cert: X509Certificate, certificates: readonly X509Certificate[], context: ChainBuildContext, crypto: Crypto): Promise<X509Certificates> {
  await chargeInputs(cert, certificates, context);
  const { limits, signal } = context;
  signal?.throwIfAborted();
  const chain = new X509Certificates([cert]);
  const visited = new Set([hex.encode(context.getRawData(cert))]);
  let depth = 1;
  let current = cert;
  for (;;) {
    const issuer = await findIssuer(current, certificates, context, crypto);
    signal?.throwIfAborted();
    if (!issuer) {
      return chain;
    }
    const id = hex.encode(context.getRawData(issuer));
    if (visited.has(id)) {
      throw new Error("Cannot build a certificate chain. Circular dependency.");
    }
    if (depth === limits.maxDepth) {
      throw context.limitExceeded("maxDepth");
    }
    visited.add(id);
    chain.push(issuer);
    current = issuer;
    depth++;
  }
}

async function findIssuer(cert: X509Certificate, certificates: readonly X509Certificate[], context: ChainBuildContext, crypto: Crypto): Promise<X509Certificate | null> {
  const { signal } = context;
  // Older certificate implementations may compare names differently in isSelfSigned().
  const issuerKey = context.getNameKey(cert, "issuer");
  if (context.getNameKey(cert, "subject") === issuerKey) {
    const limit = context.chargeVerification(cert);
    if (limit) {
      throw context.limitExceeded(limit);
    }
    try {
      if (await cert.verify({ signatureOnly: true }, crypto)) {
        return null;
      }
    } finally {
      signal?.throwIfAborted();
    }
  }

  const akiExt = context.getExtension<AuthorityKeyIdentifierExtension>(cert, asn1X509.id_ce_authorityKeyIdentifier);
  const matchesIssuerIdentifier = akiExt && !akiExt.keyId && akiExt.certId ? getIssuerIdentifierMatcher(cert, context) : undefined;
  const isIssuer = async (item: X509Certificate): Promise<boolean> => {
    const limit = context.chargeVerification(cert, item);
    if (limit) {
      throw context.limitExceeded(limit);
    }
    return (await verifyConnection(cert, item, crypto, signal)).ok;
  };
  const others: X509Certificate[] = [];
  for (const item of certificates) {
    const pause = context.checkpoint();
    if (pause) {
      await pause;
      signal?.throwIfAborted();
    }
    if (!context.takeStep()) {
      throw context.limitExceeded("maxSearchSteps");
    }
    if (!context.canReadPoolCertificate(item) || context.getNameKey(item, "subject") !== issuerKey) {
      continue;
    }

    if (akiExt?.keyId) {
      const skiExt = context.getExtension<SubjectKeyIdentifierExtension>(item, asn1X509.id_ce_subjectKeyIdentifier);
      if (skiExt && skiExt.keyId !== akiExt.keyId) {
        continue;
      }
    } else if (matchesIssuerIdentifier && !matchesIssuerIdentifier(item)) {
      // Not a rejection: a renewed issuer certificate can keep the key and have another serial number.
      others.push(item);
      continue;
    }
    if (await isIssuer(item)) {
      return item;
    }
  }
  for (const item of others) {
    if (await isIssuer(item)) {
      return item;
    }
  }

  return null;
}

/**
 * Returns a function that checks if a certificate is the one that authorityCertIssuer and authorityCertSerialNumber name.
 * RFC 5280 section 4.2.1.1: they are the issuer name and the serial number of the issuer's certificate.
 */
function getIssuerIdentifierMatcher(cert: X509Certificate, context: ChainBuildContext): ((issuer: X509Certificate) => boolean) | undefined {
  const { wrapper, parseOptions } = context.findExtension(cert, asn1X509.id_ce_authorityKeyIdentifier);
  const aki = AsnConvert.parse(wrapper!.extnValue, asn1X509.AuthorityKeyIdentifier, chainExtensionParseOptions(parseOptions));
  if (!aki.authorityCertIssuer || !aki.authorityCertSerialNumber) {
    return undefined;
  }
  const serialNumber = getCertificateSerialNumber(aki.authorityCertSerialNumber);
  const nameKeys = new Set<string>();
  for (const { directoryName } of aki.authorityCertIssuer) {
    if (directoryName) {
      nameKeys.add(new Name(directoryName).matchingKey);
    }
  }
  return (issuer) => issuer.serialNumber === serialNumber && nameKeys.has(context.getNameKey(issuer, "issuer"));
}

interface ChainSearchNode {
  certificate: X509Certificate;
  id: string;
  anchor: boolean;
  canSignCertificates?: boolean;
}

type ChainVerification = { ok: true } | { ok: false; reason: "SIGNATURE_INVALID" | "VERIFICATION_ERROR"; cause?: unknown };

interface ChainSubjectGroup {
  anchors: ChainSearchNode[];
  issuers: ChainSearchNode[];
  keyIdIndex?: ChainIssuerKeyIdIndex;
}

interface ChainIssuerKeyIdIndex {
  byKeyId: Map<string, ChainSearchNode[]>;
  unidentified: ChainSearchNode[];
  identified: ChainSearchNode[];
}

interface ChainSearchFrame {
  node: ChainSearchNode;
  group?: ChainSubjectGroup;
  matches?: ChainSearchNode[];
  nextAnchor: number;
  nextMatch: number;
  nextUnidentified: number;
  nextIssuer: number;
  skipMatch: number;
}

function nextCandidate(frame: ChainSearchFrame): ChainSearchNode | null | undefined {
  const { group, matches } = frame;
  if (!group) {
    return;
  }
  if (frame.nextAnchor < group.anchors.length) {
    return group.anchors[frame.nextAnchor++];
  }
  if (matches && frame.nextMatch < matches.length) {
    return matches[frame.nextMatch++];
  }
  const index = matches ? group.keyIdIndex : undefined;
  if (index && frame.nextUnidentified < index.unidentified.length) {
    return index.unidentified[frame.nextUnidentified++];
  }
  const issuers = index?.identified ?? group.issuers;
  if (frame.nextIssuer < issuers.length) {
    const issuer = issuers[frame.nextIssuer++];
    if (issuer === matches?.[frame.skipMatch]) {
      // The matching issuer was already counted as a pair. Return to the loop's checkpoint.
      frame.skipMatch++;
      return null;
    }
    return issuer;
  }
}

function getKeyIdHint(certificate: X509Certificate, oid: string, context: ChainBuildContext): string | undefined {
  try {
    return context.getExtension<AuthorityKeyIdentifierExtension | SubjectKeyIdentifierExtension>(certificate, oid)?.keyId;
  } catch {
    // The hints only rank candidates. Failed decoding still permits signature-based search.
  }
}

async function indexIssuerKeyIds(group: ChainSubjectGroup, context: ChainBuildContext): Promise<ChainIssuerKeyIdIndex> {
  const byKeyId = new Map<string, ChainSearchNode[]>();
  const unidentified: ChainSearchNode[] = [];
  const identified: ChainSearchNode[] = [];
  for (const issuer of group.issuers) {
    const pause = context.checkpoint();
    if (pause) {
      await pause;
      context.signal?.throwIfAborted();
    }
    const ski = getKeyIdHint(issuer.certificate, asn1X509.id_ce_subjectKeyIdentifier, context);
    if (ski) {
      identified.push(issuer);
      const matches = byKeyId.get(ski);
      if (matches) {
        matches.push(issuer);
      } else {
        byKeyId.set(ski, [issuer]);
      }
    } else {
      unidentified.push(issuer);
    }
  }
  return { byKeyId, unidentified, identified };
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
    typeof certificate.getExtension === "function" &&
    typeof certificate.verify === "function" &&
    hasMember("subject", (member) => typeof member === "string") &&
    hasMember("issuer", (member) => typeof member === "string") &&
    hasMember("publicKey", (member) => !!member && typeof member === "object" && "export" in member && typeof member.export === "function") &&
    hasMember("signatureAlgorithm", (member) => !!member && typeof member === "object")
  );
}

async function verifyConnection(child: X509Certificate, issuer: X509Certificate, crypto: Crypto, signal?: AbortSignal): Promise<ChainVerification> {
  signal?.throwIfAborted();
  try {
    const algorithm = { ...issuer.publicKey.algorithm, ...child.signatureAlgorithm };
    const publicKey = await issuer.publicKey.export(algorithm, ["verify"], crypto);
    signal?.throwIfAborted();
    const ok = await child.verify({ publicKey, signatureOnly: true }, crypto);
    signal?.throwIfAborted();
    return ok ? { ok: true } : { ok: false, reason: "SIGNATURE_INVALID" };
  } catch (cause) {
    signal?.throwIfAborted();
    return { ok: false, reason: "VERIFICATION_ERROR", cause };
  }
}

async function buildChainToAnchor(
  cert: X509Certificate,
  certificates: readonly X509Certificate[],
  anchors: readonly unknown[],
  checkIssuerConstraints: boolean,
  context: ChainBuildContext,
  crypto: Crypto,
): Promise<X509Certificates> {
  const trusted = await chargeInputs(cert, certificates, context, anchors);
  const { limits, signal } = context;
  signal?.throwIfAborted();

  const nodes = new Map<string, ChainSearchNode>();
  const add = (certificate: X509Certificate, source: "start" | "anchor" | "pool") => {
    // Hex preserves bytewise DER ordering and exact identity, without a hash collision assumption.
    const id = hex.encode(context.getRawData(certificate));
    let node = nodes.get(id);
    if (!node) {
      if (source === "pool" && !context.canReadPoolCertificate(certificate)) {
        return;
      }
      node = { certificate, id, anchor: source === "anchor" };
      nodes.set(id, node);
    } else if (source === "anchor") {
      node.anchor = true;
    }
    return node;
  };

  const start = add(cert, "start")!;
  for (const anchor of trusted) {
    const pause = context.checkpoint();
    if (pause) {
      await pause;
      signal?.throwIfAborted();
    }
    add(anchor, "anchor");
  }
  if (start.anchor) {
    signal?.throwIfAborted();
    return new X509Certificates([cert]);
  }
  for (const certificate of certificates) {
    const pause = context.checkpoint();
    if (pause) {
      await pause;
      signal?.throwIfAborted();
    }
    add(certificate, "pool");
  }

  const bySubject = new Map<string, ChainSubjectGroup>();
  for (const node of nodes.values()) {
    const pause = context.checkpoint();
    if (pause) {
      await pause;
      signal?.throwIfAborted();
    }
    const subject = context.getNameKey(node.certificate, "subject");
    let group = bySubject.get(subject);
    if (!group) {
      group = { anchors: [], issuers: [] };
      bySubject.set(subject, group);
    }
    (node.anchor ? group.anchors : group.issuers).push(node);
  }
  const byDer = (a: ChainSearchNode, b: ChainSearchNode) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
  for (const group of bySubject.values()) {
    const pause = context.checkpoint();
    if (pause) {
      await pause;
      signal?.throwIfAborted();
    }
    if (group.anchors.length > 1) {
      group.anchors.sort(byDer);
    }
    if (group.issuers.length > 1) {
      group.issuers.sort(byDer);
    }
  }

  const frame = (node: ChainSearchNode): ChainSearchFrame => {
    const group = bySubject.get(context.getNameKey(node.certificate, "issuer"));
    return { node, group, nextAnchor: 0, nextMatch: 0, nextUnidentified: 0, nextIssuer: 0, skipMatch: 0 };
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
      const limit = context.chargeVerification(child.certificate, issuer.certificate);
      if (limit) {
        throw failure(limit);
      }
      result = await verifyConnection(child.certificate, issuer.certificate, crypto, signal);
      signal?.throwIfAborted();
      cache.set(issuer, result);
    }
    return result;
  };

  const path = [start];
  const active = new Set(path);
  const stack = [frame(start)];
  let depthExceeded = false;
  while (stack.length) {
    const pause = context.checkpoint();
    if (pause) {
      await pause;
      signal?.throwIfAborted();
    }
    const current = stack[stack.length - 1];
    const { group } = current;
    if (group && group.issuers.length > 1 && current.nextAnchor === group.anchors.length && !current.matches && current.nextIssuer === 0) {
      if (!context.hasSearchSteps) {
        throw failure("maxSearchSteps");
      }
      const aki = getKeyIdHint(current.node.certificate, asn1X509.id_ce_authorityKeyIdentifier, context);
      if (aki) {
        group.keyIdIndex ??= await indexIssuerKeyIds(group, context);
        signal?.throwIfAborted();
        current.matches = group.keyIdIndex.byKeyId.get(aki) ?? [];
      }
    }
    const issuer = nextCandidate(current);
    if (issuer === null) {
      continue;
    }
    if (!issuer) {
      if (!current.group) {
        reject({ certificate: current.node.certificate, reason: "NO_ISSUER" });
      }
      stack.pop();
      active.delete(current.node);
      path.pop();
      continue;
    }
    if (!context.takeStep()) {
      throw failure("maxSearchSteps");
    }
    const event = { certificate: current.node.certificate, candidate: issuer.certificate };
    if (active.has(issuer)) {
      reject({ ...event, reason: "CYCLE" });
      continue;
    }
    if (checkIssuerConstraints && !(issuer.canSignCertificates ??= canSignCertificates(context.getRawData(issuer.certificate)))) {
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
