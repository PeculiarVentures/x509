import * as asn1Cms from "@peculiar/asn1-cms";
import { AsnConvert, OctetString } from "@peculiar/asn1-schema";
import { Certificate } from "@peculiar/asn1-x509";
import { base64, base64url, hex } from "@peculiar/utils";
import { PemConverter } from "./pem_converter";
import type { AsnEncodedType, AsnExportType } from "./pem_data";
import { PemData } from "./pem_data";
import type { TextObjectConvertible } from "./text_converter";
import { OidSerializer, TextConverter, TextObject } from "./text_converter";
import { isCertificate, X509Certificate } from "./x509_cert";
import type { ParseOptions } from "./types";
import { assertSingleAsnElement } from "./utils";

export type X509CertificatesExportType = AsnExportType | "pem-chain";

/**
 * X509 Certificate collection
 */
export class X509Certificates extends Array<X509Certificate> implements TextObjectConvertible {
  /**
   * ASN.1 parse options
   */
  #options?: ParseOptions;

  /**
   * Creates a new instance
   */
  public constructor();
  /**
   * Creates a new instance from encoded PKCS7 buffer
   * @param raw Encoded PKCS7 buffer. Supported formats are DER, PEM, HEX, Base64, or Base64Url
   * @param options Optional ASN.1 parse options (e.g. `asn1js.fromBER` resource limits)
   */
  public constructor(raw: AsnEncodedType, options?: ParseOptions);
  /**
   * Creates a new instance form X509 certificate
   * @param cert X509 certificate
   */
  public constructor(cert: X509Certificate);
  /**
   * Creates a new instance from a list of x509 certificates
   * @param certs List of x509 certificates
   */
  public constructor(certs: X509Certificate[]);
  public constructor(param?: AsnEncodedType | X509Certificate | X509Certificate[], options?: ParseOptions) {
    super();

    if (PemData.isAsnEncoded(param)) {
      this.import(param, options);
    } else if (isCertificate(param)) {
      this.push(param);
    } else if (Array.isArray(param)) {
      for (const item of param) {
        this.push(item);
      }
    }
  }

  /**
   * Returns encoded object in PEM format
   */
  public export(): string;
  /**
   * Returns encoded object in DER format
   * @param format `der` format
   */
  public export(format: "raw"): ArrayBuffer;
  /**
   * Returns encoded object in selected format
   * @param format `hex`, `base64`, `base64url`, `pem`. Default is `pem`
   */
  public export(format?: AsnExportType): string;
  public export(format?: AsnExportType | "raw") {
    const signedData = new asn1Cms.SignedData();

    signedData.version = 1;
    signedData.encapContentInfo.eContentType = asn1Cms.id_data;
    signedData.encapContentInfo.eContent = new asn1Cms.EncapsulatedContent({
      single: new OctetString(),
    });
    signedData.certificates = new asn1Cms.CertificateSet(
      this.map(
        (o) =>
          new asn1Cms.CertificateChoices({
            certificate: AsnConvert.parse(o.rawData, Certificate, this.#options),
          }),
      ),
    );

    const cms = new asn1Cms.ContentInfo({
      contentType: asn1Cms.id_signedData,
      content: AsnConvert.serialize(signedData),
    });

    const raw = AsnConvert.serialize(cms);
    if (format === "raw") {
      return raw;
    }

    return this.toString(format);
  }

  /**
   * Import certificates from encoded PKCS7 data. Supported formats are HEX, DER,
   * Base64, Base64Url, PEM
   * @param data
   * @param options Optional ASN.1 parse options (e.g. `asn1js.fromBER` resource limits)
   */
  public import(data: AsnEncodedType, options?: ParseOptions) {
    const raw = PemData.toArrayBuffer(data);
    const cms = AsnConvert.parse(raw, asn1Cms.ContentInfo, options);
    assertSingleAsnElement(raw);
    if (cms.contentType !== asn1Cms.id_signedData) {
      throw new TypeError("Cannot parse CMS package. Incoming data is not a SignedData object.");
    }

    const signedData = AsnConvert.parse(cms.content, asn1Cms.SignedData, options);
    const certificates: X509Certificate[] = [];
    for (const item of signedData.certificates || []) {
      if (item.certificate) {
        certificates.push(new X509Certificate(item.certificate, options));
      }
    }

    // Replace the collection only once everything has been parsed, so a failed
    // import leaves the current certificates and parse options untouched
    this.clear();
    for (const certificate of certificates) {
      this.push(certificate);
    }
    this.#options = options;
  }

  /**
   * Removes all items from collection
   */
  public clear() {
    while (this.pop()) {
      // nothing;
    }
  }

  public override toString(format: X509CertificatesExportType = "pem") {
    const raw = this.export("raw");
    switch (format) {
      case "pem":
        return PemConverter.encode(raw, "CMS");
      case "pem-chain":
        return this.map((o) => o.toString("pem")).join("\n");
      case "asn":
        return AsnConvert.toString(raw, this.#options);
      case "hex":
        return hex.encode(raw);
      case "base64":
        return base64.encode(raw);
      case "base64url":
        return base64url.encode(raw);
      case "text":
        return TextConverter.serialize(this.toTextObject());
      default:
        throw TypeError("Argument 'format' is unsupported value");
    }
  }

  public toTextObject(): TextObject {
    const contentInfo = AsnConvert.parse(this.export("raw"), asn1Cms.ContentInfo, this.#options);
    const signedData = AsnConvert.parse(contentInfo.content, asn1Cms.SignedData, this.#options);
    const certificates = this.map((certificate: Pick<X509Certificate, "rawData">) => {
      // TextObject symbols are local to each copy of the package.
      const localCertificate = certificate instanceof X509Certificate ? certificate : new X509Certificate(certificate.rawData, this.#options);
      return localCertificate.toTextObject();
    });

    const obj = new TextObject("X509Certificates", {
      "Content Type": OidSerializer.toString(contentInfo.contentType),
      Content: new TextObject("", {
        Version: `${asn1Cms.CMSVersion[signedData.version]} (${signedData.version})`,
        Certificates: new TextObject("", { Certificate: certificates }),
      }),
    });

    return obj;
  }
}
