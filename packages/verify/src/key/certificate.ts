/*
Copyright 2023 The Sigstore Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/
import { EXTENSION_OID_SCT, X509Certificate } from '@sigstore/core';
import { VerificationError } from '../error';
import { filterCertAuthorities } from '../trust';

import { CertAuthority } from '../trust';

const EXTENSION_OID_EXTENDED_KEY_USAGE = '2.5.29.37';
const EKU_OID_CODE_SIGNING = '1.3.6.1.5.5.7.3.3';

// Extensions which are understood by this verifier. Any critical extension
// not in this list causes the certificate to be rejected (RFC 5280 4.2).
const SUPPORTED_CRITICAL_EXTENSIONS = new Set([
  '2.5.29.14', // Subject Key Identifier
  '2.5.29.15', // Key Usage
  '2.5.29.17', // Subject Alternative Name
  '2.5.29.19', // Basic Constraints
  EXTENSION_OID_EXTENDED_KEY_USAGE,
  EXTENSION_OID_SCT,
]);

// Verifies that the leaf certificate conforms to the Sigstore signing
// certificate profile: KeyUsage must include digitalSignature and
// ExtendedKeyUsage must include id-kp-codeSigning.
export function verifySigningCertificateProfile(leaf: X509Certificate): void {
  if (!leaf.extKeyUsage?.digitalSignature) {
    throw new VerificationError({
      code: 'CERTIFICATE_ERROR',
      message: 'signing certificate is missing digitalSignature key usage',
    });
  }

  const eku = leaf.extension(EXTENSION_OID_EXTENDED_KEY_USAGE);
  const ekuOIDs = (eku?.valueObj.subs[0]?.subs || []).map((sub) => sub.toOID());
  if (!ekuOIDs.includes(EKU_OID_CODE_SIGNING)) {
    throw new VerificationError({
      code: 'CERTIFICATE_ERROR',
      message: 'signing certificate is missing codeSigning extended key usage',
    });
  }
}

export function verifyCertificateChain(
  timestamp: Date,
  leaf: X509Certificate,
  certificateAuthorities: CertAuthority[],
  purpose?: 'code-signing' | 'timestamping'
): X509Certificate[] {
  // Filter list of trusted CAs to those which are valid for the given
  // timestamp
  const cas = filterCertAuthorities(certificateAuthorities, timestamp);

  /* eslint-disable-next-line @typescript-eslint/no-explicit-any */
  let error: any;
  for (const ca of cas) {
    try {
      const verifier = new CertificateChainVerifier({
        trustedCerts: ca.certChain,
        untrustedCert: leaf,
        timestamp,
        purpose,
      });
      return verifier.verify();
    } catch (err) {
      error = err;
    }
  }

  // If we failed to verify the certificate chain for all of the trusted
  // CAs, throw the last error we encountered.
  throw new VerificationError({
    code: 'CERTIFICATE_ERROR',
    message: 'Failed to verify certificate chain',
    cause: error,
  });
}

interface CertificateChainVerifierOptions {
  trustedCerts: X509Certificate[];
  untrustedCert: X509Certificate;
  timestamp: Date;
  purpose?: 'code-signing' | 'timestamping';
}

export class CertificateChainVerifier {
  private untrustedCert: X509Certificate;
  private trustedCerts: X509Certificate[];
  private localCerts: X509Certificate[];
  private timestamp: Date;
  private purpose?: 'code-signing' | 'timestamping';

  constructor(opts: CertificateChainVerifierOptions) {
    this.untrustedCert = opts.untrustedCert;
    this.trustedCerts = opts.trustedCerts;
    this.localCerts = dedupeCertificates([
      ...opts.trustedCerts,
      opts.untrustedCert,
    ]);
    this.timestamp = opts.timestamp;
    this.purpose = opts.purpose;
  }

  public verify(): X509Certificate[] {
    // Construct certificate path from leaf to root
    const certificatePath = this.sort();

    // Perform validation checks on each certificate in the path
    this.checkPath(certificatePath);

    const validForDate = certificatePath.every((cert) =>
      cert.validForDate(this.timestamp)
    );

    if (!validForDate) {
      throw new VerificationError({
        code: 'CERTIFICATE_ERROR',
        message: 'certificate is not valid or expired at the specified date',
      });
    }

    // Return verified certificate path
    return certificatePath;
  }

  private sort(): X509Certificate[] {
    const leafCert = this.untrustedCert;

    // Construct all possible paths from the leaf
    let paths = this.buildPaths(leafCert);

    // Filter for paths which contain a trusted certificate
    paths = paths.filter((path) =>
      path.some((cert) => this.trustedCerts.includes(cert))
    );

    if (paths.length === 0) {
      throw new VerificationError({
        code: 'CERTIFICATE_ERROR',
        message: 'no trusted certificate path found',
      });
    }

    // Find the shortest of possible paths
    /* istanbul ignore next */
    const path = paths.reduce((prev, curr) =>
      prev.length < curr.length ? prev : curr
    );

    // Construct chain from shortest path
    // Removes the last certificate in the path, which will be a second copy
    // of the root certificate given that the root is self-signed.
    return [leafCert, ...path].slice(0, -1);
  }

  // Recursively build all possible paths from the leaf to the root
  private buildPaths(certificate: X509Certificate): X509Certificate[][] {
    const paths = [];
    const issuers = this.findIssuer(certificate);

    if (issuers.length === 0) {
      throw new VerificationError({
        code: 'CERTIFICATE_ERROR',
        message: 'no valid certificate path found',
      });
    }

    for (let i = 0; i < issuers.length; i++) {
      const issuer = issuers[i];

      // Base case - issuer is self
      if (issuer.equals(certificate)) {
        paths.push([certificate]);
        continue;
      }

      // Recursively build path for the issuer
      const subPaths = this.buildPaths(issuer);

      // Construct paths by appending the issuer to each subpath
      for (let j = 0; j < subPaths.length; j++) {
        paths.push([issuer, ...subPaths[j]]);
      }
    }

    return paths;
  }

  // Return all possible issuers for the given certificate
  private findIssuer(certificate: X509Certificate): X509Certificate[] {
    let issuers: X509Certificate[] = [];
    let keyIdentifier: Buffer | undefined;

    // Exit early if the certificate is self-signed
    if (certificate.subject.equals(certificate.issuer)) {
      if (certificate.verify()) {
        return [certificate];
      }
    }

    // If the certificate has an authority key identifier, use that
    // to find the issuer
    if (certificate.extAuthorityKeyID) {
      keyIdentifier = certificate.extAuthorityKeyID.keyIdentifier;

      // TODO: Add support for authorityCertIssuer/authorityCertSerialNumber
      // though Fulcio doesn't appear to use these
    }

    // Find possible issuers by comparing the authorityKeyID/subjectKeyID
    // or issuer/subject. Potential issuers are added to the result array.
    this.localCerts.forEach((possibleIssuer) => {
      if (keyIdentifier) {
        /* istanbul ignore else */
        if (possibleIssuer.extSubjectKeyID) {
          if (
            possibleIssuer.extSubjectKeyID.keyIdentifier.equals(keyIdentifier)
          ) {
            issuers.push(possibleIssuer);
          }
          return;
        }
      }

      // Fallback to comparing certificate issuer and subject if
      // subjectKey/authorityKey extensions are not present
      if (possibleIssuer.subject.equals(certificate.issuer)) {
        issuers.push(possibleIssuer);
      }
    });

    // Remove any issuers which fail to verify the certificate
    issuers = issuers.filter((issuer) => {
      try {
        return certificate.verify(issuer);
      } catch (ex) {
        /* istanbul ignore next - should never error */
        return false;
      }
    });

    return issuers;
  }

  private checkPath(path: X509Certificate[]): void {
    /* istanbul ignore if */
    if (path.length < 1) {
      throw new VerificationError({
        code: 'CERTIFICATE_ERROR',
        message: 'certificate chain must contain at least one certificate',
      });
    }

    const requiredEKU =
      this.purpose === 'timestamping'
        ? '1.3.6.1.5.5.7.3.8'
        : this.purpose === 'code-signing'
          ? EKU_OID_CODE_SIGNING
          : undefined;

    for (const [index, cert] of path.entries()) {
      const seen = new Set<string>();
      for (const extension of cert.extensions) {
        if (
          (extension.subs.length !== 2 && extension.subs.length !== 3) ||
          !extension.subs[extension.subs.length - 1].tag.isOctetString()
        ) {
          throw new VerificationError({
            code: 'CERTIFICATE_ERROR',
            message: 'invalid certificate extension',
          });
        }
        const oid = extension.subs[0].toOID();
        if (seen.has(oid)) {
          throw new VerificationError({
            code: 'CERTIFICATE_ERROR',
            message: `duplicate certificate extension: ${oid}`,
          });
        }
        seen.add(oid);
        const critical =
          extension.subs.length === 3 && extension.subs[1].toBoolean();
        if (critical && !SUPPORTED_CRITICAL_EXTENSIONS.has(oid)) {
          throw new VerificationError({
            code: 'CERTIFICATE_ERROR',
            message: `unsupported critical certificate extension: ${oid}`,
          });
        }
      }

      const eku = cert.extension(EXTENSION_OID_EXTENDED_KEY_USAGE);
      if (eku) {
        if (!requiredEKU && eku.critical) {
          throw new VerificationError({
            code: 'CERTIFICATE_ERROR',
            message:
              'cannot verify critical extended key usage without a purpose',
          });
        }
        const sequence = eku.valueObj.subs[0];
        if (
          !sequence ||
          !sequence.tag.isUniversal() ||
          sequence.tag.number !== 16 ||
          sequence.subs.length === 0
        ) {
          throw new VerificationError({
            code: 'CERTIFICATE_ERROR',
            message: 'invalid extended key usage',
          });
        }
        const usages = sequence.subs.map((usage) => usage.toOID());
        if (
          requiredEKU &&
          !usages.includes(requiredEKU) &&
          !usages.includes('2.5.29.37.0')
        ) {
          throw new VerificationError({
            code: 'CERTIFICATE_ERROR',
            message:
              'certificate extended key usage does not permit this purpose',
          });
        }
        if (
          index === 0 &&
          this.purpose === 'timestamping' &&
          (!eku.critical || usages.length !== 1 || usages[0] !== requiredEKU)
        ) {
          throw new VerificationError({
            code: 'CERTIFICATE_ERROR',
            message: 'invalid timestamping extended key usage',
          });
        }
      } else if (index === 0 && this.purpose === 'timestamping') {
        throw new VerificationError({
          code: 'CERTIFICATE_ERROR',
          message: 'missing timestamping extended key usage',
        });
      }
    }

    const leafKeyUsage = path[0].extKeyUsage;
    if (
      this.purpose &&
      leafKeyUsage &&
      !leafKeyUsage.digitalSignature &&
      !(
        this.purpose === 'timestamping' &&
        leafKeyUsage.valueObj.subs[0].toBitString()[1] === 1
      )
    ) {
      throw new VerificationError({
        code: 'CERTIFICATE_ERROR',
        message: 'certificate key usage does not permit digital signatures',
      });
    }

    // The leaf must not be a CA unless it is itself the trust anchor
    if (path.length > 1 && path[0].extBasicConstraints?.isCA) {
      throw new VerificationError({
        code: 'CERTIFICATE_ERROR',
        message: 'leaf certificate must not be a CA',
      });
    }

    // Ensure that all certificates beyond the leaf are CAs
    const validCAs = path.slice(1).every((cert) => cert.isCA);
    if (!validCAs) {
      throw new VerificationError({
        code: 'CERTIFICATE_ERROR',
        message: 'intermediate certificate is not a CA',
      });
    }

    // Certificate's issuer must match the subject of the next certificate
    // in the chain
    for (let i = path.length - 2; i >= 0; i--) {
      /* istanbul ignore if */
      if (!path[i].issuer.equals(path[i + 1].subject)) {
        throw new VerificationError({
          code: 'CERTIFICATE_ERROR',
          message: 'incorrect certificate name chaining',
        });
      }
    }

    // Check pathlength constraints
    for (let i = 0; i < path.length; i++) {
      const cert = path[i];

      // If the certificate is a CA, check the path length
      if (cert.extBasicConstraints?.isCA) {
        const pathLength = cert.extBasicConstraints.pathLenConstraint;

        // The path length, if set, indicates how many intermediate
        // certificates (NOT including the leaf) are allowed to follow. The
        // pathLength constraint of any intermediate CA certificate MUST be
        // greater than or equal to it's own depth in the chain (with an
        // adjustment for the leaf certificate)
        if (pathLength !== undefined && pathLength < i - 1) {
          throw new VerificationError({
            code: 'CERTIFICATE_ERROR',
            message: 'path length constraint exceeded',
          });
        }
      }
    }
  }
}

// Remove duplicate certificates from the array
function dedupeCertificates(certs: X509Certificate[]): X509Certificate[] {
  for (let i = 0; i < certs.length; i++) {
    for (let j = i + 1; j < certs.length; j++) {
      if (certs[i].equals(certs[j])) {
        certs.splice(j, 1);
        j--;
      }
    }
  }
  return certs;
}
