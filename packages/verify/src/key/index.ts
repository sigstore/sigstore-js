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
import { X509Certificate, crypto } from '@sigstore/core';
import { VerificationError } from '../error';
import {
  verifyCertificateChain,
  verifySigningCertificateProfile,
} from './certificate';
import { VerifiedSCTProvider, verifySCTs } from './sct';

import type { ObjectIdentifierValuePair } from '@sigstore/protobuf-specs';
import type { CertificateIdentity, Signer } from '../shared.types';
import type { TrustMaterial } from '../trust';

const OID_FULCIO_ISSUER_V1 = '1.3.6.1.4.1.57264.1.1';
const OID_FULCIO_ISSUER_V2 = '1.3.6.1.4.1.57264.1.8';

export type CertificateVerificationResult = {
  signer: Signer;
  scts: VerifiedSCTProvider[];
};

export function verifyPublicKey(
  hint: string,
  timestamps: Date[],
  trustMaterial: TrustMaterial
): Signer {
  const key = trustMaterial.publicKey(hint);

  timestamps.forEach((timestamp) => {
    if (!key.validFor(timestamp)) {
      throw new VerificationError({
        code: 'PUBLIC_KEY_ERROR',
        message: `Public key is not valid for timestamp: ${timestamp.toISOString()}`,
      });
    }
  });

  return { key: key.publicKey };
}

export function verifyCertificate(
  leaf: X509Certificate,
  timestamps: Date[],
  trustMaterial: TrustMaterial
): CertificateVerificationResult {
  verifySigningCertificateProfile(leaf);

  // Check that leaf certificate chains to a trusted CA
  let path: X509Certificate[] = [];
  timestamps.forEach((timestamp) => {
    path = verifyCertificateChain(
      timestamp,
      leaf,
      trustMaterial.certificateAuthorities,
      'code-signing'
    );
  });

  return {
    scts: verifySCTs(path[0], path[1], trustMaterial.ctlogs),
    signer: getSigner(path[0]),
  };
}

function getSigner(cert: X509Certificate): Signer {
  let issuer: string | undefined;
  const issuerExtension = cert.extension(OID_FULCIO_ISSUER_V2);

  /* istanbul ignore next */
  if (issuerExtension) {
    issuer = issuerExtension.valueObj.subs?.[0]?.value.toString('ascii');
  } else {
    issuer = cert.extension(OID_FULCIO_ISSUER_V1)?.value.toString('ascii');
  }

  const oids: ObjectIdentifierValuePair[] = cert.extensions.map((ext) => {
    const oid = ext.subs[0].toOID();
    return {
      oid: { id: oid.split('.').map(Number) },
      value: ext.subs[ext.subs.length - 1].value,
    };
  });

  const identity: CertificateIdentity = {
    extensions: { issuer },
    subjectAlternativeName: cert.subjectAltName,
    oids,
  };

  return {
    key: crypto.createPublicKey(cert.publicKey),
    identity,
  };
}
