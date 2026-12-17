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
import {
  PublicKeyDetails,
  type CertificateAuthority,
  type PublicKey,
  type TimeRange,
  type TransparencyLogInstance,
  type TrustedRoot,
} from '@sigstore/protobuf-specs';
import { VerificationError, type VerificationErrorCode } from '../error';
import type {
  CertAuthority,
  KeyFinderFunc,
  TLogAuthority,
  TrustMaterial,
} from './trust.types';

const BEGINNING_OF_TIME = new Date(0);
const END_OF_TIME = new Date(8640000000000000);

export { filterCertAuthorities, filterTLogAuthorities } from './filter';

export type {
  CertAuthority,
  KeyFinderFunc,
  TLogAuthority,
  TrustMaterial,
} from './trust.types';

export function toTrustMaterial(
  root: TrustedRoot,
  keys?: Record<string, PublicKey> | KeyFinderFunc
): TrustMaterial {
  const keyFinder = typeof keys === 'function' ? keys : keyLocator(keys);

  return {
    certificateAuthorities: root.certificateAuthorities.map((ca) =>
      createCertAuthority(ca, 'CERTIFICATE_ERROR')
    ),
    timestampAuthorities: root.timestampAuthorities.map((tsa) =>
      createCertAuthority(tsa, 'TIMESTAMP_ERROR')
    ),
    tlogs: root.tlogs.map((tlog) => createTLogAuthority(tlog, 'TLOG_ERROR')),
    ctlogs: root.ctlogs.map((ctlog) =>
      createTLogAuthority(ctlog, 'CERTIFICATE_ERROR')
    ),
    publicKey: keyFinder,
  };
}

function createTLogAuthority(
  tlogInstance: TransparencyLogInstance,
  errorCode: VerificationErrorCode
): TLogAuthority {
  const keyDetails = tlogInstance.publicKey!.keyDetails;
  const keyType = keyTypeForKeyDetails(keyDetails);
  /* istanbul ignore next */
  return {
    baseURL: tlogInstance.baseUrl,
    logID: tlogInstance.checkpointKeyId
      ? tlogInstance.checkpointKeyId.keyId
      : tlogInstance.logId!.keyId,
    publicKey: crypto.createPublicKey(
      tlogInstance.publicKey!.rawBytes!,
      keyType
    ),
    hashAlgorithm: hashAlgorithmForKeyDetails(keyDetails),
    validFor: toValidityPeriod(tlogInstance.publicKey!.validFor, () =>
      validityError(errorCode, `log ${tlogInstance.baseUrl}`)
    ),
  };
}

// Returns the DER encoding of a public key described by the supplied key
// details. Only the legacy PKCS#1 key types are PKCS#1 encoded; all PKIX
// key types (including PKIX_RSA_PKCS1V15_*) are SPKI encoded. PKCS1V15 in a
// PKIX key type refers to the signature padding, not the key encoding.
function keyTypeForKeyDetails(keyDetails: PublicKeyDetails): 'pkcs1' | 'spki' {
  switch (keyDetails) {
    case PublicKeyDetails.PKCS1_RSA_PKCS1V5:
    case PublicKeyDetails.PKCS1_RSA_PSS:
      return 'pkcs1';
    default:
      return 'spki';
  }
}

// Returns the digest algorithm to use with keys whose details specify a digest
// other than the key type default (sha256 for ECDSA and RSA keys).
function hashAlgorithmForKeyDetails(
  keyDetails: PublicKeyDetails
): string | undefined {
  switch (keyDetails) {
    case PublicKeyDetails.PKIX_ECDSA_P384_SHA_384:
      return 'sha384';
    case PublicKeyDetails.PKIX_ECDSA_P521_SHA_512:
      return 'sha512';
    default:
      return undefined;
  }
}

function createCertAuthority(
  ca: CertificateAuthority,
  errorCode: VerificationErrorCode
): CertAuthority {
  return {
    uri: ca.uri,
    certChain: ca.certChain!.certificates.map((cert) => {
      return X509Certificate.parse(Buffer.from(cert.rawBytes));
    }),
    validFor: toValidityPeriod(ca.validFor, () =>
      validityError(errorCode, `authority ${ca.uri}`)
    ),
  };
}

function keyLocator(keys?: Record<string, PublicKey>): KeyFinderFunc {
  return (hint: string) => {
    const key = (keys || {})[hint];

    if (!key) {
      throw new VerificationError({
        code: 'PUBLIC_KEY_ERROR',
        message: `key not found: ${hint}`,
      });
    }

    const { start, end } = toValidityPeriod(key.validFor, () =>
      validityError('PUBLIC_KEY_ERROR', `key ${hint}`)
    );

    return {
      publicKey: crypto.createPublicKey(
        key.rawBytes!,
        keyTypeForKeyDetails(key.keyDetails)
      ),
      validFor: (date: Date) => start <= date && end >= date,
    };
  };
}

// A TimeRange's start is required while its end is optional. An absent
// TimeRange means the material has no validity constraints, but a TimeRange
// without a start is malformed and must not be treated as unbounded.
function toValidityPeriod(
  validFor: TimeRange | undefined,
  onMissingStart: () => VerificationError
): { start: Date; end: Date } {
  if (!validFor) {
    return { start: BEGINNING_OF_TIME, end: END_OF_TIME };
  }

  if (!validFor.start) {
    throw onMissingStart();
  }

  return { start: validFor.start, end: validFor.end || END_OF_TIME };
}

function validityError(
  code: VerificationErrorCode,
  subject: string
): VerificationError {
  return new VerificationError({
    code,
    message: `invalid trusted root: validFor for ${subject} is missing start`,
  });
}
