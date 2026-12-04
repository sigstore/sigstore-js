import { PolicyError } from './error';
import { CertificateExtensions } from './shared.types';

import type { ObjectIdentifierValuePair } from '@sigstore/protobuf-specs';

// Verifies that the signer's SAN matches the policy identity. The
// policyIdentity is treated as a JavaScript regular expression pattern and
// tested against the full signerIdentity string. For exact matching, use
// anchored patterns (e.g. '^user@example\\.com$').
export function verifySubjectAlternativeName(
  policyIdentity: string | RegExp,
  signerIdentity: string | undefined
): void {
  if (signerIdentity === undefined || !signerIdentity.match(policyIdentity)) {
    throw new PolicyError({
      code: 'UNTRUSTED_SIGNER_ERROR',
      message: `certificate identity error - expected ${policyIdentity}, got ${signerIdentity}`,
    });
  }
}

export function verifyExtensions(
  policyExtensions: CertificateExtensions,
  signerExtensions: CertificateExtensions = {}
): void {
  let key: keyof typeof policyExtensions;
  for (key in policyExtensions) {
    if (signerExtensions[key] !== policyExtensions[key]) {
      throw new PolicyError({
        code: 'UNTRUSTED_SIGNER_ERROR',
        message: `invalid certificate extension - expected ${key}=${policyExtensions[key]}, got ${key}=${signerExtensions[key]}`,
      });
    }
  }
}

export function verifyOIDs(
  policyOIDs: ObjectIdentifierValuePair[],
  signerOIDs: ObjectIdentifierValuePair[] = []
): void {
  for (const policyOID of policyOIDs) {
    const match = signerOIDs.find(
      (signerOID) =>
        oidEquals(policyOID.oid?.id, signerOID.oid?.id) &&
        (policyOID.value.equals(signerOID.value) ||
          (isFulcioV2OID(policyOID.oid?.id) &&
            encodeUTF8String(policyOID.value).equals(signerOID.value)))
    );

    if (!match) {
      const oid = policyOID.oid?.id.join('.') ?? '<unknown>';
      throw new PolicyError({
        code: 'UNTRUSTED_SIGNER_ERROR',
        message: `invalid certificate extension - missing OID ${oid}`,
      });
    }
  }
}

function isFulcioV2OID(oid: number[] | undefined): boolean {
  const prefix = [1, 3, 6, 1, 4, 1, 57264, 1];
  return (
    oid !== undefined &&
    oid.length === prefix.length + 1 &&
    prefix.every((part, index) => oid[index] === part) &&
    oid[8] >= 8 &&
    oid[8] <= 22
  );
}

function encodeUTF8String(value: Buffer): Buffer {
  let length = value.length;
  const lengthBytes: number[] = [];
  while (length > 0) {
    lengthBytes.unshift(length & 0xff);
    length = Math.floor(length / 256);
  }
  const encodedLength =
    value.length < 128
      ? Buffer.from([value.length])
      : Buffer.from([0x80 | lengthBytes.length, ...lengthBytes]);
  return Buffer.concat([Buffer.from([0x0c]), encodedLength, value]);
}

function oidEquals(a: number[] | undefined, b: number[] | undefined): boolean {
  if (a === undefined || b === undefined) {
    return false;
  }
  return a.length === b.length && a.every((v, i) => v === b[i]);
}
