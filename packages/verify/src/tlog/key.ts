/*
Copyright 2026 The Sigstore Authors.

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
import { crypto } from '@sigstore/core';
import { VerificationError } from '../error';

import type { Verifier } from '@sigstore/protobuf-specs/rekor/v2';
import type { SigningKey } from '../shared.types';

// A PEM block whose BEGIN and END labels match and whose body contains only
// base64 lines. Leading and separating text is limited to line breaks so that
// the blocks found here are the same ones Rekor finds with Go's pem.Decode.
const PEM_BLOCK =
  /[\r\n]*-----BEGIN ([A-Z0-9 ]+)-----\r?\n((?:[A-Za-z0-9+/=]+\r?\n)+)-----END \1-----/y;
const CERTIFICATE = 'CERTIFICATE';

// Ensures that the key recorded in the tlog entry is the same certificate or
// public key that was used to verify the bundle's signature.
export function verifyTLogKey(
  entryKey: Buffer | undefined,
  signingKey: SigningKey
): void {
  if (!entryKey || !compareKey(entryKey, signingKey)) {
    throw new VerificationError({
      code: 'TLOG_BODY_ERROR',
      message: 'key mismatch',
    });
  }
}

function compareKey(entryKey: Buffer, signingKey: SigningKey): boolean {
  switch (signingKey.$case) {
    case 'certificate':
      return crypto.bufferEqual(entryKey, signingKey.certificate.root.toDER());
    case 'public-key':
      try {
        return crypto.createPublicKey(entryKey).equals(signingKey.key);
      } catch {
        return false;
      }
  }
}

// Rekor v1 entries record the certificate or public key as a base64-encoded
// PEM string. Returns the DER bytes of the first PEM block. Anything other than
// a single PEM block or a chain of certificates is rejected.
export function rekorV1KeyToDER(value: string | undefined): Buffer | undefined {
  if (!value) {
    return undefined;
  }

  const text = Buffer.from(value, 'base64').toString('utf8').trimEnd();
  const blocks: { type: string; der: Buffer }[] = [];

  PEM_BLOCK.lastIndex = 0;
  while (PEM_BLOCK.lastIndex < text.length) {
    const match = PEM_BLOCK.exec(text);
    if (!match) {
      return undefined;
    }
    blocks.push({
      type: match[1],
      der: Buffer.from(match[2].replace(/\s/g, ''), 'base64'),
    });
  }

  if (
    blocks.length === 0 ||
    (blocks.length > 1 && blocks.some((b) => b.type !== CERTIFICATE))
  ) {
    return undefined;
  }

  return blocks[0].der;
}

// Rekor v2 entries record the certificate or public key as DER bytes.
export function rekorV2VerifierToDER(
  verifier: Verifier | undefined
): Buffer | undefined {
  switch (verifier?.verifier?.$case) {
    case 'publicKey':
      return verifier.verifier.publicKey.rawBytes;
    case 'x509Certificate':
      return verifier.verifier.x509Certificate.rawBytes;
    default:
      return undefined;
  }
}
