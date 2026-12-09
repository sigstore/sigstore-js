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
import { isDeepStrictEqual } from 'util';
import { VerificationError } from './error';
import { verifyCertificate, verifyPublicKey } from './key';
import {
  verifyExtensions,
  verifyOIDs,
  verifySubjectAlternativeName,
} from './policy';
import {
  TimestampVerificationResult,
  getTLogTimestamp,
  getTSATimestamp,
} from './timestamp';
import { verifyTLogBody, verifyTLogInclusion } from './tlog';

import type {
  CertificateIdentity,
  SignedEntity,
  Signer,
  SigningKey,
  VerificationPolicy,
} from './shared.types';
import type { TrustMaterial } from './trust';

// Upper bounds on the number of transparency log entries and signed
// timestamps accepted for a single signed entity.
const MAX_TLOG_ENTRIES = 32;
const MAX_TSA_TIMESTAMPS = 32;

/**
 * Configuration options for the verifier.
 *
 * @public
 */
export interface VerifierOptions {
  /**
   * Minimum number of transparency log entries required for verification.
   * Identical canonicalized bodies from the same log are rejected as duplicates.
   */
  tlogThreshold?: number;
  /** Minimum number of certificate transparency log entries required */
  ctlogThreshold?: number;
  /**
   * Minimum number of timestamp authority timestamps required for verification
   * @deprecated Use timestampThreshold instead
   */
  tsaThreshold?: number;
  /**
   * Minimum number of timestamps from distinct TSA URIs or transparency logs.
   * Timestamp authorities without a URI count as the same authority.
   */
  timestampThreshold?: number;
}

export class Verifier {
  private trustMaterial: TrustMaterial;
  private options: Required<VerifierOptions>;

  constructor(trustMaterial: TrustMaterial, options: VerifierOptions = {}) {
    this.trustMaterial = trustMaterial;
    this.options = {
      ctlogThreshold: options.ctlogThreshold ?? 1,
      tlogThreshold: options.tlogThreshold ?? 1,
      timestampThreshold:
        options.timestampThreshold ?? options.tsaThreshold ?? 1,
      tsaThreshold: 0,
    };
  }

  public verify(entity: SignedEntity, policy?: VerificationPolicy): Signer {
    this.verifyLimits(entity);
    const timestamps = this.verifyTimestamps(entity);
    const signer = this.verifySigningKey(entity, timestamps);
    this.verifyTLogs(entity, signer);
    this.verifySignature(entity, signer);

    if (policy) {
      this.verifyPolicy(policy, signer.identity || {});
    }

    return signer;
  }

  // Checks the number of tlog entries and timestamps in the entity before any
  // of them are verified
  private verifyLimits({ tlogEntries, timestamps }: SignedEntity): void {
    const tlogTimestamps = timestamps.filter(
      (t) => t.$case === 'transparency-log'
    );
    if (
      tlogEntries.length > MAX_TLOG_ENTRIES ||
      tlogTimestamps.length > MAX_TLOG_ENTRIES
    ) {
      throw new VerificationError({
        code: 'TLOG_ERROR',
        message: `too many tlog entries (max ${MAX_TLOG_ENTRIES})`,
      });
    }

    const tsaTimestamps = timestamps.flatMap((t) =>
      t.$case === 'timestamp-authority' ? [t.timestamp] : []
    );
    if (tsaTimestamps.length > MAX_TSA_TIMESTAMPS) {
      throw new VerificationError({
        code: 'TIMESTAMP_ERROR',
        message: `too many signed timestamps (max ${MAX_TSA_TIMESTAMPS})`,
      });
    }

    if (containsDupes(tsaTimestamps.map((t) => t.root.toDER()))) {
      throw new VerificationError({
        code: 'TIMESTAMP_ERROR',
        message: 'duplicate timestamp',
      });
    }
  }

  // Checks that all of the timestamps in the entity are valid and returns them
  private verifyTimestamps(entity: SignedEntity): Date[] {
    const timestamps: TimestampVerificationResult[] = [];

    for (const timestamp of entity.timestamps) {
      switch (timestamp.$case) {
        case 'timestamp-authority':
          timestamps.push(
            getTSATimestamp(
              timestamp.timestamp,
              entity.signature.signature,
              this.trustMaterial.timestampAuthorities
            )
          );
          break;
        case 'transparency-log': {
          const result = getTLogTimestamp(timestamp.tlogEntry);
          if (result) {
            timestamps.push(result);
          }
          break;
        }
      }
    }

    // Check for duplicate timestamps
    if (containsDupes(timestamps)) {
      throw new VerificationError({
        code: 'TIMESTAMP_ERROR',
        message: 'duplicate timestamp',
      });
    }

    const distinctTimestamps = timestamps.filter(
      (timestamp, index) =>
        !timestamps.slice(0, index).some((other) => {
          if (
            timestamp.type === 'timestamp-authority' &&
            other.type === 'timestamp-authority'
          ) {
            return timestamp.uri === other.uri;
          }
          if (
            timestamp.type === 'transparency-log' &&
            other.type === 'transparency-log'
          ) {
            return timestamp.logID.equals(other.logID);
          }
          return false;
        })
    );

    if (distinctTimestamps.length < this.options.timestampThreshold) {
      throw new VerificationError({
        code: 'TIMESTAMP_ERROR',
        message: `expected ${this.options.timestampThreshold} timestamps, got ${distinctTimestamps.length}`,
      });
    }

    return timestamps.map((t) => t.timestamp);
  }

  // Checks that the signing key is valid for all of the the supplied timestamps
  // and returns the signer.
  private verifySigningKey({ key }: SignedEntity, timestamps: Date[]): Signer {
    switch (key.$case) {
      case 'public-key': {
        return verifyPublicKey(key.hint, timestamps, this.trustMaterial);
      }
      case 'certificate': {
        const result = verifyCertificate(
          key.certificate,
          timestamps,
          this.trustMaterial
        );

        /* istanbul ignore next - no fixture */
        if (containsDupes(result.scts)) {
          throw new VerificationError({
            code: 'CERTIFICATE_ERROR',
            message: 'duplicate SCT',
          });
        }

        if (result.scts.length < this.options.ctlogThreshold) {
          throw new VerificationError({
            code: 'CERTIFICATE_ERROR',
            message: `expected ${this.options.ctlogThreshold} SCTs, got ${result.scts.length}`,
          });
        }

        return result.signer;
      }
    }
  }

  // Checks that the tlog entries are valid for the supplied content and signer
  private verifyTLogs(
    { signature: content, key, tlogEntries }: SignedEntity,
    signer: Signer
  ): void {
    const entryIDs = tlogEntries.map((entry) => ({
      logID: entry.logId.keyId,
      body: entry.canonicalizedBody,
    }));
    const signingKey: SigningKey =
      key.$case === 'certificate'
        ? { $case: 'certificate', certificate: key.certificate }
        : { $case: 'public-key', key: signer.key };

    // Check for duplicate entries so that repeated copies of a single entry
    // cannot be counted more than once toward the threshold. Inclusion
    // verification authenticates the log ID and body, but a proof does not
    // authenticate the top-level log index. Duplicates are rejected before
    // verification so that repeated entries are not verified more than once.
    if (containsDupes(entryIDs)) {
      throw new VerificationError({
        code: 'TLOG_ERROR',
        message: 'duplicate tlog entry',
      });
    }

    tlogEntries.forEach((entry) => {
      verifyTLogInclusion(entry, this.trustMaterial.tlogs);
      verifyTLogBody(entry, content, signingKey);
    });

    if (entryIDs.length < this.options.tlogThreshold) {
      throw new VerificationError({
        code: 'TLOG_ERROR',
        message: `expected ${this.options.tlogThreshold} tlog entries, got ${entryIDs.length}`,
      });
    }
  }

  // Checks that the signature is valid for the supplied content
  private verifySignature(entity: SignedEntity, signer: Signer): void {
    if (!entity.signature.verifySignature(signer.key)) {
      throw new VerificationError({
        code: 'SIGNATURE_ERROR',
        message: 'signature verification failed',
      });
    }
  }

  private verifyPolicy(
    policy: VerificationPolicy,
    identity: CertificateIdentity
  ) {
    // Check the subject alternative name of the signer matches the policy
    /* istanbul ignore else */
    if (policy.subjectAlternativeName) {
      verifySubjectAlternativeName(
        policy.subjectAlternativeName,
        identity.subjectAlternativeName
      );
    }

    // Check that the extensions of the signer match the policy
    /* istanbul ignore else */
    if (policy.extensions) {
      verifyExtensions(policy.extensions, identity.extensions);
    }

    // Check that the OIDs of the signer match the policy
    /* istanbul ignore if */
    if (policy.oids) {
      verifyOIDs(policy.oids, identity.oids);
    }
  }
}

// Checks for duplicate items in the array. Objects are compared using
// deep equality.
function containsDupes(arr: unknown[]): boolean {
  for (let i = 0; i < arr.length; i++) {
    for (let j = i + 1; j < arr.length; j++) {
      if (isDeepStrictEqual(arr[i], arr[j])) {
        return true;
      }
    }
  }

  return false;
}
