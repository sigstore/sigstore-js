/*
Copyright 2025 The Sigstore Authors.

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
import { TLogAuthority } from '../trust';

import type { TLogEntryWithInclusionProof } from '@sigstore/bundle';

// Separator between the note and the signatures in a checkpoint
const CHECKPOINT_SEPARATOR = '\n\n';

// Checkpoint signatures are of the following form:
// "– <identity> <key_hint+signature_bytes>\n"
// where:
// - the prefix is an emdash (U+2014).
// - <identity> gives a human-readable representation of the signing ID.
// - <key_hint+signature_bytes> is the first 4 bytes of the SHA256 hash of the
//   associated public key followed by the signature bytes.
const SIGNATURE_REGEX = /\u2014 (\S+) (\S+)\n/g;

// Maximum number of signature lines accepted in a checkpoint. Matches the
// limit applied by golang.org/x/mod/sumdb/note.
const MAX_CHECKPOINT_SIGNATURES = 100;

interface TLogSignature {
  name: string;
  keyHint: Buffer;
  signature: Buffer;
}

// Verifies the checkpoint value in the given tlog entry. There are two steps
// to the verification:
// 1. Verify that all signatures in the checkpoint can be verified against a
//    trusted public key
// 2. Verify that the root hash in the checkpoint matches the root hash in the
//    inclusion proof
// See: https://github.com/transparency-dev/formats/blob/main/log/README.md
export function verifyCheckpoint(
  entry: TLogEntryWithInclusionProof,
  tlogs: TLogAuthority[]
): LogCheckpoint {
  const inclusionProof = entry.inclusionProof;
  const signedNote = SignedNote.fromString(inclusionProof.checkpoint.envelope);
  const checkpoint = LogCheckpoint.fromString(signedNote.note);

  // Verify that the signatures in the checkpoint are all valid
  if (!verifySignedNote(signedNote, tlogs)) {
    throw new VerificationError({
      code: 'TLOG_INCLUSION_PROOF_ERROR',
      message: 'invalid checkpoint signature',
    });
  }

  return checkpoint;
}

// Verifies the signatures in the SignedNote. For each signature, the
// corresponding transparency log is looked up by the key hint and the
// signature is verified against the public key in the transparency log.
// Signatures from unknown signers are ignored, and only the first signature
// from each transparency log is checked. Returns false if any checked
// signature is invalid or if no signature from a trusted log is found.
function verifySignedNote(
  signedNote: SignedNote,
  tlogs: TLogAuthority[]
): boolean {
  const data = Buffer.from(signedNote.note, 'utf-8');
  const checked = new Set<TLogAuthority>();

  for (const signature of signedNote.signatures) {
    // Find the transparency log instance with the matching key hint
    const tlog = tlogs.find(
      (tlog) =>
        crypto.bufferEqual(tlog.logID.subarray(0, 4), signature.keyHint) &&
        // Match the signature name to the base URL of the tlog. The name is
        // attacker-controlled, so it MUST be compared as a literal substring
        // and never coerced into a RegExp (as String.prototype.match would).
        tlog.baseURL.includes(signature.name)
    );

    if (!tlog || checked.has(tlog)) {
      continue;
    }

    if (
      !crypto.verify(
        data,
        tlog.publicKey,
        signature.signature,
        tlog.hashAlgorithm
      )
    ) {
      return false;
    }

    checked.add(tlog);
  }

  return checked.size > 0;
}

// SignedNote represents a signed note from a transparency log checkpoint. Consists
// of a body (or note) and one more signatures calculated over the body. See
// https://github.com/transparency-dev/formats/blob/main/log/README.md#signed-envelope
class SignedNote {
  readonly note: string;
  readonly signatures: TLogSignature[];

  constructor(note: string, signatures: TLogSignature[]) {
    this.note = note;
    this.signatures = signatures;
  }

  // Deserialize a SignedNote from a string
  static fromString(envelope: string): SignedNote {
    if (!envelope.includes(CHECKPOINT_SEPARATOR)) {
      throw new VerificationError({
        code: 'TLOG_INCLUSION_PROOF_ERROR',
        message: 'missing checkpoint separator',
      });
    }

    // Split the note into the header and the data portions at the separator
    const split = envelope.indexOf(CHECKPOINT_SEPARATOR);
    const header = envelope.slice(0, split + 1);
    const data = envelope.slice(split + CHECKPOINT_SEPARATOR.length);

    // Parse each of the signature lines in the data portion into the name and
    // signature. The first four bytes of the signature are the key hint
    // (should match the first four bytes of the log ID), and the rest is the
    // signature itself.
    const signatures: TLogSignature[] = [];
    for (const [, name, signature] of data.matchAll(SIGNATURE_REGEX)) {
      if (signatures.length >= MAX_CHECKPOINT_SIGNATURES) {
        throw new VerificationError({
          code: 'TLOG_INCLUSION_PROOF_ERROR',
          message: 'too many checkpoint signatures',
        });
      }

      const sigBytes = Buffer.from(signature, 'base64');

      if (sigBytes.length < 5) {
        throw new VerificationError({
          code: 'TLOG_INCLUSION_PROOF_ERROR',
          message: 'malformed checkpoint signature',
        });
      }

      signatures.push({
        name,
        keyHint: sigBytes.subarray(0, 4),
        signature: sigBytes.subarray(4),
      });
    }

    if (signatures.length === 0) {
      throw new VerificationError({
        code: 'TLOG_INCLUSION_PROOF_ERROR',
        message: 'no signatures found in checkpoint',
      });
    }

    return new SignedNote(header, signatures);
  }
}

// LogCheckpoint represents a transparency log checkpoint. Consists of the
// following:
//  - origin: the name of the transparency log
//  - logSize: the size of the log at the time of the checkpoint
//  - logHash: the root hash of the log at the time of the checkpoint
//  - rest: the rest of the checkpoint body, which is a list of log entries
// See:
// https://github.com/transparency-dev/formats/blob/main/log/README.md#checkpoint-body
export class LogCheckpoint {
  readonly origin: string;
  readonly logSize: bigint;
  readonly logHash: Buffer;
  readonly rest: string[];

  constructor(
    origin: string,
    logSize: bigint,
    logHash: Buffer,
    rest: string[]
  ) {
    this.origin = origin;
    this.logSize = logSize;
    this.logHash = logHash;
    this.rest = rest;
  }

  static fromString(note: string): LogCheckpoint {
    const lines = note.trimEnd().split('\n');

    if (lines.length < 3) {
      throw new VerificationError({
        code: 'TLOG_INCLUSION_PROOF_ERROR',
        message: 'too few lines in checkpoint header',
      });
    }

    const origin = lines[0];

    // logSize is attacker-controlled and parsed before any signature is
    // verified, so guard against BigInt() throwing an uncaught SyntaxError on
    // malformed input.
    let logSize: bigint;
    try {
      logSize = BigInt(lines[1]);
    } catch {
      throw new VerificationError({
        code: 'TLOG_INCLUSION_PROOF_ERROR',
        message: 'invalid checkpoint log size',
      });
    }
    const rootHash = Buffer.from(lines[2], 'base64');
    const rest = lines.slice(3);

    return new LogCheckpoint(origin, logSize, rootHash, rest);
  }
}
