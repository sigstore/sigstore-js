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
import { bundleFromJSON, TransparencyLogEntry } from '@sigstore/bundle';
import { crypto, json, pem, RFC3161Timestamp } from '@sigstore/core';
import { PublicKeyDetails } from '@sigstore/protobuf-specs';
import { fromPartial } from '@total-typescript/shoehorn';
import assert from 'assert';
import { generateKeyPairSync, sign } from 'crypto';
import { toSignedEntity } from '../bundle';
import { PolicyError, VerificationError } from '../error';
import { CertificateIdentity } from '../shared.types';
import { TrustMaterial, toTrustMaterial } from '../trust';
import * as timestampVerification from '../timestamp';
import { Verifier } from '../verifier';
import * as bundles from './__fixtures__/bundles';
import { trustedRoot } from './__fixtures__/trust';

jest.mock('../timestamp', () => {
  const actual =
    jest.requireActual<typeof import('../timestamp')>('../timestamp');
  return { ...actual, getTSATimestamp: jest.fn(actual.getTSATimestamp) };
});

describe('Verifier', () => {
  describe('constructor', () => {
    const trustMaterial: TrustMaterial = fromPartial({});

    it('should create a new instance', () => {
      const verifier = new Verifier(trustMaterial);
      expect(verifier).toBeDefined();
    });
  });

  describe('#verify', () => {
    const publicKey = crypto.createPublicKey(bundles.PUBLIC_KEY);

    const keys = {
      '9a76331edc1cfd3933040996615b1c06adbe6f9b4f11df4106dcceb66e3bdb1b': {
        rawBytes: publicKey.export({ type: 'spki', format: 'der' }),
        keyDetails: PublicKeyDetails.PKIX_ECDSA_P256_SHA_256,
        validFor: { start: new Date(0) },
      },
    };
    const trustMaterial = toTrustMaterial(trustedRoot, keys);
    const subject = new Verifier(trustMaterial);

    function createLog() {
      const { publicKey, privateKey } = generateKeyPairSync('ed25519');
      const logID = crypto.digest(
        'sha256',
        publicKey.export({ type: 'spki', format: 'der' })
      );
      const authority = {
        logID,
        publicKey,
        baseURL: 'https://test-log.example.com',
        validFor: { start: new Date(0), end: new Date('2100-01-01') },
      };
      return { authority, privateKey };
    }

    // Returns a copy of the given message signature bundle whose only tlog
    // entry is a hashedrekord entry recording the given PEM key or certificate,
    // along with a verifier that trusts the log that issued the entry.
    function withLoggedKey(
      fixture: Parameters<typeof bundleFromJSON>[0],
      entryKey: string
    ) {
      const bundle = bundleFromJSON(fixture);
      assert(bundle.content.$case === 'messageSignature');
      const { messageDigest, signature } = bundle.content.messageSignature;
      const body = Buffer.from(
        json.canonicalize({
          apiVersion: '0.0.1',
          kind: 'hashedrekord',
          spec: {
            data: {
              hash: {
                algorithm: 'sha256',
                value: messageDigest.digest.toString('hex'),
              },
            },
            signature: {
              content: signature.toString('base64'),
              publicKey: { content: Buffer.from(entryKey).toString('base64') },
            },
          },
        })
      );

      const log = createLog();
      const integratedTime =
        bundle.verificationMaterial.tlogEntries[0].integratedTime;
      const payload = {
        body: body.toString('base64'),
        integratedTime: Number(integratedTime),
        logIndex: 0,
        logID: log.authority.logID.toString('hex'),
      };
      bundle.verificationMaterial.tlogEntries = [
        {
          logIndex: '0',
          logId: { keyId: log.authority.logID },
          kindVersion: { kind: 'hashedrekord', version: '0.0.1' },
          integratedTime,
          inclusionPromise: {
            signedEntryTimestamp: sign(
              null,
              Buffer.from(json.canonicalize(payload)),
              log.privateKey
            ),
          },
          canonicalizedBody: body,
        },
      ];

      const verifier = new Verifier({
        ...trustMaterial,
        tlogs: [log.authority],
      });
      return { verifier, entity: toSignedEntity(bundle, bundles.ARTIFACT) };
    }

    describe('when the certificate-signed message signature bundle is valid', () => {
      const subject = new Verifier(trustMaterial, {
        ctlogThreshold: 1,
        tlogThreshold: 1,
        tsaThreshold: 1,
      });
      const bundle = bundleFromJSON(
        bundles.V1.MESSAGE_SIGNATURE.WITH_SIGNING_CERT
      );
      const signedEntity = toSignedEntity(bundle, bundles.ARTIFACT);

      it('returns without error', () => {
        subject.verify(signedEntity);
      });
    });

    describe('when the key-signed message signature bundle is valid', () => {
      const { verifier, entity } = withLoggedKey(
        bundles.V1.MESSAGE_SIGNATURE.WITH_PUBLIC_KEY,
        bundles.PUBLIC_KEY
      );

      it('returns without error', () => {
        verifier.verify(entity);
      });
    });

    describe('when the certificate-signed DSSE bundle is valid', () => {
      const bundle = bundleFromJSON(
        bundles.V1.DSSE.WITH_SIGNING_CERT.TLOG_DSSE
      );
      const signedEntity = toSignedEntity(bundle);

      it('returns without error', () => {
        subject.verify(signedEntity);
      });
    });

    describe('when the certificate-signed message signature v3 bundle is valid', () => {
      const subject = new Verifier(trustMaterial, {
        ctlogThreshold: 1,
        tlogThreshold: 0,
        tsaThreshold: 1,
      });
      const bundle = bundleFromJSON(
        bundles.V3.MESSAGE_SIGNATURE.WITH_SIGNING_CERT
      );
      const signedEntity = toSignedEntity(bundle, bundles.ARTIFACT);

      it('returns without error', () => {
        subject.verify(signedEntity);
      });
    });

    describe('when the certificate-signed Rekor v2 DSSE bundle is valid', () => {
      const bundle = bundleFromJSON(
        bundles.V3.DSSE.WITH_SIGNING_CERT.TLOG_DSSEV002
      );
      const signedEntity = toSignedEntity(bundle);

      it('returns without error', () => {
        subject.verify(signedEntity);
      });
    });

    describe('when the certificate-signed Rekor v2 hashedrekord entry records only the public key', () => {
      const bundle = bundleFromJSON(
        bundles.V3.MESSAGE_SIGNATURE.TLOG_HASHEDREKORDV002
      );
      const signedEntity = toSignedEntity(bundle, bundles.ARTIFACT);

      it('throws an error', () => {
        expect(() => subject.verify(signedEntity)).toThrowWithCode(
          VerificationError,
          'TLOG_BODY_ERROR'
        );
      });
    });

    describe('when the tlog entry records a different key than the bundle', () => {
      const otherKey = generateKeyPairSync('ec', { namedCurve: 'P-256' })
        .publicKey.export({ type: 'spki', format: 'pem' })
        .toString();
      const certificate = pem.fromDER(
        Buffer.from(
          bundles.V1.MESSAGE_SIGNATURE.WITH_SIGNING_CERT.verificationMaterial
            .x509CertificateChain.certificates[0].rawBytes,
          'base64'
        )
      );

      it('accepts a certificate bundle whose entry records its certificate', () => {
        const { verifier, entity } = withLoggedKey(
          bundles.V1.MESSAGE_SIGNATURE.WITH_SIGNING_CERT,
          certificate
        );
        expect(() => verifier.verify(entity)).not.toThrow();
      });

      it.each([
        [
          'certificate',
          'another key',
          bundles.V1.MESSAGE_SIGNATURE.WITH_SIGNING_CERT,
          otherKey,
        ],
        [
          'certificate',
          'only its public key',
          bundles.V1.MESSAGE_SIGNATURE.WITH_SIGNING_CERT,
          bundles.PUBLIC_KEY,
        ],
        [
          'key',
          'another key',
          bundles.V1.MESSAGE_SIGNATURE.WITH_PUBLIC_KEY,
          otherKey,
        ],
        [
          'key',
          'a certificate',
          bundles.V1.MESSAGE_SIGNATURE.WITH_PUBLIC_KEY,
          certificate,
        ],
      ])(
        'rejects a %s bundle whose entry records %s',
        (_, __, fixture, key) => {
          const { verifier, entity } = withLoggedKey(fixture, key);
          expect(() => verifier.verify(entity)).toThrow('key mismatch');
        }
      );
    });

    describe('when the a matching policy is specified', () => {
      const bundle = bundleFromJSON(
        bundles.V1.MESSAGE_SIGNATURE.WITH_SIGNING_CERT
      );
      const signedEntity = toSignedEntity(bundle, bundles.ARTIFACT);
      const policy = {
        subjectAlternativeName: Buffer.from(
          'YnJpYW5AZGVoYW1lci5jb20=',
          'base64'
        ).toString(),
        extensions: {
          issuer: 'https://github.com/login/oauth',
        },
      } satisfies CertificateIdentity;

      it('returns without error', () => {
        subject.verify(signedEntity, policy);
      });
    });

    describe('when the a non-matching policy is specified', () => {
      const { verifier, entity } = withLoggedKey(
        bundles.V1.MESSAGE_SIGNATURE.WITH_PUBLIC_KEY,
        bundles.PUBLIC_KEY
      );
      const policy = {
        subjectAlternativeName: 'foo@bar.com',
        extensions: {},
      } satisfies CertificateIdentity;

      it('throws an error', () => {
        expect(() => verifier.verify(entity, policy)).toThrowWithCode(
          PolicyError,
          'UNTRUSTED_SIGNER_ERROR'
        );
      });
    });

    describe('when the bundle contains duplicate TLog entries', () => {
      const bundle = bundleFromJSON(
        bundles.V1.MESSAGE_SIGNATURE.WITH_SIGNING_CERT
      );

      // Add a duplicate tlog entry
      bundle.verificationMaterial.tlogEntries.push({
        ...bundle.verificationMaterial.tlogEntries[0],
      });

      const signedEntity = toSignedEntity(bundle, bundles.ARTIFACT);

      it('throws an error', () => {
        expect(() => subject.verify(signedEntity)).toThrowWithCode(
          VerificationError,
          'TIMESTAMP_ERROR'
        );
      });
    });

    describe('when the bundle repeats a single inclusion-proof tlog entry', () => {
      // A proof-only entry (no inclusion promise) produces no tlog timestamp,
      // so duplicating it is not caught by the timestamp duplicate check. The
      // tlog counting itself has to reject the repeat, otherwise N copies of
      // one entry would satisfy an N-of-N tlog threshold.
      const subject = new Verifier(trustMaterial, {
        tlogThreshold: 2,
        timestampThreshold: 1,
      });
      const bundle = bundleFromJSON(
        bundles.V3.DSSE.WITH_SIGNING_CERT.TLOG_DSSEV002
      );

      bundle.verificationMaterial.tlogEntries.push({
        ...bundle.verificationMaterial.tlogEntries[0],
      });

      const signedEntity = toSignedEntity(bundle);

      it('throws an error', () => {
        expect(() => subject.verify(signedEntity)).toThrowWithCode(
          VerificationError,
          'TLOG_ERROR'
        );
      });
    });

    describe('when the bundle exceeds the tlog entry or timestamp limits', () => {
      let verifySpy: jest.SpyInstance;

      beforeEach(() => {
        verifySpy = jest.spyOn(crypto, 'verify');
      });

      afterEach(() => {
        verifySpy.mockRestore();
      });

      it('rejects more than 32 tlog entries before verification', () => {
        const bundle = bundleFromJSON(
          bundles.V3.MESSAGE_SIGNATURE.TLOG_HASHEDREKORDV002
        );
        const entry = bundle.verificationMaterial.tlogEntries[0];
        bundle.verificationMaterial.tlogEntries = Array.from(
          { length: 33 },
          (_, i) => ({ ...entry, canonicalizedBody: Buffer.from(String(i)) })
        );

        expect(() =>
          subject.verify(toSignedEntity(bundle, bundles.ARTIFACT))
        ).toThrow('too many tlog entries');
        expect(verifySpy).not.toHaveBeenCalled();
      });

      it('rejects more than 32 signed timestamps before verification', () => {
        const bundle = bundleFromJSON(
          bundles.V3.MESSAGE_SIGNATURE.TLOG_HASHEDREKORDV002
        );
        const tsData = bundle.verificationMaterial.timestampVerificationData!;
        tsData.rfc3161Timestamps = Array(33).fill(tsData.rfc3161Timestamps[0]);

        expect(() =>
          subject.verify(toSignedEntity(bundle, bundles.ARTIFACT))
        ).toThrow('too many signed timestamps');
        expect(verifySpy).not.toHaveBeenCalled();
      });

      it('rejects identical signed timestamps before verification', () => {
        const bundle = bundleFromJSON(
          bundles.V3.MESSAGE_SIGNATURE.TLOG_HASHEDREKORDV002
        );
        const tsData = bundle.verificationMaterial.timestampVerificationData!;
        tsData.rfc3161Timestamps.push(tsData.rfc3161Timestamps[0]);

        expect(() =>
          subject.verify(toSignedEntity(bundle, bundles.ARTIFACT))
        ).toThrow('duplicate timestamp');
        expect(verifySpy).not.toHaveBeenCalled();
      });

      it('rejects duplicate tlog entries before verification', () => {
        const bundle = bundleFromJSON(
          bundles.V3.MESSAGE_SIGNATURE.TLOG_HASHEDREKORDV002
        );
        const entry = bundle.verificationMaterial.tlogEntries[0];
        bundle.verificationMaterial.tlogEntries.push({
          ...entry,
          inclusionProof: {
            ...entry.inclusionProof!,
            checkpoint: { envelope: 'invalid' },
          },
        });
        const subject = new Verifier(trustMaterial, { tlogThreshold: 2 });

        expect(() =>
          subject.verify(toSignedEntity(bundle, bundles.ARTIFACT))
        ).toThrow('duplicate tlog entry');
      });
    });

    describe('when proof-only entries have unauthenticated metadata changes', () => {
      it('rejects a single entry when two entries are required', () => {
        const bundle = bundleFromJSON(
          bundles.V3.DSSE.WITH_SIGNING_CERT.TLOG_DSSEV002
        );
        const subject = new Verifier(trustMaterial, { tlogThreshold: 2 });

        expect(() => subject.verify(toSignedEntity(bundle))).toThrow(
          'expected 2 tlog entries, got 1'
        );
      });

      it.each(['544347', '0', '9007199254740993'])(
        'rejects a duplicate with top-level logIndex %s',
        (logIndex) => {
          const bundle = bundleFromJSON(
            bundles.V3.DSSE.WITH_SIGNING_CERT.TLOG_DSSEV002
          );
          const subject = new Verifier(trustMaterial, { tlogThreshold: 2 });
          const entry = bundle.verificationMaterial.tlogEntries[0];
          bundle.verificationMaterial.tlogEntries.push({ ...entry, logIndex });

          expect(() => subject.verify(toSignedEntity(bundle))).toThrow(
            'duplicate tlog entry'
          );
        }
      );

      it('accepts a single entry with different global and proof-local indices', () => {
        const bundle = bundleFromJSON(
          bundles.V3.DSSE.WITH_SIGNING_CERT.TLOG_DSSEV002
        );
        bundle.verificationMaterial.tlogEntries[0].logIndex = '123456789';

        expect(() => subject.verify(toSignedEntity(bundle))).not.toThrow();
      });

      it('rejects duplicates with equivalent proof-local index encodings', () => {
        const bundle = bundleFromJSON(
          bundles.V3.DSSE.WITH_SIGNING_CERT.TLOG_DSSEV002
        );
        const entry = bundle.verificationMaterial.tlogEntries[0];
        const subject = new Verifier(trustMaterial, { tlogThreshold: 2 });
        bundle.verificationMaterial.tlogEntries.push({
          ...entry,
          logIndex: '544347',
          inclusionProof: {
            ...entry.inclusionProof!,
            logIndex: '0544346',
          },
        });

        expect(() => subject.verify(toSignedEntity(bundle))).toThrow(
          'duplicate tlog entry'
        );
      });

      it.each(['unknown', 'another trusted log', 'the same key hint'])(
        'rejects a duplicate claiming to come from %s',
        (log) => {
          const bundle = bundleFromJSON(
            bundles.V3.DSSE.WITH_SIGNING_CERT.TLOG_DSSEV002
          );
          const entry = bundle.verificationMaterial.tlogEntries[0];
          const sameKeyHint = Buffer.from(entry.logId.keyId);
          sameKeyHint[4] ^= 0xff;
          bundle.verificationMaterial.tlogEntries.push({
            ...entry,
            logId: {
              keyId:
                log === 'unknown'
                  ? Buffer.alloc(32)
                  : log === 'another trusted log'
                    ? trustMaterial.tlogs[0].logID
                    : sameKeyHint,
            },
          });
          const subject = new Verifier(trustMaterial, { tlogThreshold: 2 });

          expect(() => subject.verify(toSignedEntity(bundle))).toThrowWithCode(
            VerificationError,
            'TLOG_INCLUSION_PROOF_ERROR'
          );
        }
      );
    });

    describe('when counting authenticated tlog bodies', () => {
      function createEntries(
        log: ReturnType<typeof createLog>,
        bodies: Buffer[]
      ): TransparencyLogEntry[] {
        const template = bundleFromJSON(
          bundles.V3.DSSE.WITH_SIGNING_CERT.TLOG_DSSEV002
        ).verificationMaterial.tlogEntries[0];
        const leaves = bodies.map((body) =>
          crypto.digest('sha256', Buffer.from([0]), body)
        );
        const root = crypto.digest('sha256', Buffer.from([1]), ...leaves);
        const note = `test-log.example.com\n2\n${root.toString('base64')}\n`;
        const signature = Buffer.concat([
          log.authority.logID.subarray(0, 4),
          sign(null, Buffer.from(note), log.privateKey),
        ]);
        const envelope = `${note}\n\u2014 test-log.example.com ${signature.toString('base64')}\n`;

        return bodies.map((body, index) => ({
          ...template,
          logId: { keyId: log.authority.logID },
          logIndex: String(index),
          canonicalizedBody: body,
          inclusionProof: {
            logIndex: String(index),
            treeSize: '2',
            rootHash: root,
            hashes: [leaves[1 - index]],
            checkpoint: { envelope },
          },
        }));
      }

      it('rejects identical bodies at different authenticated positions in the same log', () => {
        const bundle = bundleFromJSON(
          bundles.V3.DSSE.WITH_SIGNING_CERT.TLOG_DSSEV002
        );
        const log = createLog();
        const body =
          bundle.verificationMaterial.tlogEntries[0].canonicalizedBody;
        bundle.verificationMaterial.tlogEntries = createEntries(log, [
          body,
          body,
        ]);
        const material = { ...trustMaterial, tlogs: [log.authority] };
        const subject = new Verifier(material, { tlogThreshold: 2 });

        expect(() => subject.verify(toSignedEntity(bundle))).toThrow(
          'duplicate tlog entry'
        );
      });

      it('counts identical bodies from different authenticated logs separately', () => {
        const bundle = bundleFromJSON(
          bundles.V3.DSSE.WITH_SIGNING_CERT.TLOG_DSSEV002
        );
        const logs = [createLog(), createLog()];
        const body =
          bundle.verificationMaterial.tlogEntries[0].canonicalizedBody;
        bundle.verificationMaterial.tlogEntries = logs.map(
          (log) => createEntries(log, [body, body])[0]
        );
        const material = {
          ...trustMaterial,
          tlogs: logs.map((log) => log.authority),
        };
        const subject = new Verifier(material, { tlogThreshold: 2 });

        expect(() => subject.verify(toSignedEntity(bundle))).not.toThrow();
      });

      it('counts different authenticated bodies in the same log separately', () => {
        const bundle = bundleFromJSON(
          bundles.V3.DSSE.WITH_SIGNING_CERT.TLOG_DSSEV002
        );
        const log = createLog();
        const body =
          bundle.verificationMaterial.tlogEntries[0].canonicalizedBody;
        bundle.verificationMaterial.tlogEntries = createEntries(log, [
          body,
          Buffer.concat([body, Buffer.from('\n')]),
        ]);
        const material = { ...trustMaterial, tlogs: [log.authority] };
        const subject = new Verifier(material, { tlogThreshold: 2 });

        expect(() => subject.verify(toSignedEntity(bundle))).not.toThrow();
      });

      it('counts integrated timestamps from the same log only once', () => {
        const bundle = bundleFromJSON(
          bundles.V3.MESSAGE_SIGNATURE.TLOG_HASHEDREKORDV002
        );
        const log = createLog();
        const body =
          bundle.verificationMaterial.tlogEntries[0].canonicalizedBody;
        const entries = createEntries(log, [
          body,
          Buffer.concat([body, Buffer.from('\n')]),
        ]);
        for (const [index, entry] of entries.entries()) {
          entry.integratedTime = String(1667957590 + index);
          const payload = {
            body: entry.canonicalizedBody.toString('base64'),
            integratedTime: Number(entry.integratedTime),
            logIndex: Number(entry.logIndex),
            logID: entry.logId.keyId.toString('hex'),
          };
          entry.inclusionPromise = {
            signedEntryTimestamp: sign(
              null,
              Buffer.from(json.canonicalize(payload)),
              log.privateKey
            ),
          };
        }
        bundle.verificationMaterial.tlogEntries = entries;
        bundle.verificationMaterial.timestampVerificationData = undefined;
        const material = { ...trustMaterial, tlogs: [log.authority] };
        const subject = new Verifier(material, { timestampThreshold: 2 });

        expect(() =>
          subject.verify(toSignedEntity(bundle, bundles.ARTIFACT))
        ).toThrow('expected 2 timestamps, got 1');
      });

      it.each(['promise-only', 'proof-and-promise'])(
        'rejects identical bodies with %s inclusion at different indices',
        (inclusion) => {
          const bundle = bundleFromJSON(
            bundles.V3.DSSE.WITH_SIGNING_CERT.TLOG_DSSEV002
          );
          const log = createLog();
          const body =
            bundle.verificationMaterial.tlogEntries[0].canonicalizedBody;
          const entries = createEntries(log, [body, body]);
          for (const entry of entries) {
            const payload = {
              body: body.toString('base64'),
              integratedTime: Number(entry.integratedTime),
              logIndex: Number(entry.logIndex),
              logID: entry.logId.keyId.toString('hex'),
            };
            entry.inclusionPromise = {
              signedEntryTimestamp: sign(
                null,
                Buffer.from(json.canonicalize(payload)),
                log.privateKey
              ),
            };
            if (inclusion === 'promise-only') {
              entry.inclusionProof = undefined;
            }
          }
          bundle.verificationMaterial.tlogEntries = entries;
          const material = { ...trustMaterial, tlogs: [log.authority] };
          const subject = new Verifier(material, { tlogThreshold: 2 });

          expect(() => subject.verify(toSignedEntity(bundle))).toThrow(
            'duplicate tlog entry'
          );
        }
      );
    });

    describe('when the tlog timestamp threshold is not met', () => {
      const subject = new Verifier(trustMaterial, { tlogThreshold: 2 });
      const bundle = bundleFromJSON(
        bundles.V1.MESSAGE_SIGNATURE.WITH_SIGNING_CERT
      );
      const signedEntity = toSignedEntity(bundle);

      it('throws an error', () => {
        expect(() => subject.verify(signedEntity)).toThrowWithCode(
          VerificationError,
          'TLOG_ERROR'
        );
      });
    });

    describe('when the tlog entry has no inclusion promise', () => {
      const bundle = bundleFromJSON(
        bundles.V1.MESSAGE_SIGNATURE.WITH_SIGNING_CERT
      );

      bundle.verificationMaterial.tlogEntries[0].inclusionPromise = undefined;

      const signedEntity = toSignedEntity(bundle);

      it('throws an error', () => {
        expect(() => subject.verify(signedEntity)).toThrowWithCode(
          VerificationError,
          'TLOG_MISSING_INCLUSION_ERROR'
        );
      });
    });

    describe('when the timestamp threshold is not met', () => {
      const subject = new Verifier(trustMaterial, { timestampThreshold: 3 });
      const bundle = bundleFromJSON(
        bundles.V1.MESSAGE_SIGNATURE.WITH_SIGNING_CERT
      );
      const signedEntity = toSignedEntity(bundle);

      it('throws an error', () => {
        expect(() => subject.verify(signedEntity)).toThrowWithCode(
          VerificationError,
          'TIMESTAMP_ERROR'
        );
      });
    });

    describe('when counting timestamp authorities', () => {
      const timestamp = new Date('2022-11-09T01:33:10.000Z');

      afterEach(() => {
        jest.mocked(timestampVerification.getTSATimestamp).mockReset();
        jest
          .mocked(timestampVerification.getTSATimestamp)
          .mockImplementation(
            jest.requireActual<typeof import('../timestamp')>('../timestamp')
              .getTSATimestamp
          );
      });

      function entityWithTimestamps(ids: number[]) {
        const bundle = bundleFromJSON(
          bundles.V1.MESSAGE_SIGNATURE.WITH_PUBLIC_KEY
        );
        bundle.verificationMaterial.tlogEntries = [];
        const entity = toSignedEntity(bundle, bundles.ARTIFACT);
        entity.timestamps = ids.map((id) => ({
          $case: 'timestamp-authority' as const,
          // Only duplicate detection reads the DER; TSA verification is mocked.
          timestamp: RFC3161Timestamp.parse(
            Buffer.from([0x30, 0x03, 0x02, 0x01, id])
          ),
        }));
        return entity;
      }

      it('does not count two timestamps from one authority twice', () => {
        jest
          .mocked(timestampVerification.getTSATimestamp)
          .mockReturnValueOnce({
            type: 'timestamp-authority',
            uri: 'https://tsa.example',
            timestamp,
          })
          .mockReturnValueOnce({
            type: 'timestamp-authority',
            uri: 'https://tsa.example',
            timestamp: new Date(timestamp.getTime() + 1000),
          });

        const subject = new Verifier(trustMaterial, { timestampThreshold: 2 });
        expect(() => subject.verify(entityWithTimestamps([0, 1]))).toThrow(
          'expected 2 timestamps, got 1'
        );
      });

      it('counts timestamps from distinct authorities', () => {
        jest
          .mocked(timestampVerification.getTSATimestamp)
          .mockReturnValueOnce({
            type: 'timestamp-authority',
            uri: 'https://one.example',
            timestamp,
          })
          .mockReturnValueOnce({
            type: 'timestamp-authority',
            uri: 'https://two.example',
            timestamp,
          });

        const subject = new Verifier(trustMaterial, {
          timestampThreshold: 2,
          tlogThreshold: 0,
        });
        expect(() => subject.verify(entityWithTimestamps([0, 1]))).not.toThrow();
      });

      it('checks the signing key against every timestamp from an authority', () => {
        jest
          .mocked(timestampVerification.getTSATimestamp)
          .mockReturnValueOnce({
            type: 'timestamp-authority',
            uri: 'https://tsa.example',
            timestamp,
          })
          .mockReturnValueOnce({
            type: 'timestamp-authority',
            uri: 'https://tsa.example',
            timestamp: new Date(timestamp.getTime() + 1000),
          });
        const material = {
          ...trustMaterial,
          publicKey: () => ({
            publicKey,
            validFor: (date: Date) => date.getTime() <= timestamp.getTime(),
          }),
        };
        const subject = new Verifier(material);

        expect(() => subject.verify(entityWithTimestamps([0, 1]))).toThrow(
          'Public key is not valid for timestamp'
        );
      });

      it('counts authorities without a URI only once', () => {
        jest
          .mocked(timestampVerification.getTSATimestamp)
          .mockReturnValueOnce({
            type: 'timestamp-authority',
            uri: '',
            timestamp,
          })
          .mockReturnValueOnce({
            type: 'timestamp-authority',
            uri: '',
            timestamp: new Date(timestamp.getTime() + 1000),
          });

        const subject = new Verifier(trustMaterial, { timestampThreshold: 2 });
        expect(() => subject.verify(entityWithTimestamps([0, 1]))).toThrow(
          'expected 2 timestamps, got 1'
        );
      });

      it('rejects repeated identical timestamps', () => {
        jest.mocked(timestampVerification.getTSATimestamp).mockReturnValue({
          type: 'timestamp-authority',
          uri: 'https://tsa.example',
          timestamp,
        });

        expect(() => subject.verify(entityWithTimestamps([0, 0]))).toThrow(
          'duplicate timestamp'
        );
      });
    });

    describe('when the ctlog threshold is not met', () => {
      const subject = new Verifier(trustMaterial, { ctlogThreshold: 2 });
      const bundle = bundleFromJSON(
        bundles.V1.MESSAGE_SIGNATURE.WITH_SIGNING_CERT
      );
      const signedEntity = toSignedEntity(bundle);

      it('throws an error', () => {
        expect(() => subject.verify(signedEntity)).toThrowWithCode(
          VerificationError,
          'CERTIFICATE_ERROR'
        );
      });
    });

    describe('when the bundle signature cannot be verified', () => {
      const bundle = bundleFromJSON(
        bundles.V1.MESSAGE_SIGNATURE.WITH_SIGNING_CERT
      );
      const signedEntity = toSignedEntity(
        bundle,
        Buffer.from('not the artifact')
      );

      it('throws an error', () => {
        expect(() => subject.verify(signedEntity)).toThrowWithCode(
          VerificationError,
          'SIGNATURE_ERROR'
        );
      });
    });
  });
});
