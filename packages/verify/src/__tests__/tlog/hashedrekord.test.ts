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
import { bundleFromJSON } from '@sigstore/bundle';
import { signatureContent } from '../../bundle';
import { VerificationError } from '../../error';
import {
  verifyHashedRekordTLogBody,
  verifyHashedRekordTLogBodyV2,
} from '../../tlog/hashedrekord';
import * as bundles from '../__fixtures__/bundles';
import { signingKey } from '../__fixtures__/keys';
import { crypto } from '@sigstore/core';
import { generateKeyPairSync } from 'crypto';
import type { SigningKey } from '../../shared.types';

import { Entry } from '@sigstore/protobuf-specs/rekor/v2';
import type { ProposedHashedRekordEntry } from '@sigstore/rekor-types';

describe('verifyHashedRekordTLogBody', () => {
  describe('when everything is valid', () => {
    const bundle = bundleFromJSON(
      bundles.V1.MESSAGE_SIGNATURE.WITH_SIGNING_CERT
    );
    const tlogEntry = bundle.verificationMaterial.tlogEntries[0];
    const body: ProposedHashedRekordEntry = JSON.parse(
      tlogEntry.canonicalizedBody.toString('utf8')
    );
    const content = signatureContent(bundle);

    it('does NOT throw an error', () => {
      expect(
        verifyHashedRekordTLogBody(body, content, signingKey(bundle))
      ).toBeUndefined();
    });
  });

  describe('when the apiVersion is unsupported', () => {
    const bundle = bundleFromJSON(
      bundles.V1.MESSAGE_SIGNATURE.WITH_SIGNING_CERT
    );
    const tlogEntry = bundle.verificationMaterial.tlogEntries[0];
    const body: ProposedHashedRekordEntry = JSON.parse(
      tlogEntry.canonicalizedBody.toString('utf8')
    );
    const content = signatureContent(bundle);

    beforeEach(() => {
      /* eslint-disable-next-line @typescript-eslint/no-explicit-any */
      (body as any).apiVersion = '0.0.0';
    });

    it('throws an error', () => {
      expect(() =>
        verifyHashedRekordTLogBody(body, content, signingKey(bundle))
      ).toThrowWithCode(VerificationError, 'TLOG_BODY_ERROR');
    });
  });

  describe('when the tlog entry body is missing the signature', () => {
    const bundle = bundleFromJSON(
      bundles.V1.MESSAGE_SIGNATURE.WITH_SIGNING_CERT
    );
    const tlogEntry = bundle.verificationMaterial.tlogEntries[0];
    const body: ProposedHashedRekordEntry = JSON.parse(
      tlogEntry.canonicalizedBody.toString('utf8')
    );
    const content = signatureContent(bundle);

    beforeEach(() => {
      body.spec.signature.content = undefined;
    });

    it('throws an error', () => {
      expect(() =>
        verifyHashedRekordTLogBody(body, content, signingKey(bundle))
      ).toThrowWithCode(VerificationError, 'TLOG_BODY_ERROR');
    });
  });

  describe('when the tlog entry body is missing the hash', () => {
    const bundle = bundleFromJSON(
      bundles.V1.MESSAGE_SIGNATURE.WITH_SIGNING_CERT
    );
    const tlogEntry = bundle.verificationMaterial.tlogEntries[0];
    const body: ProposedHashedRekordEntry = JSON.parse(
      tlogEntry.canonicalizedBody.toString('utf8')
    );
    const content = signatureContent(bundle);

    beforeEach(() => {
      body.spec.data.hash = undefined;
    });

    it('throws an error', () => {
      expect(() =>
        verifyHashedRekordTLogBody(body, content, signingKey(bundle))
      ).toThrowWithCode(VerificationError, 'TLOG_BODY_ERROR');
    });
  });

  describe('when the signature does NOT match the value in the tlog entry', () => {
    const bundle = bundleFromJSON(
      bundles.V1.MESSAGE_SIGNATURE.WITH_SIGNING_CERT
    );
    const tlogEntry = bundle.verificationMaterial.tlogEntries[0];
    const body: ProposedHashedRekordEntry = JSON.parse(
      tlogEntry.canonicalizedBody.toString('utf8')
    );
    const content = signatureContent(bundle);

    beforeEach(() => {
      body.spec.signature.content = Buffer.from('oops').toString('base64');
    });

    it('throws an error', () => {
      expect(() =>
        verifyHashedRekordTLogBody(body, content, signingKey(bundle))
      ).toThrowWithCode(VerificationError, 'TLOG_BODY_ERROR');
    });
  });

  describe('when the digest does NOT match the value in the tlog entry', () => {
    const bundle = bundleFromJSON(
      bundles.V1.MESSAGE_SIGNATURE.WITH_SIGNING_CERT
    );
    const tlogEntry = bundle.verificationMaterial.tlogEntries[0];
    const body: ProposedHashedRekordEntry = JSON.parse(
      tlogEntry.canonicalizedBody.toString('utf8')
    );
    const content = signatureContent(bundle);

    beforeEach(() => {
      body.spec.data.hash!.value = Buffer.from('oops').toString('base64');
    });

    it('throws an error', () => {
      expect(() =>
        verifyHashedRekordTLogBody(body, content, signingKey(bundle))
      ).toThrowWithCode(VerificationError, 'TLOG_BODY_ERROR');
    });
  });

  describe('when the tlog entry records a different key', () => {
    const bundle = bundleFromJSON(
      bundles.V1.MESSAGE_SIGNATURE.WITH_SIGNING_CERT
    );
    const tlogEntry = bundle.verificationMaterial.tlogEntries[0];
    const body: ProposedHashedRekordEntry = JSON.parse(
      tlogEntry.canonicalizedBody.toString('utf8')
    );
    const content = signatureContent(bundle);
    const otherKey = generateKeyPairSync('ec', { namedCurve: 'P-256' })
      .publicKey.export({ type: 'spki', format: 'pem' })
      .toString();

    beforeEach(() => {
      body.spec.signature.publicKey = {
        content: Buffer.from(otherKey).toString('base64'),
      };
    });

    it('throws an error', () => {
      expect(() =>
        verifyHashedRekordTLogBody(body, content, signingKey(bundle))
      ).toThrow('key mismatch');
    });
  });

  describe('when the tlog entry key is not PEM-encoded', () => {
    const bundle = bundleFromJSON(
      bundles.V1.MESSAGE_SIGNATURE.WITH_SIGNING_CERT
    );
    const tlogEntry = bundle.verificationMaterial.tlogEntries[0];
    const body: ProposedHashedRekordEntry = JSON.parse(
      tlogEntry.canonicalizedBody.toString('utf8')
    );
    const content = signatureContent(bundle);

    beforeEach(() => {
      body.spec.signature.publicKey = {
        content: Buffer.from('oops').toString('base64'),
      };
    });

    it('throws an error', () => {
      expect(() =>
        verifyHashedRekordTLogBody(body, content, signingKey(bundle))
      ).toThrow('key mismatch');
    });
  });

  describe('when the tlog entry is missing the key', () => {
    const bundle = bundleFromJSON(
      bundles.V1.MESSAGE_SIGNATURE.WITH_SIGNING_CERT
    );
    const tlogEntry = bundle.verificationMaterial.tlogEntries[0];
    const body: ProposedHashedRekordEntry = JSON.parse(
      tlogEntry.canonicalizedBody.toString('utf8')
    );
    const content = signatureContent(bundle);

    beforeEach(() => {
      body.spec.signature.publicKey = undefined;
    });

    it('throws an error', () => {
      expect(() =>
        verifyHashedRekordTLogBody(body, content, signingKey(bundle))
      ).toThrow('key mismatch');
    });
  });
});

describe('verifyHashedRekordTLogBodyV2', () => {
  const bundle = bundleFromJSON(
    bundles.V3.MESSAGE_SIGNATURE.TLOG_HASHEDREKORDV002
  );
  const tlogEntry = bundle.verificationMaterial.tlogEntries[0];
  const content = signatureContent(bundle);

  // This entry records only the public key of the bundle's signing certificate
  const certKey = signingKey(bundle) as Extract<
    SigningKey,
    { $case: 'certificate' }
  >;
  const entryKey: SigningKey = {
    $case: 'public-key',
    key: crypto.createPublicKey(certKey.certificate.publicKey),
  };

  describe('when everything is valid', () => {
    const body = Entry.fromJSON(
      JSON.parse(tlogEntry.canonicalizedBody.toString('utf8'))
    );

    it('does NOT throw an error', () => {
      expect(
        verifyHashedRekordTLogBodyV2(body, content, entryKey)
      ).toBeUndefined();
    });
  });

  describe('when the spec is missing', () => {
    const body = Entry.fromJSON(
      JSON.parse(tlogEntry.canonicalizedBody.toString('utf8'))
    );

    body.spec = undefined;

    it('throws an error', () => {
      expect(() =>
        verifyHashedRekordTLogBodyV2(body, content, entryKey)
      ).toThrowWithCode(VerificationError, 'TLOG_BODY_ERROR');
    });
  });

  describe('when the spec is unsupported', () => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const body: any = Entry.fromJSON(
      JSON.parse(tlogEntry.canonicalizedBody.toString('utf8'))
    );

    body.spec = { spec: { $case: 'unknownSpec', unknownSpec: {} } };

    it('throws an error', () => {
      expect(() =>
        verifyHashedRekordTLogBodyV2(body, content, entryKey)
      ).toThrowWithCode(VerificationError, 'TLOG_BODY_ERROR');
    });
  });

  describe('when the digest does NOT match the value in the dsse entry', () => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const body: any = Entry.fromJSON(
      JSON.parse(tlogEntry.canonicalizedBody.toString('utf8'))
    );

    body.spec.spec.hashedRekordV002.data.digest = {
      content: Buffer.from('oops'),
    };

    it('throws an error', () => {
      expect(() =>
        verifyHashedRekordTLogBodyV2(body, content, entryKey)
      ).toThrowWithCode(VerificationError, 'TLOG_BODY_ERROR');
    });
  });

  describe('when the digest is missing in the dsse entry', () => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const body: any = Entry.fromJSON(
      JSON.parse(tlogEntry.canonicalizedBody.toString('utf8'))
    );

    delete body.spec.spec.hashedRekordV002.data.digest;

    it('throws an error', () => {
      expect(() =>
        verifyHashedRekordTLogBodyV2(body, content, entryKey)
      ).toThrowWithCode(VerificationError, 'TLOG_BODY_ERROR');
    });
  });

  describe('when the signature does NOT match the value in the dsse entry', () => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const body: any = Entry.fromJSON(
      JSON.parse(tlogEntry.canonicalizedBody.toString('utf8'))
    );

    body.spec.spec.hashedRekordV002.signature.content = {
      content: Buffer.from('oops'),
    };

    it('throws an error', () => {
      expect(() =>
        verifyHashedRekordTLogBodyV2(body, content, entryKey)
      ).toThrowWithCode(VerificationError, 'TLOG_BODY_ERROR');
    });
  });

  describe('when the signature is missing in the dsse entry', () => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const body: any = Entry.fromJSON(
      JSON.parse(tlogEntry.canonicalizedBody.toString('utf8'))
    );

    delete body.spec.spec.hashedRekordV002.signature.content;

    it('throws an error', () => {
      expect(() =>
        verifyHashedRekordTLogBodyV2(body, content, entryKey)
      ).toThrowWithCode(VerificationError, 'TLOG_BODY_ERROR');
    });
  });

  describe('when the tlog entry does not record the signing certificate', () => {
    const body = Entry.fromJSON(
      JSON.parse(tlogEntry.canonicalizedBody.toString('utf8'))
    );

    it('throws an error', () => {
      expect(() =>
        verifyHashedRekordTLogBodyV2(body, content, certKey)
      ).toThrow('key mismatch');
    });
  });

  describe('when the tlog entry is missing the verifier', () => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const body: any = Entry.fromJSON(
      JSON.parse(tlogEntry.canonicalizedBody.toString('utf8'))
    );

    delete body.spec.spec.hashedRekordV002.signature.verifier;

    it('throws an error', () => {
      expect(() =>
        verifyHashedRekordTLogBodyV2(body, content, entryKey)
      ).toThrow('key mismatch');
    });
  });
});
