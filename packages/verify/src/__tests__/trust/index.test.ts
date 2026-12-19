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
import { PublicKeyDetails, type TrustedRoot } from '@sigstore/protobuf-specs';
import { VerificationError } from '../../error';
import { toTrustMaterial } from '../../trust';
import { trustedRoot } from '../__fixtures__/trust';

describe('toTrustMaterial', () => {
  it('returns a TrustMaterial', () => {
    const result = toTrustMaterial(trustedRoot);
    expect(result).toBeDefined();
    expect(result.certificateAuthorities).toHaveLength(2);
    expect(result.timestampAuthorities).toHaveLength(2);
    expect(result.timestampAuthorities[0].uri).toBe(
      trustedRoot.timestampAuthorities[0].uri
    );
    expect(result.tlogs).toHaveLength(2);
    expect(result.ctlogs).toHaveLength(3);

    expect(() => result.publicKey('FOO')).toThrowWithCode(
      VerificationError,
      'PUBLIC_KEY_ERROR'
    );
  });

  it('treats a missing validFor as unbounded', () => {
    const result = toTrustMaterial(trustedRoot);

    expect(trustedRoot.tlogs[0].publicKey?.validFor).toBeUndefined();
    expect(result.tlogs[0].validFor.start).toEqual(new Date(0));
    expect(result.tlogs[0].validFor.end).toEqual(new Date(8640000000000000));
  });

  it('treats a validFor without an end as open-ended', () => {
    const result = toTrustMaterial(trustedRoot);

    const tsa = trustedRoot.timestampAuthorities[1];
    expect(tsa.validFor?.start).toBeDefined();
    expect(tsa.validFor?.end).toBeUndefined();
    expect(result.timestampAuthorities[1].validFor.start).toEqual(
      tsa.validFor?.start
    );
    expect(result.timestampAuthorities[1].validFor.end).toEqual(
      new Date(8640000000000000)
    );
  });

  describe('when a validFor is missing its start', () => {
    const missingStart = { start: undefined, end: new Date() };

    it('rejects a tlog', () => {
      const tlog = trustedRoot.tlogs[0];
      const root: TrustedRoot = {
        ...trustedRoot,
        tlogs: [
          {
            ...tlog,
            publicKey: { ...tlog.publicKey!, validFor: missingStart },
          },
        ],
      };

      expect(() => toTrustMaterial(root)).toThrowWithCode(
        VerificationError,
        'TLOG_ERROR'
      );
    });

    it('rejects a ctlog', () => {
      const ctlog = trustedRoot.ctlogs[0];
      const root: TrustedRoot = {
        ...trustedRoot,
        ctlogs: [
          {
            ...ctlog,
            publicKey: { ...ctlog.publicKey!, validFor: missingStart },
          },
        ],
      };

      expect(() => toTrustMaterial(root)).toThrowWithCode(
        VerificationError,
        'CERTIFICATE_ERROR'
      );
    });

    it('rejects a certificate authority', () => {
      const root: TrustedRoot = {
        ...trustedRoot,
        certificateAuthorities: [
          { ...trustedRoot.certificateAuthorities[0], validFor: missingStart },
        ],
      };

      expect(() => toTrustMaterial(root)).toThrowWithCode(
        VerificationError,
        'CERTIFICATE_ERROR'
      );
    });

    it('rejects a timestamp authority', () => {
      const root: TrustedRoot = {
        ...trustedRoot,
        timestampAuthorities: [
          { ...trustedRoot.timestampAuthorities[0], validFor: missingStart },
        ],
      };

      expect(() => toTrustMaterial(root)).toThrowWithCode(
        VerificationError,
        'TIMESTAMP_ERROR'
      );
    });
  });

  describe('tlog signature hash algorithm', () => {
    const withKeyDetails = (keyDetails: PublicKeyDetails) => ({
      ...trustedRoot,
      tlogs: [
        {
          ...trustedRoot.tlogs[0],
          publicKey: { ...trustedRoot.tlogs[0].publicKey!, keyDetails },
        },
      ],
    });

    it.each([
      [PublicKeyDetails.PKIX_ECDSA_P256_SHA_256, undefined],
      [PublicKeyDetails.PKIX_ECDSA_P384_SHA_256, undefined],
      [PublicKeyDetails.PKIX_ECDSA_P384_SHA_384, 'sha384'],
      [PublicKeyDetails.PKIX_ECDSA_P521_SHA_512, 'sha512'],
    ])('maps key details %s to %s', (keyDetails, expected) => {
      const result = toTrustMaterial(withKeyDetails(keyDetails));
      expect(result.tlogs[0].hashAlgorithm).toBe(expected);
    });
  });

  describe('RSA key encodings', () => {
    const spkiRsaKey = Buffer.from(
      'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtqRisjuTMyGTinv12J1ObZwR+zDvDru6ef73iot05IvJP2iLAjTtPgB/BbWVFoKdUT+du1FPOj44NnOrGPPogguDc/ZrGnV0DDbpHtzJk6aZrKfJqV5VrdIGhjC4VZSe1GCifvqS2pgrZDiLjU4H0reGWv2jfPvzTzJ+L0Vk0nZxzmGzZUo1d0ASlVXG+QaTZybz3KBWmDgQAqEhuFryF9VUz8QJZ+pGC1TvqQXitibmFzOW0RmT5iZfid6Gx8w6dROl/kI5udshnrYbcnS79UGnq4Ndgrm6b7Nxe4ZvJycsz+w4maGvIdP8+hg3zYK/wfbnCwsMd/xOZJfIT2YPMwIDAQAB',
      'base64'
    );

    const withLogKey = (keyDetails: PublicKeyDetails, rawBytes: Buffer) => ({
      ...trustedRoot,
      tlogs: [
        {
          ...trustedRoot.tlogs[0],
          publicKey: {
            ...trustedRoot.tlogs[0].publicKey!,
            rawBytes,
            keyDetails,
          },
        },
      ],
      ctlogs: [
        {
          ...trustedRoot.ctlogs[0],
          publicKey: {
            ...trustedRoot.ctlogs[0].publicKey!,
            rawBytes,
            keyDetails,
          },
        },
      ],
    });

    it.each([
      PublicKeyDetails.PKIX_RSA_PKCS1V5,
      PublicKeyDetails.PKIX_RSA_PKCS1V15_2048_SHA256,
      PublicKeyDetails.PKIX_RSA_PKCS1V15_3072_SHA256,
      PublicKeyDetails.PKIX_RSA_PKCS1V15_4096_SHA256,
      PublicKeyDetails.PKIX_RSA_PSS,
      PublicKeyDetails.PKIX_RSA_PSS_2048_SHA256,
      PublicKeyDetails.PKIX_RSA_PSS_3072_SHA256,
      PublicKeyDetails.PKIX_RSA_PSS_4096_SHA256,
    ])('parses PKIX RSA key details %s as SPKI', (keyDetails) => {
      const result = toTrustMaterial(withLogKey(keyDetails, spkiRsaKey));
      expect(result.tlogs[0].publicKey.asymmetricKeyType).toBe('rsa');
      expect(result.ctlogs[0].publicKey.asymmetricKeyType).toBe('rsa');
    });

    it.each([
      PublicKeyDetails.PKCS1_RSA_PKCS1V5,
      PublicKeyDetails.PKCS1_RSA_PSS,
    ])('parses legacy PKCS#1 RSA key details %s as PKCS#1', (keyDetails) => {
      const pkcs1RsaKey = trustedRoot.ctlogs[0].publicKey!.rawBytes!;
      const result = toTrustMaterial(withLogKey(keyDetails, pkcs1RsaKey));
      expect(result.ctlogs[0].publicKey.asymmetricKeyType).toBe('rsa');
    });
  });

  describe('when provided with keys', () => {
    const keys = {
      FOO: {
        rawBytes: Buffer.from(
          'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2G2Y+2tabdTV5BcGiBIx0a9fAFwrkBbmLSGtks4L3qX6yYY0zufBnhC8Ur/iy55GhWP/9A/bY2LhC30M9+RYtw==',
          'base64'
        ),
        keyDetails: 0,
      },
      BAR: {
        rawBytes: Buffer.from(
          'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2G2Y+2tabdTV5BcGiBIx0a9fAFwrkBbmLSGtks4L3qX6yYY0zufBnhC8Ur/iy55GhWP/9A/bY2LhC30M9+RYtw==',
          'base64'
        ),
        keyDetails: 0,
        validFor: {
          start: new Date(0),
          end: new Date(0),
        },
      },
      BAZ: {
        rawBytes: Buffer.from(
          'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2G2Y+2tabdTV5BcGiBIx0a9fAFwrkBbmLSGtks4L3qX6yYY0zufBnhC8Ur/iy55GhWP/9A/bY2LhC30M9+RYtw==',
          'base64'
        ),
        keyDetails: 0,
        validFor: {
          start: undefined,
        },
      },
    };

    it('implements a key look-up function', () => {
      const result = toTrustMaterial(trustedRoot, keys);
      expect(result.publicKey).toBeDefined();

      const key1 = result.publicKey('FOO');
      expect(key1).toBeDefined();
      expect(key1.validFor(new Date())).toBe(true);

      const key2 = result.publicKey('BAR');
      expect(key2).toBeDefined();
      expect(key2.validFor(new Date())).toBe(false);

      expect(() => result.publicKey('BAZ')).toThrowWithCode(
        VerificationError,
        'PUBLIC_KEY_ERROR'
      );

      expect(() => result.publicKey('BEEF')).toThrowWithCode(
        VerificationError,
        'PUBLIC_KEY_ERROR'
      );
    });

    it('parses legacy PKCS#1 keys using their key details', () => {
      const rawBytes = trustedRoot.ctlogs[0].publicKey!.rawBytes!;
      const result = toTrustMaterial(trustedRoot, {
        LEGACY: {
          rawBytes,
          keyDetails: PublicKeyDetails.PKCS1_RSA_PKCS1V5,
        },
      });
      expect(result.publicKey('LEGACY').publicKey.asymmetricKeyType).toBe(
        'rsa'
      );
    });
  });

  describe('when provided with a key finder function', () => {
    const key = {
      /* eslint-disable-next-line @typescript-eslint/no-explicit-any */
      publicKey: 'fake-key' as any,
      validFor: () => true,
    };

    it('uses the provided function', () => {
      const result = toTrustMaterial(trustedRoot, () => key);
      expect(result.publicKey('FOO')).toEqual(key);
    });
  });
});
