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
import { ASN1Obj, X509Certificate } from '@sigstore/core';
import { VerificationError } from '../../error';
import {
  CertificateChainVerifier,
  verifyCertificateChain,
  verifySigningCertificateProfile,
} from '../../key/certificate';
import { certificates, profileCertificates } from '../__fixtures__/certs';

import type { CertAuthority } from '../../trust';

describe('verifyCertificateChain', () => {
  const rootCert = X509Certificate.parse(certificates.root);
  const intCert = X509Certificate.parse(certificates.intermediate);
  const leafCert = X509Certificate.parse(certificates.leaf);
  const invalidLeafCert = X509Certificate.parse(certificates.invalidleaf);
  const invalidIntCert = X509Certificate.parse(certificates.invalidint);
  const deepLeafCert = X509Certificate.parse(certificates.deepleaf);
  const timestamp = new Date('2023-01-01');

  describe('when there are no matching CAs', () => {
    const cas: CertAuthority[] = [
      {
        certChain: [leafCert],
        validFor: { start: new Date(0), end: new Date('2100-01-01') },
      },
    ];

    it('throws an error', () => {
      expect(() =>
        verifyCertificateChain(timestamp, rootCert, cas)
      ).toThrowWithCode(VerificationError, 'CERTIFICATE_ERROR');
    });
  });

  describe('when no path contains a trusted cert', () => {
    const cas: CertAuthority[] = [];

    it('throws an error', () => {
      expect(() =>
        verifyCertificateChain(timestamp, rootCert, cas)
      ).toThrowWithCode(VerificationError, 'CERTIFICATE_ERROR');
    });
  });

  describe('when the certificate issuer cannot be located', () => {
    const cas: CertAuthority[] = [];

    it('throws an error', () => {
      expect(() =>
        verifyCertificateChain(timestamp, leafCert, cas)
      ).toThrowWithCode(VerificationError, 'CERTIFICATE_ERROR');
    });
  });

  describe('when a non-CA cert is used to sign the leaf', () => {
    const cas: CertAuthority[] = [
      {
        certChain: [rootCert, intCert, leafCert],
        validFor: { start: new Date(0), end: new Date('2100-01-01') },
      },
    ];

    it('throws an error', () => {
      expect(() =>
        verifyCertificateChain(timestamp, invalidLeafCert, cas)
      ).toThrowWithCode(VerificationError, 'CERTIFICATE_ERROR');
    });
  });

  describe('when the pathlen constraint is violated', () => {
    const cas: CertAuthority[] = [
      {
        certChain: [rootCert, intCert, invalidIntCert],
        validFor: { start: new Date(0), end: new Date('2100-01-01') },
      },
    ];

    it('throws an error', () => {
      expect(() =>
        verifyCertificateChain(timestamp, deepLeafCert, cas)
      ).toThrowWithCode(VerificationError, 'CERTIFICATE_ERROR');
    });
  });

  describe('when the cert chain is valid', () => {
    const cas: CertAuthority[] = [
      {
        certChain: [rootCert, intCert],
        validFor: { start: new Date(0), end: new Date('2100-01-01') },
      },
    ];

    it('does not throw an error', () => {
      expect(() =>
        verifyCertificateChain(timestamp, leafCert, cas)
      ).not.toThrow();
    });

    it('returns the trusted chain', () => {
      const trustedChain = verifyCertificateChain(timestamp, leafCert, cas);
      expect(trustedChain).toBeDefined();
      expect(trustedChain).toHaveLength(3);

      // The first cert in the chain is the leaf cert
      expect(trustedChain[0]).toEqual(leafCert);
    });
  });

  describe('when a certificate has invalid extensions', () => {
    afterEach(() => {
      jest.restoreAllMocks();
    });

    it.each(['leaf', 'intermediate'])(
      'rejects duplicate extension OIDs on the %s',
      (position) => {
        const leaf = X509Certificate.parse(certificates.leaf);
        const intermediate = X509Certificate.parse(certificates.intermediate);
        const cert = position === 'leaf' ? leaf : intermediate;
        const extensions = cert.extensions;
        jest
          .spyOn(cert, 'extensions', 'get')
          .mockReturnValue([...extensions, extensions[0]]);

        const verifier = new CertificateChainVerifier({
          trustedCerts: [rootCert, intermediate],
          untrustedCert: leaf,
          timestamp,
        });
        expect(() => verifier.verify()).toThrow(
          'duplicate certificate extension'
        );
      }
    );

    it('rejects an unsupported critical extension', () => {
      const leaf = X509Certificate.parse(certificates.leaf);
      const extensions = leaf.extensions;
      const unknownCritical = ASN1Obj.parseBuffer(
        Buffer.from('300c06032a03040101ff04020500', 'hex')
      );
      jest
        .spyOn(leaf, 'extensions', 'get')
        .mockReturnValue([...extensions, unknownCritical]);

      const verifier = new CertificateChainVerifier({
        trustedCerts: [rootCert, intCert],
        untrustedCert: leaf,
        timestamp,
      });
      expect(() => verifier.verify()).toThrow(
        'unsupported critical certificate extension'
      );
    });

    it('rejects a critical authority key identifier', () => {
      const leaf = X509Certificate.parse(certificates.leaf);
      const extensions = leaf.extensions.filter(
        (extension) => extension.subs[0].toOID() !== '2.5.29.35'
      );
      const criticalAuthorityKeyID = ASN1Obj.parseBuffer(
        Buffer.from('300c0603551d230101ff04020500', 'hex')
      );
      jest
        .spyOn(leaf, 'extensions', 'get')
        .mockReturnValue([...extensions, criticalAuthorityKeyID]);

      const verifier = new CertificateChainVerifier({
        trustedCerts: [rootCert, intCert],
        untrustedCert: leaf,
        timestamp,
      });
      expect(() => verifier.verify()).toThrow(
        'unsupported critical certificate extension'
      );
    });

    it('rejects malformed extension structures', () => {
      const leaf = X509Certificate.parse(certificates.leaf);
      const extensions = leaf.extensions;
      const malformed = ASN1Obj.parseBuffer(
        Buffer.from('300e06032a03040101ff040205000500', 'hex')
      );
      jest
        .spyOn(leaf, 'extensions', 'get')
        .mockReturnValue([...extensions, malformed]);

      const verifier = new CertificateChainVerifier({
        trustedCerts: [rootCert, intCert],
        untrustedCert: leaf,
        timestamp,
      });
      expect(() => verifier.verify()).toThrow('invalid certificate extension');
    });

    it('accepts an unsupported noncritical extension', () => {
      const leaf = X509Certificate.parse(certificates.leaf);
      const extensions = leaf.extensions;
      const unknownNoncritical = ASN1Obj.parseBuffer(
        Buffer.from('300906032a030404020500', 'hex')
      );
      jest
        .spyOn(leaf, 'extensions', 'get')
        .mockReturnValue([...extensions, unknownNoncritical]);

      const verifier = new CertificateChainVerifier({
        trustedCerts: [rootCert, intCert],
        untrustedCert: leaf,
        timestamp,
      });
      expect(() => verifier.verify()).not.toThrow();
    });

    describe('extended key usage', () => {
      const criticalServerAuth = '30160603551d250101ff040c300a06082b06010505070301';
      const emptyUsage = '30090603551d2504023000';

      it.each([
        {
          name: 'rejects a critical usage without a purpose',
          purpose: undefined,
          der: criticalServerAuth,
          message: 'cannot verify critical extended key usage without a purpose',
        },
        {
          name: 'rejects a usage that does not permit the required purpose',
          purpose: 'code-signing',
          der: criticalServerAuth,
          message: 'certificate extended key usage does not permit this purpose',
        },
        {
          name: 'rejects an empty usage sequence',
          purpose: 'code-signing',
          der: emptyUsage,
          message: 'invalid extended key usage',
        },
        {
          name: 'requires timestamping usage on the leaf',
          purpose: 'timestamping',
          der: undefined,
          message: 'missing timestamping extended key usage',
        },
      ] as const)('$name', ({ purpose, der, message }) => {
        const leaf = X509Certificate.parse(certificates.leaf);
        const extensions = leaf.extensions.filter(
          (extension) => extension.subs[0].toOID() !== '2.5.29.37'
        );
        if (der) {
          extensions.push(ASN1Obj.parseBuffer(Buffer.from(der, 'hex')));
        }
        jest.spyOn(leaf, 'extensions', 'get').mockReturnValue(extensions);

        const verifier = new CertificateChainVerifier({
          trustedCerts: [rootCert, intCert],
          untrustedCert: leaf,
          timestamp,
          purpose,
        });
        expect(() => verifier.verify()).toThrow(message);
      });
    });

    it('rejects a signing certificate without digital signature key usage', () => {
      const leaf = X509Certificate.parse(certificates.leaf);
      const extensions = leaf.extensions.filter(
        (extension) => extension.subs[0].toOID() !== '2.5.29.15'
      );
      const caUsage = ASN1Obj.parseBuffer(
        Buffer.from('300e0603551d0f0101ff040403020106', 'hex')
      );
      jest
        .spyOn(leaf, 'extensions', 'get')
        .mockReturnValue([...extensions, caUsage]);

      const verifier = new CertificateChainVerifier({
        trustedCerts: [rootCert, intCert],
        untrustedCert: leaf,
        timestamp,
        purpose: 'code-signing',
      });
      expect(() => verifier.verify()).toThrow(
        'certificate key usage does not permit digital signatures'
      );
    });
  });

  describe('when the certificate chain contains a single valid cert', () => {
    const cas: CertAuthority[] = [
      {
        certChain: [rootCert],
        validFor: { start: new Date(0), end: new Date('2100-01-01') },
      },
    ];

    it('does not throw an error', () => {
      expect(() =>
        verifyCertificateChain(timestamp, rootCert, cas)
      ).not.toThrow();
    });

    it('returns the trusted chain', () => {
      const trustedChain = verifyCertificateChain(timestamp, rootCert, cas);
      expect(trustedChain).toBeDefined();
      expect(trustedChain).toHaveLength(1);
      expect(trustedChain[0]).toEqual(rootCert);
    });
  });
});

describe('verifyCertificateChain (certificate profile)', () => {
  const rootCert = X509Certificate.parse(profileCertificates.root);
  const ncIntCert = X509Certificate.parse(
    profileCertificates.intermediateNameConstraints
  );
  const timestamp = new Date('2030-01-01');
  const cas: CertAuthority[] = [
    {
      certChain: [rootCert],
      validFor: { start: new Date(0), end: new Date('2200-01-01') },
    },
  ];

  it('accepts a conforming leaf', () => {
    const leaf = X509Certificate.parse(profileCertificates.leaf);
    expect(verifyCertificateChain(timestamp, leaf, cas)).toHaveLength(2);
  });

  it('rejects a leaf with an unsupported critical extension', () => {
    const leaf = X509Certificate.parse(profileCertificates.leafUnknownCritical);
    expect(() => verifyCertificateChain(timestamp, leaf, cas)).toThrowWithCode(
      VerificationError,
      'CERTIFICATE_ERROR'
    );
  });

  it('rejects an intermediate with critical NameConstraints', () => {
    const leaf = X509Certificate.parse(
      profileCertificates.leafUnderNameConstraints
    );
    const chainCAs: CertAuthority[] = [
      { ...cas[0], certChain: [rootCert, ncIntCert] },
    ];
    expect(() =>
      verifyCertificateChain(timestamp, leaf, chainCAs)
    ).toThrowWithCode(VerificationError, 'CERTIFICATE_ERROR');
  });

  it('rejects a leaf that is a CA', () => {
    const leaf = X509Certificate.parse(profileCertificates.leafCA);
    expect(() => verifyCertificateChain(timestamp, leaf, cas)).toThrowWithCode(
      VerificationError,
      'CERTIFICATE_ERROR'
    );
  });
});

describe('verifySigningCertificateProfile', () => {
  it('accepts a conforming leaf', () => {
    const leaf = X509Certificate.parse(profileCertificates.leaf);
    expect(() => verifySigningCertificateProfile(leaf)).not.toThrow();
  });

  it.each([
    ['leafServerAuth', 'has only serverAuth extended key usage'],
    ['leafNoEKU', 'has no extended key usage'],
    ['leafKeyEncipherment', 'lacks digitalSignature key usage'],
    ['leafNoKeyUsage', 'has no key usage'],
  ] as const)('rejects a leaf which %s (%s)', (name) => {
    const leaf = X509Certificate.parse(profileCertificates[name]);
    expect(() => verifySigningCertificateProfile(leaf)).toThrowWithCode(
      VerificationError,
      'CERTIFICATE_ERROR'
    );
  });
});
