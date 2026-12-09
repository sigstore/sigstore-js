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
import nock from 'nock';

import {
  Fulcio,
  SigningCertificateRequest,
  SigningCertificateResponse,
} from '../../external/fulcio';

describe('Fulcio', () => {
  const baseURL = 'http://localhost:8000';
  const subject = new Fulcio({ baseURL });
  const certificateResponse: SigningCertificateResponse = {
    signedCertificateEmbeddedSct: {
      chain: {
        certificates: [
          `-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----`,
        ],
      },
    },
  };

  it('should create an instance', () => {
    expect(subject).toBeTruthy();
  });

  describe('#createSigningCertificate', () => {
    const identityToken = `a.b.c`;
    const certRequest = {
      credentials: {
        oidcIdentityToken: identityToken,
      },
      publicKeyRequest: {
        publicKey: {
          algorithm: 'ECDSA',
          content:
            'LS0tLS1CRUdJTiBQVUJMSUMgS0VZLS0tLS0KLS0tLS1FTkQgUFVCTElDIEtFWS0tLS0tCg==',
        },
        proofOfPossession: 'MEUCIEntw6QwoyDHb52HUIUVDnqFeGBI4oaCBMCoOtcbVKQ=',
      },
    } satisfies SigningCertificateRequest;

    afterEach(() => {
      nock.cleanAll();
    });

    describe('when the certificate request is redirected', () => {
      const path = '/api/v2/signingCert';

      it.each([
        [301, 'http://localhost:9000'],
        [302, 'http://localhost:9000'],
        [303, 'http://localhost:9000'],
        [307, 'http://localhost:9000'],
        [308, 'http://127.0.0.1:8000'],
        [308, 'https://localhost:8000'],
      ])(
        'refuses a %i redirect to %s without forwarding the token',
        async (status, target) => {
          const original = nock(baseURL)
            .post(path, certRequest)
            .reply(status, '', { Location: `${target}${path}` });
          const targetScope = nock(target);
          const destination = (
            [301, 302, 303].includes(status)
              ? targetScope.get(path)
              : targetScope.post(path, certRequest)
          ).reply(200, certificateResponse);

          await expect(
            subject.createSigningCertificate(certRequest)
          ).rejects.toThrow(/redirect/i);
          expect(original.isDone()).toBe(true);
          expect(destination.isDone()).toBe(false);
        }
      );

      it('follows a same-origin redirect while preserving the request body', async () => {
        const scope = nock(baseURL)
          .post(path, certRequest)
          .reply(307, '', { Location: '/redirected' })
          .post('/redirected', certRequest)
          .reply(200, certificateResponse);

        await expect(
          subject.createSigningCertificate(certRequest)
        ).resolves.toEqual(certificateResponse);
        expect(scope.isDone()).toBe(true);
      });

      it.each([301, 302, 303])(
        'converts a same-origin %i POST to a GET',
        async (status) => {
          const scope = nock(baseURL)
            .post(path, certRequest)
            .reply(status, '', { Location: '/redirected' })
            .get('/redirected')
            .reply(200, certificateResponse);

          await expect(
            subject.createSigningCertificate(certRequest)
          ).resolves.toEqual(certificateResponse);
          expect(scope.isDone()).toBe(true);
        }
      );

      it('refuses a cross-origin redirect after a same-origin hop', async () => {
        const original = nock(baseURL)
          .post(path, certRequest)
          .reply(307, '', { Location: '/redirected' })
          .post('/redirected', certRequest)
          .reply(308, '', { Location: 'http://localhost:9000/target' });
        const destination = nock('http://localhost:9000')
          .post('/target', certRequest)
          .reply(200, certificateResponse);

        await expect(
          subject.createSigningCertificate(certRequest)
        ).rejects.toThrow(/cross-origin redirect/i);
        expect(original.isDone()).toBe(true);
        expect(destination.isDone()).toBe(false);
      });

      it('does not retry a refused redirect', async () => {
        const client = new Fulcio({
          baseURL,
          retry: { retries: 1, factor: 0, minTimeout: 1, maxTimeout: 1 },
        });
        const scope = nock(baseURL)
          .post(path, certRequest)
          .reply(307, '', { Location: 'http://localhost:9000/target' });

        await expect(
          client.createSigningCertificate(certRequest)
        ).rejects.toThrow(/cross-origin redirect/i);
        expect(scope.isDone()).toBe(true);
      });

      it('rejects a redirect without a location', async () => {
        const scope = nock(baseURL).post(path, certRequest).reply(307);

        await expect(
          subject.createSigningCertificate(certRequest)
        ).rejects.toThrow(/redirect location is missing/i);
        expect(scope.isDone()).toBe(true);
      });

      it('stops following redirects after the transport limit', async () => {
        const scope = nock(baseURL)
          .post(path, certRequest)
          .times(21)
          .reply(307, '', { Location: path });

        await expect(
          subject.createSigningCertificate(certRequest)
        ).rejects.toThrow(/maximum redirects/i);
        expect(scope.isDone()).toBe(true);
      });
    });

    describe('when the certificate request is valid', () => {
      beforeEach(() => {
        nock(baseURL)
          .matchHeader('Content-Type', 'application/json')
          .matchHeader('User-Agent', new RegExp('sigstore-js\\/\\d+.\\d+.\\d+'))
          .post('/api/v2/signingCert', certRequest)
          .reply(200, certificateResponse);
      });

      it('returns the signing certificate', async () => {
        const result = await subject.createSigningCertificate(certRequest);
        expect(result).toEqual(certificateResponse);
      });
    });

    describe('when the certificate request is invalid', () => {
      const responseBody = {
        code: 400,
        message: 'Invalid certificate request',
      };

      beforeEach(() => {
        nock(baseURL).post('/api/v2/signingCert').reply(400, responseBody);
      });

      it('returns an error', async () => {
        await expect(
          subject.createSigningCertificate(certRequest)
        ).rejects.toThrow('(400) Invalid certificate request');
      });
    });

    describe('when the certificate request succeeds after retry', () => {
      let scope: nock.Scope;

      beforeEach(() => {
        scope = nock(baseURL)
          .post('/api/v2/signingCert')
          .reply(500)
          .post('/api/v2/signingCert')
          .reply(200, certificateResponse);
      });

      it('returns the signing certificate', async () => {
        const subject = new Fulcio({
          baseURL,
          retry: { retries: 1, factor: 0, minTimeout: 1, maxTimeout: 1 },
        });
        const result = await subject.createSigningCertificate(certRequest);
        expect(result).toEqual(certificateResponse);
        expect(scope.isDone()).toBe(true);
      });
    });
  });
});
