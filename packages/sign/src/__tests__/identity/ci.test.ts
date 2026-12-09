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
import { execFile } from 'node:child_process';
import { CIContextProvider } from '../../identity/ci';

jest.mock('node:child_process');

const mockedExecFile = jest.mocked(execFile);

describe('CIContextProvider', () => {
  const subject = new CIContextProvider('sigstore');

  it('creates an instance', () => {
    expect(subject).toBeTruthy();
  });

  describe('#getToken', () => {
    describe('when the GHA environment variables are set', () => {
      const requestURL = 'http://localhost:8080';
      const requestToken = 'abc123';

      const oidcToken = 'x.y.z';

      beforeEach(() => {
        process.env.ACTIONS_ID_TOKEN_REQUEST_URL = requestURL;
        process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN = requestToken;

        nock(requestURL)
          .get('/')
          .query({ audience: 'sigstore' })
          .reply(200, { value: oidcToken });
      });

      afterEach(() => {
        delete process.env.ACTIONS_ID_TOKEN_REQUEST_URL;
        delete process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
      });

      it('returns the token', async () => {
        const token = await subject.getToken();
        expect(token).toBe(oidcToken);
      });
    });

    describe('when the GHA environment variables are NOT set', () => {
      it('returns undefined', async () => {
        const token = subject.getToken();
        await expect(token).rejects.toBe('CI: no tokens available');
      });
    });

    describe('when the GHA token endpoint redirects', () => {
      const originalURL = process.env.ACTIONS_ID_TOKEN_REQUEST_URL;
      const originalToken = process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
      const originalSigstoreToken = process.env.SIGSTORE_ID_TOKEN;
      const originalBuildkite = process.env.BUILDKITE;
      const baseURL = 'http://localhost:8080';
      const otherOrigin = 'http://localhost:8081';

      beforeEach(() => {
        process.env.ACTIONS_ID_TOKEN_REQUEST_URL = `${baseURL}/token`;
        process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN = 'request-token';
        delete process.env.SIGSTORE_ID_TOKEN;
        delete process.env.BUILDKITE;
      });

      afterEach(() => {
        for (const [key, value] of Object.entries({
          ACTIONS_ID_TOKEN_REQUEST_URL: originalURL,
          ACTIONS_ID_TOKEN_REQUEST_TOKEN: originalToken,
          SIGSTORE_ID_TOKEN: originalSigstoreToken,
          BUILDKITE: originalBuildkite,
        })) {
          if (value === undefined) {
            delete process.env[key];
          } else {
            process.env[key] = value;
          }
        }
        nock.cleanAll();
      });

      it.each([301, 302, 303, 307, 308])(
        'refuses a %i redirect to another port without forwarding authorization',
        async (status) => {
          const original = nock(baseURL)
            .get('/token')
            .query({ audience: 'sigstore' })
            .matchHeader('authorization', 'Bearer request-token')
            .reply(status, '', { Location: `${otherOrigin}/token` });
          const destination = nock(otherOrigin)
            .get('/token')
            .matchHeader('authorization', 'Bearer request-token')
            .reply(200, { value: 'redirected-token' });

          await expect(subject.getToken()).rejects.toBe(
            'CI: no tokens available'
          );
          expect(original.isDone()).toBe(true);
          expect(destination.isDone()).toBe(false);
        }
      );

      it('follows a same-origin redirect with authorization', async () => {
        const scope = nock(baseURL)
          .get('/token')
          .query({ audience: 'sigstore' })
          .reply(307, '', { Location: '/redirected' })
          .get('/redirected')
          .matchHeader('authorization', 'Bearer request-token')
          .reply(200, { value: 'redirected-token' });

        await expect(subject.getToken()).resolves.toBe('redirected-token');
        expect(scope.isDone()).toBe(true);
      });

      it('refuses a redirect that downgrades the protocol', async () => {
        process.env.ACTIONS_ID_TOKEN_REQUEST_URL = 'https://localhost/token';
        const original = nock('https://localhost')
          .get('/token')
          .query({ audience: 'sigstore' })
          .reply(307, '', { Location: 'http://localhost/token' });
        const destination = nock('http://localhost')
          .get('/token')
          .matchHeader('authorization', 'Bearer request-token')
          .reply(200, { value: 'redirected-token' });

        await expect(subject.getToken()).rejects.toBe(
          'CI: no tokens available'
        );
        expect(original.isDone()).toBe(true);
        expect(destination.isDone()).toBe(false);
      });
    });

    describe('when running in Buildkite', () => {
      beforeEach(() => {
        process.env.BUILDKITE = 'true';
      });

      afterEach(() => {
        delete process.env.BUILDKITE;
        mockedExecFile.mockReset();
      });

      it('requests and returns an audience-scoped token from the agent', async () => {
        mockedExecFile.mockImplementation((_file, _args, callback) => {
          callback?.(null, 'x.y.z\n', '');
          return undefined as never;
        });

        await expect(subject.getToken()).resolves.toBe('x.y.z');
        expect(mockedExecFile).toHaveBeenCalledWith(
          'buildkite-agent',
          ['oidc', 'request-token', '--audience', 'sigstore'],
          expect.any(Function)
        );
      });

      it('reports no token when the agent request fails', async () => {
        mockedExecFile.mockImplementation((_file, _args, callback) => {
          callback?.(new Error('request failed'), '', '');
          return undefined as never;
        });

        await expect(subject.getToken()).rejects.toBe(
          'CI: no tokens available'
        );
      });

      it('reports no token when the agent returns an empty response', async () => {
        mockedExecFile.mockImplementation((_file, _args, callback) => {
          callback?.(null, '\n', '');
          return undefined as never;
        });

        await expect(subject.getToken()).rejects.toBe(
          'CI: no tokens available'
        );
      });
    });
  });

  describe('#getEnv', () => {
    describe('when the sigstore environment variables are set', () => {
      const token = 'hunter2';

      beforeEach(() => {
        process.env.SIGSTORE_ID_TOKEN = token;
      });

      afterEach(() => {
        delete process.env.SIGSTORE_ID_TOKEN;
      });

      it('returns the token', async () => {
        const token = await subject.getToken();
        expect(token).toBe(token);
      });
    });

    describe('when the sigstore environment variables are NOT set', () => {
      it('returns undefined', async () => {
        const token = subject.getToken();
        await expect(token).rejects.toBe('CI: no tokens available');
      });
    });
  });
});
