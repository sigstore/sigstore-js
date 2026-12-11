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
import { TrustedRoot } from '@sigstore/protobuf-specs';
import { appDataPath } from './appdata';
import {
  TUFOptions as RequiredTUFOptions,
  Retry,
  TUF,
  TUFClient,
} from './client';

export const DEFAULT_MIRROR_URL = 'https://tuf-repo-cdn.sigstore.dev';
const DEFAULT_CACHE_DIR = 'sigstore-js';
const DEFAULT_RETRY: Retry = { retries: 2 };
const DEFAULT_TIMEOUT = 5000;

const TRUSTED_ROOT_TARGET = 'trusted_root.json';

export type TUFOptions = Partial<RequiredTUFOptions> & {
  // Deprecated, use forceInit instead
  force?: boolean;
};

// Concurrent getTrustedRoot() calls that resolve to the same on-disk cache
// can race: each one finds the cached trusted_root.json stale and downloads
// it, and the TUF updater overwrites the cached copy in place while another
// call is still reading it, producing a truncated read. Coalescing calls
// that share a cache/mirror/root means only one of them ever touches that
// file at a time; the rest just await the same result.
const inFlightTrustedRoot = new Map<string, Promise<TrustedRoot>>();

export async function getTrustedRoot(
  /* istanbul ignore next */
  options: TUFOptions = {}
): Promise<TrustedRoot> {
  const resolved = resolveOptions(options);
  const key = trustedRootCacheKey(resolved);

  let pending = inFlightTrustedRoot.get(key);

  if (!pending) {
    pending = (async () => {
      const client = new TUFClient(resolved);
      const trustedRoot = await client.getTarget(TRUSTED_ROOT_TARGET);
      return TrustedRoot.fromJSON(JSON.parse(trustedRoot));
    })();

    inFlightTrustedRoot.set(key, pending);
    pending.finally(() => {
      if (inFlightTrustedRoot.get(key) === pending) {
        inFlightTrustedRoot.delete(key);
      }
    });
  }

  return pending;
}

export async function initTUF(
  /* istanbul ignore next */
  options: TUFOptions = {}
): Promise<TUF> {
  const client = new TUFClient(resolveOptions(options));
  return client.refresh().then(() => client);
}

// Resolve user-supplied options against the documented defaults.
function resolveOptions(options: TUFOptions): RequiredTUFOptions {
  /* istanbul ignore next */
  return {
    cachePath: options.cachePath || appDataPath(DEFAULT_CACHE_DIR),
    rootPath: options.rootPath,
    mirrorURL: options.mirrorURL || DEFAULT_MIRROR_URL,
    retry: options.retry ?? DEFAULT_RETRY,
    timeout: options.timeout ?? DEFAULT_TIMEOUT,
    forceCache: options.forceCache ?? false,
    forceInit: options.forceInit ?? options.force ?? false,
  };
}

// Identifies a distinct on-disk TUF cache/target combination, so unrelated
// calls (different cache path, mirror or root) never share an in-flight
// result.
function trustedRootCacheKey(options: RequiredTUFOptions): string {
  return [
    options.cachePath,
    options.mirrorURL,
    options.rootPath ?? '',
    options.forceCache,
    options.forceInit,
  ].join('\u0000');
}

export type { TUF } from './client';
export { TUFError } from './error';
