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
import { promiseRetry } from '@gar/promise-retry';
import { constants as httpConstants } from 'http2';
import fetch, { FetchOptions } from 'make-fetch-happen';
import { log } from 'proc-log';
import { ua } from '../util';
import { HTTPError } from './error';

const {
  HTTP2_HEADER_LOCATION,
  HTTP2_HEADER_CONTENT_TYPE,
  HTTP2_HEADER_USER_AGENT,
  HTTP_STATUS_INTERNAL_SERVER_ERROR,
  HTTP_STATUS_TOO_MANY_REQUESTS,
  HTTP_STATUS_REQUEST_TIMEOUT,
} = httpConstants;

type Response = Awaited<ReturnType<typeof fetch>>;
type Retry = FetchOptions['retry'];
type SignFetchOptions = Omit<FetchOptions, 'headers' | 'body'> & {
  headers?: Record<string, string>;
  body?: string;
};

const REDIRECT_STATUSES = [301, 302, 303, 307, 308];
const DEFAULT_MAX_REDIRECTS = 20;

export async function fetchWithSameOriginRedirects(
  url: string,
  options: SignFetchOptions
): Promise<Response> {
  const origin = new URL(url).origin;
  const headers = { ...options.headers };
  let currentURL = url;
  let method = (options.method || 'GET').toUpperCase();
  let body = options.body;

  for (let redirects = 0; ; redirects++) {
    const response = await fetch(currentURL, {
      ...options,
      method,
      headers,
      body,
      redirect: 'manual',
    });

    if (!REDIRECT_STATUSES.includes(response.status)) {
      return response;
    }

    const location = response.headers.get(HTTP2_HEADER_LOCATION);
    response.body?.resume();
    if (!location) {
      throw new HTTPError({
        status: response.status,
        message: 'redirect location is missing',
      });
    }

    const target = new URL(location, currentURL);
    if (target.origin !== origin) {
      throw new HTTPError({
        status: response.status,
        message: 'cross-origin redirect refused',
        location: target.href,
      });
    }
    if (redirects >= (options.follow ?? DEFAULT_MAX_REDIRECTS)) {
      throw new HTTPError({
        status: response.status,
        message: 'maximum redirects exceeded',
      });
    }

    if (
      response.status === 303 ||
      (method === 'POST' && [301, 302].includes(response.status))
    ) {
      method = 'GET';
      body = undefined;
      for (const header of Object.keys(headers)) {
        if (header.toLowerCase() === 'content-length') {
          delete headers[header];
        }
      }
    }

    currentURL = target.href;
  }
}

export async function fetchWithRetry(
  url: string,
  options: SignFetchOptions & { sameOriginRedirects?: boolean }
): Promise<Response> {
  return promiseRetry<Response>(async (retry, attemptNum) => {
    const method = options.method || 'POST';
    const headers = {
      [HTTP2_HEADER_USER_AGENT]: ua.getUserAgent(),
      ...options.headers,
    };

    const fetcher = options.sameOriginRedirects
      ? fetchWithSameOriginRedirects
      : fetch;
    const response = await fetcher(url, {
      method,
      headers,
      body: options.body,
      timeout: options.timeout,
      retry: false, // We're handling retries ourselves
    }).catch((reason) => {
      if (reason instanceof HTTPError) {
        throw reason;
      }
      log.http(
        'fetch',
        `${method} ${url} attempt ${attemptNum} failed with ${reason}`
      );
      return retry(reason);
    });

    if (response.ok) {
      return response;
    } else {
      const error = await errorFromResponse(response);
      log.http(
        'fetch',
        `${method} ${url} attempt ${attemptNum} failed with ${response.status}`
      );

      if (retryable(response.status)) {
        return retry(error);
      } else {
        throw error;
      }
    }
  }, retryOpts(options.retry));
}

// Translate a Response into an HTTPError instance. This will attempt to parse
// the response body for a message, but will default to the statusText if none
// is found.
const errorFromResponse = async (response: Response): Promise<HTTPError> => {
  let message = response.statusText;
  const location = response.headers.get(HTTP2_HEADER_LOCATION) || undefined;
  const contentType = response.headers.get(HTTP2_HEADER_CONTENT_TYPE);

  // If response type is JSON, try to parse the body for a message
  if (contentType?.includes('application/json')) {
    try {
      const body = await response.json();
      message = body.message || message;
    } catch (e) {
      // ignore
    }
  }

  return new HTTPError({
    status: response.status,
    message: message,
    location: location,
  });
};

// Determine if a status code is retryable. This includes 5xx errors, 408, and
// 429.
const retryable = (status: number): boolean =>
  [HTTP_STATUS_REQUEST_TIMEOUT, HTTP_STATUS_TOO_MANY_REQUESTS].includes(
    status
  ) || status >= HTTP_STATUS_INTERNAL_SERVER_ERROR;

// Normalize the retry options to the format expected by promise-retry
const retryOpts = (retry?: Retry): { retries: number } => {
  if (typeof retry === 'boolean') {
    return { retries: retry ? 1 : 0 };
  } else if (typeof retry === 'number') {
    return { retries: retry };
  } else {
    return { retries: 0, ...retry };
  }
};
