/*
Copyright 2026 The Sigstore Authors.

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
import { pem } from '@sigstore/core';
import { rekorV1KeyToDER } from '../../tlog/key';
import * as bundles from '../__fixtures__/bundles';

describe('rekorV1KeyToDER', () => {
  const certDER = Buffer.from(
    bundles.V1.MESSAGE_SIGNATURE.WITH_SIGNING_CERT.verificationMaterial
      .x509CertificateChain.certificates[0].rawBytes,
    'base64'
  );
  const certPEM = pem.fromDER(certDER);
  const keyPEM = `${bundles.PUBLIC_KEY}\n`;
  const encode = (text: string) => Buffer.from(text).toString('base64');

  it('returns the DER of a single PEM block', () => {
    expect(rekorV1KeyToDER(encode(certPEM))).toEqual(certDER);
    expect(rekorV1KeyToDER(encode(keyPEM))).toEqual(pem.toDER(keyPEM));
  });

  it('returns the DER of the first certificate in a chain', () => {
    expect(rekorV1KeyToDER(encode(certPEM + certPEM))).toEqual(certDER);
  });

  it.each([
    ['is empty', ''],
    ['is only whitespace', ' \n'],
    ['is not PEM', 'oops'],
    [
      'has mismatched BEGIN and END labels',
      certPEM.replace('-----END CERTIFICATE-----', '-----END X-----') + keyPEM,
    ],
    ['has text before a BEGIN line', `x${certPEM}${keyPEM}`],
    ['has text between blocks', `${certPEM}x\n${keyPEM}`],
    ['mixes a certificate and a public key', certPEM + keyPEM],
    ['has multiple public keys', keyPEM + keyPEM],
  ])('returns undefined when the value %s', (_, text) => {
    expect(rekorV1KeyToDER(encode(text))).toBeUndefined();
  });
});
