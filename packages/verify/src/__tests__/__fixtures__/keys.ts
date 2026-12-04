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
import { Bundle } from '@sigstore/bundle';
import { crypto } from '@sigstore/core';
import { toSignedEntity } from '../../bundle';
import { PUBLIC_KEY } from './bundles';

import type { SigningKey } from '../../shared.types';

// Returns the key that verifies the given fixture bundle's signature
export function signingKey(bundle: Bundle): SigningKey {
  const { key } = toSignedEntity(bundle);
  return key.$case === 'certificate'
    ? { $case: 'certificate', certificate: key.certificate }
    : { $case: 'public-key', key: crypto.createPublicKey(PUBLIC_KEY) };
}
