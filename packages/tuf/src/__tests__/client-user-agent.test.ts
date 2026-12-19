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
import fs from 'fs';
import os from 'os';
import path from 'path';

const mockUpdaterOptions: unknown[] = [];

jest.mock('tuf-js', () => ({
  Updater: jest.fn().mockImplementation((options) => {
    mockUpdaterOptions.push(options);
    return {};
  }),
}));

import { TUFClient } from '../client';

describe('TUFClient user agent', () => {
  it('identifies the product as sigstore-js', () => {
    const cachePath = fs.mkdtempSync(path.join(os.tmpdir(), 'tuf-ua-test-'));
    const rootPath = path.join(cachePath, 'root.json');
    fs.writeFileSync(rootPath, '{}');

    try {
      new TUFClient({
        cachePath,
        mirrorURL: 'https://example.com',
        rootPath,
        forceCache: false,
        forceInit: false,
      });

      expect(mockUpdaterOptions).toHaveLength(1);
      const options = mockUpdaterOptions[0] as {
        config: { userAgent: string };
      };
      expect(options.config.userAgent).toMatch(/^sigstore-js\/\d+\.\d+\.\d+$/);
    } finally {
      fs.rmSync(cachePath, { recursive: true, force: true });
    }
  });
});
