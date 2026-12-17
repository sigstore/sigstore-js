# @sigstore/verify

## 4.1.6

### Patch Changes

- 74f9fea: Parse PKIX-encoded RSA public keys in the trusted root as SPKI instead of PKCS#1, so RSA log keys no longer break trust material creation.
- 02679f9: Use the digest algorithm specified by the transparency log key's `keyDetails` when verifying inclusion promises and checkpoint signatures. This adds support for Rekor instances that sign with ECDSA P-384/SHA-384 or P-521/SHA-512 keys.
- 81aeec4: Reject trusted roots in which a CA, TSA, transparency log, or CT log has a `validFor` time range with no `start`, instead of treating the missing bound as unbounded. Apply the same rule to explicitly supplied public keys.

## 4.1.5

### Patch Changes

- 74793ee: Tighten validation of transparency log checkpoint signatures.
- d939a7e: Validate certificate extensions, match Fulcio v2 extension values, and count timestamps from distinct TSA URIs and transparency-log keys.
- 168f412: Additional consistency checks when verifying transparency log entries
- 878d920: Enforce certificate profile checks during chain verification: reject certificates with unsupported critical extensions, reject CA leaf certificates, and require signing certificates to have the `digitalSignature` key usage and `codeSigning` extended key usage
- 74793ee: Limit the number of transparency log entries and signed timestamps accepted during verification.

## 4.1.4

### Patch Changes

- 207277d: Validate Ed25519 public keys and the R component of Ed25519 signatures, rejecting small-order, non-canonical and off-curve points. Support Ed25519 message signatures by verifying them over the full artifact.
- Updated dependencies [3154029]
- Updated dependencies [207277d]
  - @sigstore/core@4.0.2

## 4.1.3

### Patch Changes

- 7d0ad01: Bump @sigstore/protobuf-specs from 0.5.0 to 0.5.2
- 2af33f8: Harden transparency log entry verification
- Updated dependencies [7d0ad01]
  - @sigstore/bundle@5.0.1

## 4.1.2

### Patch Changes

- e66d99f: harden pre-signature checkpoint parsing

## 4.1.1

### Patch Changes

- adbe253: Deduplicate transparency-log entries before counting them toward `tlogThreshold`, so repeated copies of a single entry no longer over-count. This matches the existing duplicate checks for timestamps and SCTs in the same verifier.

## 4.1.0

### Minor Changes

- 754e2a3: Support verification of DSSE bundles with a Rekor v2 `hashedrekord` transparency log entry, where the entry's digest is computed over the DSSE pre-authentication encoding (PAE) rather than the envelope payload

### Patch Changes

- Updated dependencies [04ea25a]
  - @sigstore/core@4.0.1

## 4.0.0

### Major Changes

- 46c00b3: Drop support for Node 20

### Patch Changes

- Updated dependencies [46c00b3]
  - @sigstore/bundle@5.0.0
  - @sigstore/core@4.0.0

## 3.1.1

### Patch Changes

- 7845532: Verification of OID certificate extensions
- f074710: Require inclusion promise in Rekor entry when used as timestamp source
- Updated dependencies [b5aa4f1]
  - @sigstore/core@3.2.1

## 3.1.0

### Minor Changes

- 2042aad: Deprecation of `tsaThreshold` verifier option. Use `timestampThreshold` instead.
- 5ffadc0: Add support for multiple hashing algorithms when verifying message signature bundles
- 1663b3e: Verification of Sigstore bundles containing TLog entries from the Rekor V2 API

### Patch Changes

- Updated dependencies [5ffadc0]
  - @sigstore/core@3.1.0

## 3.0.0

### Major Changes

- 383e200: Drop support for node 18

### Patch Changes

- Updated dependencies [383e200]
  - @sigstore/bundle@4.0.0
  - @sigstore/core@3.0.0

## 2.1.1

### Patch Changes

- 620c30c: Fix to use verified timestamp when selecting which certificate authority chains should be used from the trusted root to verify Fulcio-issued signing certificates

## 2.1.0

### Minor Changes

- 74cc6c5: Bump @sigstore/protobuf-specs from 0.3.2 to 0.4.0

### Patch Changes

- Updated dependencies [74cc6c5]
  - @sigstore/bundle@3.1.0

## 2.0.0

### Major Changes

- f89faed: Drop support for node 16

### Patch Changes

- Updated dependencies [b869728]
- Updated dependencies [b78615b]
- Updated dependencies [9df66ee]
- Updated dependencies [2e58489]
  - @sigstore/bundle@3.0.0
  - @sigstore/core@2.0.0

## 1.2.1

### Patch Changes

- cf0c3ef: Bump @sigstore/protobuf-specs from 0.3.1 to 0.3.2
- Updated dependencies [cf0c3ef]
  - @sigstore/bundle@2.3.2

## 1.2.0

### Minor Changes

- c38961d: Support for verifying bundles with new v0.3 media type

### Patch Changes

- c38961d: Bump @sigstore/protobuf-specs from 0.3.0 to 0.3.1
- c38961d: Bump @sigstore/bundle from 2.2.0 to 2.3.1

## 1.1.1

### Patch Changes

- 46caed8: Fix bug related to loading RSA keys from the trusted key material
- Updated dependencies [46caed8]
  - @sigstore/core@1.1.0

## 1.1.0

### Minor Changes

- 555dd8e: Support for verifying v0.3 bundles

### Patch Changes

- 555dd8e: Bump @sigstore/protobuf-specs from 0.2.1 to 0.3.0
- Updated dependencies [555dd8e]
- Updated dependencies [555dd8e]
  - @sigstore/bundle@2.2.0

## 1.0.0

### Major Changes

- 7d90262: Promote to 1.0.0

### Patch Changes

- f05be96: Update Rekor verification to handle checkpoint values which do no include timestamps (https://github.com/sigstore/rekor/pull/1888)
- Updated dependencies [7d90262]
  - @sigstore/core@1.0.0

## 0.1.0

### Minor Changes

- bf1d432: Export `VerificationPolicy` type
- 08b7957: Enable verification of RFC3161 timestamps
- afb08f6: Add support for verifying identity of certificate issuer
- 6f9c662: Extract verification code into dedicated package

### Patch Changes

- 29a25e5: Read RFC3161 timestamps during verification
- 45903bc: Expose public `signature` property on `SignatureContent` interface
- e5f1875: Fix logic to extract issuer from Fulcio certificate
- Updated dependencies [6cdf7ef]
- Updated dependencies [6869511]
- Updated dependencies [6a6bfbc]
- Updated dependencies [57bec90]
- Updated dependencies [34c3856]
- Updated dependencies [922a1be]
  - @sigstore/core@0.2.0
  - @sigstore/bundle@2.1.1
