---
'@sigstore/verify': patch
---

Use the digest algorithm specified by the transparency log key's `keyDetails` when verifying inclusion promises and checkpoint signatures. This adds support for Rekor instances that sign with ECDSA P-384/SHA-384 or P-521/SHA-512 keys.
