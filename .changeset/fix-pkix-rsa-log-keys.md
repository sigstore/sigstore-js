---
'@sigstore/verify': patch
---

Parse PKIX-encoded RSA public keys in the trusted root as SPKI instead of PKCS#1, so RSA log keys no longer break trust material creation.
