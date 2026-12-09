---
'@sigstore/verify': patch
---

Enforce certificate profile checks during chain verification: reject certificates with unsupported critical extensions, reject CA leaf certificates, and require signing certificates to have the `digitalSignature` key usage and `codeSigning` extended key usage
