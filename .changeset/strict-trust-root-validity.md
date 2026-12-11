---
'@sigstore/verify': patch
---

Reject trusted roots in which a CA, TSA, transparency log, or CT log has a `validFor` time range with no `start`, instead of treating the missing bound as unbounded. Apply the same rule to explicitly supplied public keys.
