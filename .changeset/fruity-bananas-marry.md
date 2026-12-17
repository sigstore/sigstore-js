---
'@sigstore/tuf': patch
---

Fix a race where concurrent `getTrustedRoot()` calls sharing a cache/mirror/root could read a half-written `trusted_root.json`. Each call used to start its own TUF client and could download/overwrite the cached target while another call was still reading it, failing with `Unexpected end of JSON input`. Concurrent calls that resolve to the same cache now share a single in-flight fetch instead of racing.
