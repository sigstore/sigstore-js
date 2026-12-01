# @sigstore/oci

## 0.8.1

### Patch Changes

- b65f1a6: Bump `make-fetch-happen` from 16.0.1 to 16.0.2

## 0.8.0

### Minor Changes

- 7ca56e9: Harden registry authentication and redirect handling. Requests now require HTTPS and public network destinations unless an origin is explicitly allowed via `fetchOpts.allowedPrivateOrigins` (or `sigstore attach --allow-private-origin`). Configured proxies remain supported; destination DNS checks apply only to direct connections.

## 0.7.2

### Patch Changes

- b855f46: Select Docker registry credentials by exact host match instead of substring match to avoid sending credentials to an unintended registry

## 0.7.1

### Patch Changes

- 85c5838: Select Docker registry credentials by exact host match instead of substring match to avoid sending credentials to an unintended registry

## 0.7.0

### Minor Changes

- 46c00b3: Drop support for Node 20
- 46c00b3: Bump make-fetch-happen from 15.x to 16.x
- 46c00b3: Bump proc-log from 6.x to 7.x

## 0.6.1

### Patch Changes

- 5af92a7: Preserve orignal error as `cause` when throwing
- aeb3add: Swap `promise-retry` library for `@gar/promise-retry`
- 3ce13b5: Bump `make-fetch-happen` from 15.0.3 to 15.0.4

## 0.6.0

### Minor Changes

- 383e200: Drop support for node 18
- 383e200: Bump make-fetch-happen from 14.x to 15.x

## 0.5.0

### Minor Changes

- dbf63f7: Support for reading `HttpHeaders` from Docker configuration file.

## 0.4.0

### Minor Changes

- 32eaf8a: Bump proc-log from 4.2.0 to 5.0.0
- 32eaf8a: Bump make-fetch-happen from 13.0.1 to 14.0.1
- 32eaf8a: Drop support for node 16

## 0.3.7

### Patch Changes

- cee8b59: Bugfix when detecting support for the referrers API with OCI registries

## 0.3.6

### Patch Changes

- 1c918fc: Remove extraneous field from referrers index

## 0.3.5

### Patch Changes

- 2f409eb: Fix bug when detecting support for the referrers API

## 0.3.4

### Patch Changes

- b0db256: Fix missing await in addArtifact

## 0.3.3

### Patch Changes

- fa50bae: Fix accept header when retrieving image manifest
- 70f4782: Support variants of the Docker Hub registry name

## 0.3.2

### Patch Changes

- 9605da8: Fix bug preventing failed API requests from being retried

## 0.3.1

### Patch Changes

- 9d300e8: Bump make-fetch-happen from 13.0.0 to 13.0.1

## 0.3.0

### Minor Changes

- b16d990: Removes AWS-specific logic for re-writing media type values

## 0.2.0

### Minor Changes

- ee3a521: Include `subject` and `artifactType` fields in artifact manifest for AWS ECR
- d1f0f5a: Remove Docker Hub from list of registries which are not compatible with OCI v1.1.0 image spec
- 61eeb07: Add new `getImageDigest` function

## 0.1.0

### Minor Changes

- 002a7a0: Initial release
