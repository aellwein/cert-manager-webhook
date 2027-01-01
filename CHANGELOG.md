# Changelog

This file lists what changes between releases. The versions follow [SemVer](https://semver.org/) for the
public API of the crate, and for what a webhook built with it does with its arguments.

## 0.1.2 - 2027-01-01

### Fixed

- Every authenticated user is in the group `system:authenticated`, as with the Go library. Without it, what the
  API server asks in its own name was refused.
- `/openapi/v2` is answered, with a document that describes nothing. Without it, the API server logged an error
  for the group of the webhook and kept asking.

## 0.1.1 - 2027-01-01

### Fixed

- `/apis` is answered, also with aggregated discovery. Without it, the API server took the group of the webhook
  for stale, and no namespace of the cluster could be deleted (`NamespaceDeletionDiscoveryFailure`).

## 0.1.0 - 2026-12-31

The first stable release. The library is the same as in 0.1.0-pre.1, which lists what it can do.

## 0.1.0-pre.1 - 2026-12-31

The first release.

### Added

- The aggregated API server of a cert-manager DNS01 webhook: discovery, challenge requests and health checks.
- The `Solver` trait and the `Webhook` that serves the solvers, with `Secrets` to read what they need.
- Authentication of the front proxy with the CA of the cluster, which is watched, and access reviews of its
  users, which are cached.
- `Serving::from_args`, which takes the arguments of the Go webhooks. Those that change who is let in and are
  not supported are refused.
- A self-signed certificate if none is given.
- Limits on requests in flight, HTTP/2 streams, header size and idle connections.
- `/metrics` with the metrics of the Go webhooks.
- Support for Linux on amd64, arm64, arm/v7, ppc64le, riscv64 and s390x. On riscv64 and s390x, build against
  glibc.
