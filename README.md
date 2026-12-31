# cert-manager-webhook

A Rust library for [cert-manager](https://cert-manager.io) ACME DNS01 webhook solvers. It is the aggregated API
server that the Go package `pkg/acme/webhook` of cert-manager provides.

**Status:** prototype. It is tested against a fake Kubernetes API, not yet with cert-manager or in a cluster.

## Use

Implement `Solver` and hand it to a `Webhook`, see the documentation of the crate and
[examples/log.rs](examples/log.rs). The binary takes the arguments of the Go webhooks (`--tls-cert-file`,
`--tls-private-key-file`, `--secure-port`), so that their charts can stay.

A webhook decides which version of the Kubernetes API it is built for: enable one `v1_*` feature of
[`k8s-openapi`](https://docs.rs/k8s-openapi).

## What it does

- TLS with the mounted certificate, which is read again when it changes.
- Lets in only the front proxy of the API server, as `kube-system/extension-apiserver-authentication` says,
  which is also read again.
- Asks the API server with a `SubjectAccessReview` whether the user may do this.
- Discovery, the challenge requests and `/healthz`, `/livez`, `/readyz`.
- Finishes a solver call also if the caller no longer waits.

## Permissions

The service account needs the role `extension-apiserver-authentication-reader` in `kube-system`, the cluster
role `system:auth-delegator`, and `get` on the secrets that solvers read. cert-manager needs `create` on the
resources of the API group.

## Known gaps

- No Go conformance test and no end-to-end test yet.
- Access reviews are not cached, where the Go library caches them for 10 seconds.
- There is no metrics endpoint and no limit on the number of connections.
- The CA of the front proxy is polled every 30 seconds, not watched. Open connections keep what they began with.
- Only the three arguments above are known.

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

The library alone leaves the Kubernetes version open, as `k8s-openapi` asks of libraries. To build or
document only it, name one: `K8S_OPENAPI_ENABLED_VERSION=1.35 cargo doc --no-deps`.

## License

[Apache-2.0](LICENSE), as cert-manager.
