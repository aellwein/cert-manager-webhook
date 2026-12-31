# cert-manager-webhook

[![CI](https://github.com/aellwein/cert-manager-webhook/actions/workflows/ci.yaml/badge.svg)](https://github.com/aellwein/cert-manager-webhook/actions/workflows/ci.yaml)
[![codecov](https://codecov.io/gh/aellwein/cert-manager-webhook/graph/badge.svg?token=vdt3gaODgI)](https://codecov.io/gh/aellwein/cert-manager-webhook)
[![License](https://img.shields.io/github/license/aellwein/cert-manager-webhook.svg)](https://github.com/aellwein/cert-manager-webhook/blob/main/LICENSE)

A Rust library for [cert-manager](https://cert-manager.io) ACME DNS01 webhook solvers. It is the aggregated API
server that the Go package `pkg/acme/webhook` of cert-manager provides.

**Status:** prototype. It is tested with cert-manager's client, and end to end in a kind cluster with a test solver.
No solver for a real DNS provider exists yet.

## Use

Implement `Solver` and hand it to a `Webhook`, see the documentation of the crate and
[examples/log.rs](examples/log.rs).

A webhook decides which version of the Kubernetes API it is built for: enable one `v1_*` feature of
[`k8s-openapi`](https://docs.rs/k8s-openapi).

## Arguments

`Serving::from_args` takes the flags of the Go webhooks, so that existing deployments can stay.

| Flags                                                        | Effect                        |
|--------------------------------------------------------------|-------------------------------|
| `--tls-cert-file`, `--tls-private-key-file`                  | required                      |
| `--secure-port`, `--bind-address`                            | applied                       |
| `--tls-min-version`, `--disable-http2-serving`               | applied, TLS 1.2 at least     |
| `--http2-max-streams-per-connection`                         | applied, 1000 by default      |
| `-v`, `--logging-format`                                     | handed to the application     |
| `--authorization-webhook-cache-authorized-ttl`,              | applied, 10 seconds each by   |
| `--authorization-webhook-cache-unauthorized-ttl`             | default                       |
| audit tuning, other cache lifetimes, profiling and the like  | ignored with a warning        |
| `--requestheader-*`, `--client-ca-file`, `--*kubeconfig`,    | refused at the start, because |
| `--authorization-always-allow-paths`, `--tls-cipher-suites`, | ignoring them would change    |
| `--tls-sni-cert-key`, audit policy and the like              | what the server does          |

The charts of the Go webhooks pass only flags of the first two rows.

## What it does

- TLS with the mounted certificate, which is read again when it changes.
- Lets in only the front proxy of the API server, as `kube-system/extension-apiserver-authentication` says,
  which is also read again.
- Asks the API server with a `SubjectAccessReview` whether the user may do this, and remembers the answer for
  10 seconds, as the Go library does.
- Discovery, the challenge requests, `/metrics` and `/healthz`, `/livez`, `/readyz`.
- Finishes a solver call also if the caller no longer waits.
- Takes on as much as the Go library: 400 reading and 200 changing requests at a time (`429` beyond that,
  but not for `system:masters`), 1 MiB of headers, and it closes connections after 90 seconds without a
  request (HTTP/1 after 32). Like the Go library, it does not limit the number of connections.

## Metrics

`/metrics` has the metrics of the Go webhooks, with the same names, labels and buckets, as far as they exist
here: `apiserver_request_*`, `apiserver_response_sizes`, `apiserver_current_inflight_requests` (the requests
that run now, not the peak of the last second), `apiserver_tls_handshake_errors_total`,
`apiserver_client_certificate_expiration_seconds`, `apiserver_delegated_auth{n,z}_*`, `authentication_*`,
`authorization_*`, `authenticated_user_requests` and, on Linux, `process_*`. Those of the Go runtime and of
parts of the API server that this library does not have are missing.

To read them, send the bearer token of a user that may `get` the non-resource URL `/metrics`. Tokens are
accepted for this path only.

## Permissions

The service account needs the role `extension-apiserver-authentication-reader` in `kube-system`, the cluster
role `system:auth-delegator` (access and token reviews), and `get` on the secrets that solvers read.
cert-manager needs `create` on the resources of the API group.

## Known gaps

Compared with the Go webhooks:

- [x] Caching of access reviews
- [x] A metrics endpoint
- [x] Limits on requests in flight, HTTP/2 streams, header size and idle connections
- [ ] Watching the CA of the front proxy, which is polled every 30 seconds. Open connections keep what they
      began with.
- [ ] The flags that are refused above
- [ ] Generating a certificate if none is given

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
(cd conformance && go test ./...)
```

The Go test in `conformance/` starts the example webhook with a fake Kubernetes API and calls it with the
client that cert-manager uses, so it needs Go and Cargo.

`e2e/run.sh` creates a kind cluster with cert-manager and Pebble, installs the unchanged Helm charts of the
deSEC and netcup webhooks with the image of [examples/challtestsrv.rs](examples/challtestsrv.rs), and waits
for certificates. It needs Docker, kind, kubectl, Helm and git, and leaves your kubeconfig alone.

The library alone leaves the Kubernetes version open, as `k8s-openapi` asks of libraries. To build or
document only it, name one: `K8S_OPENAPI_ENABLED_VERSION=1.35 cargo doc --no-deps`.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). To report a vulnerability, see [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE), as cert-manager.
