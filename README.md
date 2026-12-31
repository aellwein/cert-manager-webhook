# cert-manager-webhook

[![Crates.io](https://img.shields.io/crates/v/cert-manager-webhook.svg)](https://crates.io/crates/cert-manager-webhook)
[![CI](https://github.com/aellwein/cert-manager-webhook/actions/workflows/ci.yaml/badge.svg)](https://github.com/aellwein/cert-manager-webhook/actions/workflows/ci.yaml)
[![codecov](https://codecov.io/gh/aellwein/cert-manager-webhook/graph/badge.svg?token=vdt3gaODgI)](https://codecov.io/gh/aellwein/cert-manager-webhook)
[![License](https://img.shields.io/github/license/aellwein/cert-manager-webhook.svg)](https://github.com/aellwein/cert-manager-webhook/blob/main/LICENSE)

A Rust library for [cert-manager](https://cert-manager.io) ACME DNS01 webhook solvers. It is the aggregated API
server that the Go package `pkg/acme/webhook` of cert-manager provides.

**Status:** prototype. It is tested with cert-manager's client, and end to end in a kind cluster with a test solver.
No solver for a real DNS provider exists yet, see the [roadmap](docs/roadmap.md).

## Use

Implement `Solver` and hand it to a `Webhook`, see the documentation of the crate and
[examples/log.rs](examples/log.rs).

A webhook decides which version of the Kubernetes API it is built for: enable one `v1_*` feature of
[`k8s-openapi`](https://docs.rs/k8s-openapi).

`Serving::from_args` takes the [flags of the Go webhooks](docs/arguments.md), so that existing deployments can
stay.

## Documentation

| Page                           | About                                                       |
|--------------------------------|-------------------------------------------------------------|
| [Arguments](docs/arguments.md) | The flags of the Go webhooks, and what they do here         |
| [Server](docs/server.md)       | What the server does, its limits and the permissions        |
| [Metrics](docs/metrics.md)     | What `/metrics` has, and how to read it                     |
| [Roadmap](docs/roadmap.md)     | What is done, what is missing and the supported platforms   |

## Changes

See the [changelog](CHANGELOG.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) on how to build, test and propose a change. To report a vulnerability,
see [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE), as cert-manager.
