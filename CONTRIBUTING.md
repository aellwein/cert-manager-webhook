# Contributing

Thank you for your interest in cert-manager-webhook. This page describes how to propose a change.

## Reporting bugs and requesting features

Open an issue on GitHub. Include the commit you use, the versions of Kubernetes and cert-manager, the arguments
of the webhook and the smallest solver or configuration that shows the problem. Remove secrets such as API
tokens of a DNS provider, private keys and kubeconfigs before you post anything.

For security problems, do not open a public issue. Follow [SECURITY.md](SECURITY.md) and report them privately
instead.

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

CI also runs the tests on every [supported platform](docs/roadmap.md) and builds an image of the example
webhook with [platforms/Dockerfile](platforms/Dockerfile).

The library alone leaves the Kubernetes version open, as `k8s-openapi` asks of libraries. To build or
document only it, name one: `K8S_OPENAPI_ENABLED_VERSION=1.35 cargo doc --no-deps`.

## Requirements for a change

- **Format the code.** Run `cargo fmt` before you push.
- **Keep clippy clean.** Run `cargo clippy --all-targets -- -D warnings` and fix every warning.
- **Do not panic.** The server handles input from the network. Return an error instead of using `unwrap`, which
  the lints report outside of tests. `unsafe` code is forbidden.
- **Keep the tests passing.** Run `cargo test`, and the [conformance and end-to-end tests](#development)
  when the change affects what the server does.
- **Document the code.** Every public item needs a doc comment. Say why, not only what.
- **Add tests for behavior changes.** The tests in [tests/server.rs](tests/server.rs) run the server over TLS
  against a fake Kubernetes API.
- **Test the refusals.** This library decides who may change DNS records. For every check that refuses a
  request, add a test that fails when the check is removed.
- **Stay compatible with the Go webhooks.** Existing deployments must keep working, with their arguments and
  their permissions.
- **Keep secrets out of the tests.** Generate keys and certificates when the test runs.
- **Accept compatible versions of dependencies.** Write them without `=`. An exact requirement in a library
  keeps applications from updating.
- **Pin GitHub Actions and container images.** Use the full commit SHA with the version as a trailing comment,
  and pin images by digest.
- **Keep the minimum Rust version.** `rust-version` in `Cargo.toml` is the oldest supported compiler. Do not
  use newer language features without raising it in the same pull request.
- **Keep the scope small.** One pull request should contain one logical change.
- **Describe the change.** Write commit messages as `scope: description`, for example
  `auth: cache access reviews`. Explain why in the body when the diff does not make it obvious.
- **Update the docs.** If a change affects the arguments, the permissions or the public API, update the README,
  the pages in [docs](docs) and the doc comments in the same pull request.

## Coverage

CI measures coverage with `cargo-llvm-cov` and uploads it to Codecov. To see it locally, install
`cargo-llvm-cov` and run:

```sh
cargo llvm-cov
```

The conformance and end-to-end tests are not part of the report.

## Pull requests

1. Create a branch from `main`.
2. Make the change, with tests and documentation where needed.
3. Open a pull request against `main` and describe what changed and why. If it has more than one commit, list
   them.
4. All checks must pass before it is merged: `check` (format, clippy, tests), `conformance`,
   `e2e` and `platform`.

## Releases

A release is made from `main`:

1. Set the version in `Cargo.toml` and `Cargo.lock`, and turn `## Unreleased` in [CHANGELOG.md](CHANGELOG.md)
   into `## <version> - <date>`.
2. Once that is merged, push a signed tag of the same name, such as `git tag -s 0.1.0`.
3. The release workflow checks the tag, builds and signs the crate, and waits for approval in the
   `crates-io` environment before it publishes to crates.io.
4. Look at the draft of the GitHub release and publish it.

## Licensing

By contributing, you agree that your contribution is licensed under the [Apache License 2.0](LICENSE), as
section 5 of that license provides.
