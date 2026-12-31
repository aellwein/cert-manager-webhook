# Roadmap

- [x] Discovery, challenge requests and health checks of the aggregated API server
- [x] The front proxy, and access reviews of its users
- [x] Reading secrets for solvers
- [x] The arguments of the Go webhooks
- [x] Conformance with the client of cert-manager, and end-to-end tests with the charts of the Go webhooks

Gaps compared with the Go webhooks:

- [x] Caching of access reviews
- [x] A metrics endpoint
- [x] Limits on requests in flight, HTTP/2 streams, header size and idle connections
- [x] Watching the CA of the front proxy
- [x] Generating a certificate if none is given
- [ ] The [flags that are refused](arguments.md), low priority

Webhooks:

- [ ] The deSEC webhook ported to this library
- [ ] The netcup webhook ported to this library
- [ ] An upgrade of a running Go webhook with `helm upgrade`

Releases:

- [x] Publishing to crates.io, with approval

Supported platforms, Linux on:

- [x] amd64
- [x] arm64
- [x] arm/v7
- [x] ppc64le
- [x] riscv64
- [x] s390x

A platform is checked off once the tests have run on it.
