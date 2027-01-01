# Server

- TLS with the mounted certificate, which is read again when it changes.
- Lets in only the front proxy of the API server, as `kube-system/extension-apiserver-authentication` says,
  which is watched. When it changes, open connections are closed.
- Asks the API server with a `SubjectAccessReview` whether the user may do this, and remembers the answer for
  10 seconds, as the Go library does.
- Every authenticated user is also in the group `system:authenticated`, as with the Go library.
- An empty `/openapi/v2`, so that the API server does not keep asking for one.
- Discovery, also aggregated, the challenge requests, `/metrics` and `/healthz`, `/livez`, `/readyz`.
- Finishes a solver call also if the caller no longer waits.
- Takes on as much as the Go library: 400 reading and 200 changing requests at a time (`429` beyond that,
  but not for `system:masters`), 1 MiB of headers, and it closes connections after 90 seconds without a
  request (HTTP/1 after 32). Like the Go library, it does not limit the number of connections.

## Permissions

The service account needs the role `extension-apiserver-authentication-reader` in `kube-system`, the cluster
role `system:auth-delegator` (access and token reviews), and `get` on the secrets that solvers read.
cert-manager needs `create` on the resources of the API group.
