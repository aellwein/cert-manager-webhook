# Metrics

`/metrics` has the metrics of the Go webhooks, with the same names, labels and buckets, as far as they exist
here: `apiserver_request_*`, `apiserver_response_sizes`, `apiserver_current_inflight_requests` (the requests
that run now, not the peak of the last second), `apiserver_tls_handshake_errors_total`,
`apiserver_client_certificate_expiration_seconds`, `apiserver_delegated_auth{n,z}_*`, `authentication_*`,
`authorization_*`, `authenticated_user_requests` and, on Linux, `process_*`. Those of the Go runtime and of
parts of the API server that this library does not have are missing.

To read them, send the bearer token of a user that may `get` the non-resource URL `/metrics`. Tokens are
accepted for this path only.
