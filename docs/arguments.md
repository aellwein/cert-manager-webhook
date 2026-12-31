# Arguments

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
