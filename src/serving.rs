// cert-manager-webhook, a library for cert-manager DNS01 webhook solvers
// Copyright (c) 2026, Alexander Ellwein
// SPDX-License-Identifier: Apache-2.0

//! How the server listens and logs, as read from the arguments of the Go webhooks.

use std::{
    iter::Peekable,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
};

use thiserror::Error;

/// Why the arguments do not say how to serve.
#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServingError {
    /// An argument that must be given is not.
    #[error("{0} is not given")]
    Missing(&'static str),
    /// A flag has no usable value.
    #[error("cannot use the value of {0}")]
    Value(String),
    /// An argument that no Go webhook takes.
    #[error("unknown argument {0:?}")]
    Unknown(String),
    /// A flag of the Go webhooks that changes who is let in or how, and is not supported yet.
    #[error("{0} is not supported, and ignoring it would change what the server lets in")]
    Unsupported(String),
}

/// The oldest version of TLS that is spoken.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TlsVersion {
    /// TLS 1.2.
    #[default]
    Tls12,
    /// TLS 1.3.
    Tls13,
}

/// The form of the log, `--logging-format`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum LogFormat {
    /// Lines of text.
    #[default]
    Text,
    /// One JSON object for each line.
    Json,
}

/// Where and how to listen. The files of the serving certificate are read again when they change.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Serving {
    /// The address to listen on.
    pub address: SocketAddr,
    /// The certificate chain, in PEM.
    pub certificate: PathBuf,
    /// Its private key, in PEM.
    pub key: PathBuf,
    /// The oldest version of TLS that is spoken.
    pub min_tls_version: TlsVersion,
    /// Whether HTTP/2 is offered.
    pub http2: bool,
    /// `-v`, for the application to set up its log with.
    pub verbosity: u8,
    /// `--logging-format`, for the application to set up its log with.
    pub log_format: LogFormat,
    /// The flags of the Go webhooks that were given and do nothing here. The server warns of them.
    pub ignored: Vec<String>,
}

const CERTIFICATE: &str = "--tls-cert-file";
const KEY: &str = "--tls-private-key-file";

/// Flags of the Go webhooks that tune what this server does not have.
const WITHOUT_EFFECT: &[&str] = &[
    "--audit-log-",
    "--audit-webhook-batch-",
    "--audit-webhook-initial-backoff",
    "--audit-webhook-mode",
    "--audit-webhook-truncate-",
    "--audit-webhook-version",
    "--authentication-skip-lookup",
    "--authentication-token-webhook-cache-ttl",
    "--authentication-tolerate-lookup-failure",
    "--authorization-webhook-cache-",
    "--cert-dir",
    "--contention-profiling",
    "--enable-priority-and-fairness",
    "--http2-max-streams-per-connection",
    "--log-flush-frequency",
    "--permit-address-sharing",
    "--permit-port-sharing",
    "--profiling",
    "--vmodule",
];

/// Flags of the Go webhooks that must not be silently dropped.
const UNSUPPORTED: &[&str] = &[
    "--audit-policy-file",
    "--audit-webhook-config-file",
    "--authentication-kubeconfig",
    "--authorization-always-allow-paths",
    "--authorization-kubeconfig",
    "--client-ca-file",
    "--debug-socket-path",
    "--egress-selector-config-file",
    "--kubeconfig",
    "--requestheader-",
    "--tls-cipher-suites",
    "--tls-curve-preferences",
    "--tls-sni-cert-key",
    "--tracing-config-file",
];

/// Flags that may stand without a value.
const SWITCHES: &[&str] = &[
    "--audit-log-batch-throttle-enable",
    "--audit-log-compress",
    "--audit-log-truncate-enabled",
    "--audit-webhook-batch-throttle-enable",
    "--audit-webhook-truncate-enabled",
    "--authentication-skip-lookup",
    "--authentication-tolerate-lookup-failure",
    "--contention-profiling",
    "--disable-http2-serving",
    "--enable-priority-and-fairness",
    "--permit-address-sharing",
    "--permit-port-sharing",
    "--profiling",
];

/// Whether `name` is in `list`, where an entry that ends in `-` stands for all that start with it.
fn listed(list: &[&str], name: &str) -> bool {
    list.iter()
        .any(|&entry| name == entry || (entry.ends_with('-') && name.starts_with(entry)))
}

/// The name of a flag and its value, which may be in the next argument.
fn flag(
    argument: &str,
    rest: &mut Peekable<impl Iterator<Item = String>>,
) -> Result<(String, Option<String>), ServingError> {
    let (name, value) = match argument.strip_prefix("-v") {
        Some("") => ("--v", None),
        Some(level) => ("--v", Some(level.strip_prefix('=').unwrap_or(level))),
        None if argument.starts_with("--") => argument
            .split_once('=')
            .map_or((argument, None), |(name, value)| (name, Some(value))),
        None => return Err(ServingError::Unknown(argument.to_owned())),
    };
    // Kubernetes takes `_` for `-` in the names of flags.
    let name = name.replace('_', "-");
    let value = match value {
        Some(value) => Some(value.to_owned()),
        None if SWITCHES.contains(&name.as_str()) => None,
        None => rest.next_if(|next| !next.starts_with('-')),
    };
    Ok((name, value))
}

/// All interfaces for an unspecified address, IPv4 and IPv6 where the system maps the one into
/// the other, which Linux does by default.
fn listen_on(address: IpAddr) -> IpAddr {
    if !address.is_unspecified() {
        address
    } else if cfg!(target_os = "linux") {
        Ipv6Addr::UNSPECIFIED.into()
    } else {
        Ipv4Addr::UNSPECIFIED.into()
    }
}

impl Serving {
    /// Serves on `address` with the certificate and key in these files, and the defaults for the
    /// rest.
    pub fn new(
        address: SocketAddr,
        certificate: impl Into<PathBuf>,
        key: impl Into<PathBuf>,
    ) -> Self {
        Self {
            address,
            certificate: certificate.into(),
            key: key.into(),
            min_tls_version: TlsVersion::default(),
            http2: true,
            verbosity: 0,
            log_format: LogFormat::default(),
            ignored: Vec::new(),
        }
    }

    /// Reads the arguments that webhooks written in Go take, so that their deployments work
    /// unchanged.
    ///
    /// `--tls-cert-file`, `--tls-private-key-file`, `--secure-port`, `--bind-address`,
    /// `--tls-min-version`, `--disable-http2-serving`, `-v` and `--logging-format` take effect.
    /// Flags that tune what this server does not have are collected in
    /// [`ignored`](Self::ignored). A value follows `=` or is the next argument. A flag that is
    /// given twice counts the last time.
    ///
    /// # Errors
    ///
    /// Fails without a certificate and key, on an unknown argument or unusable value, and on a
    /// flag that would change who is let in or how, such as `--requestheader-client-ca-file`.
    pub fn from_args(arguments: impl IntoIterator<Item = String>) -> Result<Self, ServingError> {
        let mut arguments = arguments.into_iter().peekable();
        let mut certificate = None;
        let mut key = None;
        let mut address = IpAddr::from(Ipv4Addr::UNSPECIFIED);
        let mut port = 443;
        // The paths and the address are filled in at the end.
        let mut serving = Self::new(SocketAddr::new(address, port), "", "");
        while let Some(argument) = arguments.next() {
            let (name, value) = flag(&argument, &mut arguments)?;
            let wrong = || ServingError::Value(name.clone());
            let given = || value.as_deref().ok_or_else(wrong);
            let switch = || {
                value
                    .as_deref()
                    .map_or(Ok(true), str::parse)
                    .map_err(|_| wrong())
            };
            match name.as_str() {
                CERTIFICATE => certificate = Some(PathBuf::from(given()?)),
                KEY => key = Some(PathBuf::from(given()?)),
                "--secure-port" => port = given()?.parse().map_err(|_| wrong())?,
                "--bind-address" => address = given()?.parse().map_err(|_| wrong())?,
                "--tls-min-version" => {
                    serving.min_tls_version = match given()? {
                        "VersionTLS13" => TlsVersion::Tls13,
                        "VersionTLS12" => TlsVersion::Tls12,
                        // Older ones are not spoken, which is only stricter.
                        "VersionTLS10" | "VersionTLS11" => {
                            serving.ignored.push(argument);
                            TlsVersion::Tls12
                        }
                        _ => return Err(wrong()),
                    };
                }
                "--disable-http2-serving" => serving.http2 = !switch()?,
                "--v" => serving.verbosity = given()?.parse().map_err(|_| wrong())?,
                "--logging-format" => {
                    serving.log_format = match given()? {
                        "text" => LogFormat::Text,
                        "json" => LogFormat::Json,
                        _ => return Err(wrong()),
                    };
                }
                name if listed(UNSUPPORTED, name) => {
                    return Err(ServingError::Unsupported(name.to_owned()));
                }
                name if listed(WITHOUT_EFFECT, name) => serving.ignored.push(name.to_owned()),
                _ => return Err(ServingError::Unknown(argument)),
            }
        }
        serving.address = SocketAddr::new(listen_on(address), port);
        serving.certificate = certificate.ok_or(ServingError::Missing(CERTIFICATE))?;
        serving.key = key.ok_or(ServingError::Missing(KEY))?;
        Ok(serving)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHART: [&str; 3] = [
        "--tls-cert-file=/tls/tls.crt",
        "--tls-private-key-file=/tls/tls.key",
        "--secure-port=8443",
    ];

    fn read(arguments: &[&str]) -> Result<Serving, ServingError> {
        Serving::from_args(arguments.iter().map(ToString::to_string))
    }

    fn with_chart(more: &[&str]) -> Result<Serving, ServingError> {
        read(&[&CHART, more].concat())
    }

    #[test]
    fn reads_the_arguments_of_the_charts() {
        let serving = read(&CHART).unwrap();

        assert_eq!(serving.address.port(), 8443);
        assert_eq!(serving.certificate, PathBuf::from("/tls/tls.crt"));
        assert_eq!(serving.key, PathBuf::from("/tls/tls.key"));
        assert!(serving.http2);
        assert_eq!(serving.ignored, Vec::<String>::new());
    }

    #[test]
    fn takes_a_value_from_the_next_argument() {
        let serving = read(&[
            "--tls-cert-file",
            "c",
            "--tls_private_key_file",
            "k",
            "--profiling",
            "--secure-port",
            "1",
        ])
        .unwrap();

        assert_eq!(serving.address.port(), 1);
        assert_eq!(serving.key, PathBuf::from("k"));
        assert_eq!(serving.ignored, ["--profiling"]);
    }

    #[test]
    fn applies_what_it_can() {
        for verbosity in [&["-v=4"][..], &["-v4"], &["-v", "4"], &["--v=4"]] {
            assert_eq!(with_chart(verbosity).unwrap().verbosity, 4, "{verbosity:?}");
        }
        let serving = with_chart(&[
            "--tls-min-version=VersionTLS13",
            "--disable-http2-serving",
            "--logging-format=json",
            "--bind-address=127.0.0.1",
        ])
        .unwrap();

        assert_eq!(serving.min_tls_version, TlsVersion::Tls13);
        assert!(!serving.http2);
        assert_eq!(serving.log_format, LogFormat::Json);
        assert_eq!(serving.address, "127.0.0.1:8443".parse().unwrap());
    }

    #[test]
    fn ignores_what_only_tunes() {
        let serving = with_chart(&[
            "--audit-log-maxage=1",
            "--authorization-webhook-cache-authorized-ttl=1m",
            "--tls-min-version=VersionTLS10",
        ])
        .unwrap();

        assert_eq!(serving.ignored.len(), 3);
        assert_eq!(serving.min_tls_version, TlsVersion::Tls12);
    }

    #[test]
    fn refuses_to_drop_what_changes_who_is_let_in() {
        for flag in [
            "--client-ca-file=ca",
            "--requestheader-allowed-names=a",
            "--kubeconfig=config",
            "--authorization-always-allow-paths=/metrics",
            "--tls-cipher-suites=x",
        ] {
            let name = flag.split('=').next().unwrap().to_owned();
            assert_eq!(with_chart(&[flag]), Err(ServingError::Unsupported(name)));
        }
    }

    #[test]
    fn refuses_what_it_cannot_read() {
        assert_eq!(read(&[]), Err(ServingError::Missing(CERTIFICATE)));
        assert_eq!(read(&CHART[..1]), Err(ServingError::Missing(KEY)));
        for wrong in ["--secure-port=x", "--secure-port", "--tls-min-version=1.3"] {
            assert!(
                matches!(with_chart(&[wrong]), Err(ServingError::Value(_))),
                "{wrong}"
            );
        }
        for wrong in ["--nonsense", "stray", "-x"] {
            assert_eq!(
                with_chart(&[wrong]),
                Err(ServingError::Unknown(wrong.to_owned()))
            );
        }
    }
}
