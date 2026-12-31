// cert-manager-webhook, a library for cert-manager DNS01 webhook solvers
// Copyright (c) 2026, Alexander Ellwein
// SPDX-License-Identifier: Apache-2.0

//! Where the server listens, and with which certificate.

use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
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
    /// An argument has no usable value.
    #[error("cannot use the argument {0:?}")]
    Argument(String),
}

/// Where to listen, and the files of the serving certificate, which are read again when they
/// change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Serving {
    /// The address to listen on.
    pub address: SocketAddr,
    /// The certificate chain, in PEM.
    pub certificate: PathBuf,
    /// Its private key, in PEM.
    pub key: PathBuf,
}

const CERTIFICATE: &str = "--tls-cert-file";
const KEY: &str = "--tls-private-key-file";
const PORT: &str = "--secure-port";

impl Serving {
    /// Reads the arguments that webhooks written in Go take, so that their charts work unchanged:
    /// `--tls-cert-file=…`, `--tls-private-key-file=…` and `--secure-port=…`.
    ///
    /// # Errors
    ///
    /// Fails on any other argument, and without a certificate and key.
    pub fn from_args(arguments: impl IntoIterator<Item = String>) -> Result<Self, ServingError> {
        let mut certificate = None;
        let mut key = None;
        let mut port = 443;
        for argument in arguments {
            let wrong = || ServingError::Argument(argument.clone());
            let (name, value) = argument.split_once('=').ok_or_else(wrong)?;
            match name {
                CERTIFICATE => certificate = Some(PathBuf::from(value)),
                KEY => key = Some(PathBuf::from(value)),
                PORT => port = value.parse().map_err(|_| wrong())?,
                _ => return Err(wrong()),
            }
        }
        // Takes IPv4 as well, where the system maps it, which Linux does by default.
        let any = if cfg!(target_os = "linux") {
            Ipv6Addr::UNSPECIFIED.into()
        } else {
            Ipv4Addr::UNSPECIFIED.into()
        };
        Ok(Self {
            address: SocketAddr::new(any, port),
            certificate: certificate.ok_or(ServingError::Missing(CERTIFICATE))?,
            key: key.ok_or(ServingError::Missing(KEY))?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(arguments: &[&str]) -> Result<Serving, ServingError> {
        Serving::from_args(arguments.iter().map(ToString::to_string))
    }

    #[test]
    fn reads_the_arguments_of_the_go_webhooks() {
        let serving = read(&[
            "--tls-cert-file=/tls/tls.crt",
            "--tls-private-key-file=/tls/tls.key",
            "--secure-port=8443",
        ])
        .unwrap();

        assert_eq!(serving.address.port(), 8443);
        assert_eq!(serving.certificate, PathBuf::from("/tls/tls.crt"));
    }

    #[test]
    fn refuses_what_it_does_not_know() {
        assert_eq!(read(&[]), Err(ServingError::Missing(CERTIFICATE)));
        for wrong in ["--v=2", "--secure-port=x", "stray"] {
            assert_eq!(
                read(&[wrong]),
                Err(ServingError::Argument(wrong.to_owned()))
            );
        }
    }
}
