// cert-manager-webhook, a library for cert-manager DNS01 webhook solvers
// Copyright (c) 2026-2027, Alexander Ellwein
// SPDX-License-Identifier: Apache-2.0

//! Reads the credentials that an issuer refers to.

use std::fmt;

use k8s_openapi::api::core::v1;
use kube::{Api, Client};
use thiserror::Error;

/// A value of a Kubernetes secret. Its `Debug` form does not show it.
#[derive(Clone)]
pub struct Secret(String);

impl Secret {
    /// The value itself.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Secret([redacted])")
    }
}

/// Why a secret gives no value.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SecretError {
    /// The secret cannot be read.
    #[error("cannot read the secret {secret}")]
    Read {
        /// As `namespace/name`.
        secret: String,
        /// Why not.
        source: Box<kube::Error>,
    },
    /// It has no such key, or nothing in it.
    #[error("the secret {secret} has no {key:?}")]
    Missing {
        /// As `namespace/name`.
        secret: String,
        /// The key.
        key: String,
    },
    /// The value is not text.
    #[error("{key:?} of the secret {secret} is not UTF-8")]
    Text {
        /// As `namespace/name`.
        secret: String,
        /// The key.
        key: String,
    },
}

/// The value of `key` in the secret `name` in `namespace`.
///
/// # Errors
///
/// Fails if the secret cannot be read, or has no text under `key`.
pub async fn read_secret(
    client: Client,
    namespace: &str,
    name: &str,
    key: &str,
) -> Result<Secret, SecretError> {
    let secret = || format!("{namespace}/{name}");
    let found = Api::<v1::Secret>::namespaced(client, namespace)
        .get(name)
        .await
        .map_err(|source| SecretError::Read {
            secret: secret(),
            source: Box::new(source),
        })?;
    let value = found
        .data
        .and_then(|mut data| data.remove(key))
        .filter(|value| !value.0.is_empty())
        .ok_or_else(|| SecretError::Missing {
            secret: secret(),
            key: key.to_owned(),
        })?;
    String::from_utf8(value.0)
        .map(Secret)
        .map_err(|_| SecretError::Text {
            secret: secret(),
            key: key.to_owned(),
        })
}
