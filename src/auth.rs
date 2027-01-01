// cert-manager-webhook, a library for cert-manager DNS01 webhook solvers
// Copyright (c) 2026-2027, Alexander Ellwein
// SPDX-License-Identifier: Apache-2.0

//! Who sent a request. Only the Kubernetes API server is let in: it shows a client certificate of
//! the front proxy and names the user it acts for in headers. How is written in the `ConfigMap`
//! `kube-system/extension-apiserver-authentication`.

use std::{
    collections::BTreeMap,
    time::{SystemTime, UNIX_EPOCH},
};

use hyper::HeaderMap;
use percent_encoding::percent_decode_str;
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, pem::PemObject},
};
use thiserror::Error;
use x509_parser::{certificate::X509Certificate, prelude::FromDer};

/// Why the settings of the front proxy cannot be used.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum AuthConfigError {
    /// A key that must be there is not.
    #[error("the ConfigMap has no {0}")]
    Missing(&'static str),
    /// A list is not a JSON array of strings.
    #[error("{key} of the ConfigMap is no list of names")]
    List {
        /// The key of the list.
        key: &'static str,
        /// What is wrong with it.
        source: serde_json::Error,
    },
    /// A certificate of the CA cannot be read.
    #[error("the CA of the front proxy cannot be read")]
    Ca(#[source] rustls::pki_types::pem::Error),
    /// A certificate of the CA cannot be trusted.
    #[error("the CA of the front proxy cannot be used")]
    Root(#[from] rustls::Error),
}

const CA: &str = "requestheader-client-ca-file";

/// The user that the API server acts for.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct User {
    pub(crate) name: String,
    pub(crate) uid: Option<String>,
    pub(crate) groups: Vec<String>,
    pub(crate) extra: BTreeMap<String, Vec<String>>,
}

/// The groups that say whether a user was authenticated.
const AUTHENTICATED: &str = "system:authenticated";
const UNAUTHENTICATED: &str = "system:unauthenticated";
const ANONYMOUS: &str = "system:anonymous";

impl User {
    /// Adds the group of all authenticated users, as the Go library does. The API server asks for
    /// some things in its own name without any group, and the default roles let only members of
    /// this group see discovery and `/openapi`.
    pub(crate) fn with_authenticated_group(mut self) -> Self {
        let told = |group: &String| group == AUTHENTICATED || group == UNAUTHENTICATED;
        if self.name != ANONYMOUS && !self.groups.iter().any(told) {
            self.groups.push(AUTHENTICATED.to_owned());
        }
        self
    }
}

#[derive(Debug)]
pub(crate) struct FrontProxy {
    pub(crate) roots: RootCertStore,
    /// The common names that its certificate may have, any if there are none.
    allowed_names: Vec<String>,
    name_headers: Vec<String>,
    group_headers: Vec<String>,
    uid_headers: Vec<String>,
    extra_prefixes: Vec<String>,
}

impl FrontProxy {
    pub(crate) fn read(data: &BTreeMap<String, String>) -> Result<Self, AuthConfigError> {
        let list = |key: &'static str| match data.get(key) {
            Some(written) => serde_json::from_str::<Vec<String>>(written)
                .map_err(|source| AuthConfigError::List { key, source }),
            None => Ok(Vec::new()),
        };
        let lowercase = |key| {
            list(key).map(|names| names.iter().map(|name| name.to_ascii_lowercase()).collect())
        };
        let ca = data.get(CA).ok_or(AuthConfigError::Missing(CA))?;
        let mut roots = RootCertStore::empty();
        for certificate in CertificateDer::pem_slice_iter(ca.as_bytes()) {
            roots.add(certificate.map_err(AuthConfigError::Ca)?)?;
        }
        if roots.is_empty() {
            return Err(AuthConfigError::Missing(CA));
        }
        let name_headers: Vec<String> = lowercase("requestheader-username-headers")?;
        if name_headers.is_empty() {
            return Err(AuthConfigError::Missing("requestheader-username-headers"));
        }
        Ok(Self {
            roots,
            allowed_names: list("requestheader-allowed-names")?,
            name_headers,
            group_headers: lowercase("requestheader-group-headers")?,
            uid_headers: lowercase("requestheader-uid-headers")?,
            extra_prefixes: lowercase("requestheader-extra-headers-prefix")?,
        })
    }

    /// The user of a request that came with `certificate`, which TLS has verified against
    /// [`roots`](Self::roots). `None` if the headers are not to be believed.
    pub(crate) fn user(
        &self,
        certificate: &CertificateDer<'_>,
        headers: &HeaderMap,
    ) -> Option<User> {
        if !self.allows(certificate) {
            return None;
        }
        let values = |names: &[String]| -> Vec<String> {
            names
                .iter()
                .flat_map(|name| headers.get_all(name.as_str()))
                .filter_map(|value| value.to_str().ok())
                .map(str::to_owned)
                .collect()
        };
        let name = values(&self.name_headers)
            .into_iter()
            .find(|name| !name.is_empty())?;
        let mut extra = BTreeMap::<String, Vec<String>>::new();
        for (header, value) in headers {
            let key = self
                .extra_prefixes
                .iter()
                .find_map(|prefix| header.as_str().strip_prefix(prefix.as_str()));
            if let (Some(key), Ok(value)) = (key, value.to_str()) {
                let key = percent_decode_str(key).decode_utf8_lossy().into_owned();
                extra.entry(key).or_default().push(value.to_owned());
            }
        }
        Some(User {
            name,
            uid: values(&self.uid_headers).into_iter().next(),
            groups: values(&self.group_headers),
            extra,
        })
    }

    fn allows(&self, certificate: &CertificateDer<'_>) -> bool {
        if self.allowed_names.is_empty() {
            return true;
        }
        X509Certificate::from_der(certificate).is_ok_and(|(_, certificate)| {
            certificate
                .subject()
                .iter_common_name()
                .filter_map(|name| name.as_str().ok())
                .any(|name| self.allowed_names.iter().any(|allowed| allowed == name))
        })
    }
}

/// How many seconds `certificate` is still good for.
pub(crate) fn lifetime_left(certificate: &CertificateDer<'_>) -> Option<f64> {
    let (_, certificate) = X509Certificate::from_der(certificate).ok()?;
    let end = certificate.validity().not_after.timestamp();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    // Both are far below where an `f64` gets inexact.
    Some(end as f64 - now.as_secs_f64())
}

#[cfg(test)]
mod tests {
    use rcgen::{CertificateParams, DnType, KeyPair};

    use super::*;

    fn certificate(name: &str) -> (CertificateDer<'static>, String) {
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, name);
        let certificate = params.self_signed(&KeyPair::generate().unwrap()).unwrap();
        (certificate.der().clone(), certificate.pem())
    }

    fn config(ca: &str, allowed: &str) -> BTreeMap<String, String> {
        [
            (CA, ca),
            ("requestheader-allowed-names", allowed),
            ("requestheader-username-headers", r#"["X-Remote-User"]"#),
            ("requestheader-group-headers", r#"["X-Remote-Group"]"#),
            (
                "requestheader-extra-headers-prefix",
                r#"["X-Remote-Extra-"]"#,
            ),
        ]
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .into()
    }

    fn headers(headers: &[(&'static str, &'static str)]) -> HeaderMap {
        headers
            .iter()
            .map(|&(name, value)| (name.parse().unwrap(), value.parse().unwrap()))
            .collect::<Vec<(hyper::header::HeaderName, hyper::header::HeaderValue)>>()
            .into_iter()
            .fold(HeaderMap::new(), |mut map, (name, value)| {
                map.append(name, value);
                map
            })
    }

    #[test]
    fn takes_the_user_from_the_headers() {
        let (certificate, pem) = certificate("front-proxy-client");
        let proxy = FrontProxy::read(&config(&pem, r#"["front-proxy-client"]"#)).unwrap();
        let headers = headers(&[
            ("x-remote-user", "a-user"),
            ("x-remote-group", "one"),
            ("x-remote-group", "two"),
            ("x-remote-extra-a%2fb", "c"),
        ]);

        let user = proxy.user(&certificate, &headers).unwrap();

        assert_eq!(user.name, "a-user");
        assert_eq!(user.groups, ["one", "two"]);
        assert_eq!(user.extra["a/b"], ["c"]);
    }

    #[test]
    fn adds_the_group_of_the_authenticated_where_it_belongs() {
        let groups = |name: &str, groups: &[&str]| {
            User {
                name: name.to_owned(),
                groups: groups.iter().map(|&group| group.to_owned()).collect(),
                ..User::default()
            }
            .with_authenticated_group()
            .groups
        };

        assert_eq!(groups("system:aggregator", &[]), [AUTHENTICATED]);
        assert_eq!(groups("a-user", &["one"]), ["one", AUTHENTICATED]);
        assert_eq!(groups("a-user", &[AUTHENTICATED]), [AUTHENTICATED]);
        assert_eq!(groups("a-user", &[UNAUTHENTICATED]), [UNAUTHENTICATED]);
        assert!(groups(ANONYMOUS, &[]).is_empty());
    }

    #[test]
    fn believes_only_the_allowed_names() {
        let (other, pem) = certificate("other");
        let headers = headers(&[("x-remote-user", "a-user")]);
        let strict = FrontProxy::read(&config(&pem, r#"["front-proxy-client"]"#)).unwrap();
        let any = FrontProxy::read(&config(&pem, "[]")).unwrap();

        assert_eq!(strict.user(&other, &headers), None);
        assert!(any.user(&other, &headers).is_some());
        assert_eq!(any.user(&other, &HeaderMap::new()), None);
    }

    #[test]
    fn refuses_settings_that_would_let_anyone_in() {
        let (_, pem) = certificate("a");
        let mut without_ca = config(&pem, "[]");
        without_ca.remove(CA);

        for wrong in [without_ca, config("", "[]"), config(&pem, "not a list")] {
            assert!(FrontProxy::read(&wrong).is_err(), "{wrong:?}");
        }
    }
}
