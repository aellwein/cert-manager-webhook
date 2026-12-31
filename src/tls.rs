// cert-manager-webhook, a library for cert-manager DNS01 webhook solvers
// Copyright (c) 2026, Alexander Ellwein
// SPDX-License-Identifier: Apache-2.0

//! The settings of TLS and of the front proxy, which change while the server runs: cert-manager
//! renews the serving certificate, and the cluster its CA.

use std::{collections::BTreeMap, io, path::PathBuf, sync::Arc};

use k8s_openapi::api::core::v1::ConfigMap;
use kube::{Api, Client};
use rustls::{
    ALL_VERSIONS, ServerConfig,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::{VerifierBuilderError, WebPkiClientVerifier},
    version::TLS13,
};
use thiserror::Error;
use tokio::fs;

use crate::{
    auth::{AuthConfigError, FrontProxy},
    serving::{Serving, TlsVersion},
};

/// Why the server cannot speak TLS.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum TlsError {
    /// A file of the serving certificate cannot be read.
    #[error("cannot read {path}")]
    File {
        /// The file.
        path: PathBuf,
        /// Why not.
        source: io::Error,
    },
    /// The certificate or the key is not PEM.
    #[error("the serving certificate or its key is not PEM")]
    Pem(#[source] rustls::pki_types::pem::Error),
    /// The certificate and key do not make a server.
    #[error("the serving certificate cannot be used")]
    Certificate(#[from] rustls::Error),
    /// The `ConfigMap` of the front proxy cannot be read.
    #[error("cannot read the ConfigMap kube-system/extension-apiserver-authentication")]
    ConfigMap(#[source] Box<kube::Error>),
    /// What it says cannot be used.
    #[error(transparent)]
    Auth(#[from] AuthConfigError),
    /// Its CA cannot verify clients.
    #[error("the CA of the front proxy cannot verify clients")]
    Verifier(#[from] VerifierBuilderError),
}

/// What the settings are made of, to notice a change.
#[derive(PartialEq, Eq)]
pub(crate) struct Source {
    certificate: Vec<u8>,
    key: Vec<u8>,
    front_proxy: BTreeMap<String, String>,
}

/// The settings that hold together, for one connection.
pub(crate) struct Settings {
    pub(crate) tls: Arc<ServerConfig>,
    pub(crate) front_proxy: FrontProxy,
}

impl Source {
    pub(crate) async fn load(serving: &Serving, client: &Client) -> Result<Self, TlsError> {
        let read = async |path: &PathBuf| {
            fs::read(path).await.map_err(|source| TlsError::File {
                path: path.clone(),
                source,
            })
        };
        let config_maps: Api<ConfigMap> = Api::namespaced(client.clone(), "kube-system");
        let front_proxy = config_maps
            .get("extension-apiserver-authentication")
            .await
            .map_err(|error| TlsError::ConfigMap(Box::new(error)))?;
        Ok(Self {
            certificate: read(&serving.certificate).await?,
            key: read(&serving.key).await?,
            front_proxy: front_proxy.data.unwrap_or_default(),
        })
    }

    pub(crate) fn settings(&self, serving: &Serving) -> Result<Arc<Settings>, TlsError> {
        let front_proxy = FrontProxy::read(&self.front_proxy)?;
        let provider = Arc::new(aws_lc_rs::default_provider());
        // Without a certificate, a client may still ask for the health of the server.
        let verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(front_proxy.roots.clone()),
            Arc::clone(&provider),
        )
        .allow_unauthenticated()
        .build()?;
        let chain = CertificateDer::pem_slice_iter(&self.certificate)
            .collect::<Result<Vec<_>, _>>()
            .map_err(TlsError::Pem)?;
        let key = PrivateKeyDer::from_pem_slice(&self.key).map_err(TlsError::Pem)?;
        let versions = match serving.min_tls_version {
            TlsVersion::Tls12 => ALL_VERSIONS,
            TlsVersion::Tls13 => &[&TLS13],
        };
        let mut tls = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)?
            .with_client_cert_verifier(verifier)
            .with_single_cert(chain, key)?;
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        if serving.http2 {
            tls.alpn_protocols.insert(0, b"h2".to_vec());
        }
        Ok(Arc::new(Settings {
            tls: Arc::new(tls),
            front_proxy,
        }))
    }
}
