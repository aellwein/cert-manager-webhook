// cert-manager-webhook, a library for cert-manager DNS01 webhook solvers
// Copyright (c) 2026-2027, Alexander Ellwein
// SPDX-License-Identifier: Apache-2.0

//! The certificate that the server makes for itself if none is given, as the Go webhooks do: for
//! `localhost`, signed by a CA of its own that nobody else trusts. It serves to try the server out,
//! a deployment mounts a certificate that the API server trusts.

use std::{
    io,
    net::{IpAddr, Ipv4Addr},
    path::Path,
};

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType,
};
use time::{Duration, OffsetDateTime};
use tokio::{
    fs::{self, OpenOptions},
    io::AsyncWriteExt,
};
use tracing::info;

use crate::{serving::Serving, tls::TlsError};

const HOST: &str = "localhost";
/// The modes of the files, of which only the owner may read the key.
const PUBLIC: u32 = 0o644;
const PRIVATE: u32 = 0o600;

/// The certificate chain and the key, both in PEM.
fn generate(address: IpAddr) -> Result<(String, String), rcgen::Error> {
    let now = OffsetDateTime::now_utc();
    let params = |name: String| {
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, name);
        // A clock that is a bit behind must accept it too.
        params.not_before = now - Duration::hours(1);
        params.not_after = now + Duration::days(365);
        params
    };
    let mut ca = params(format!("{HOST}-ca@{}", now.unix_timestamp()));
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca = CertifiedIssuer::self_signed(ca, KeyPair::generate()?)?;

    let mut server = params(format!("{HOST}@{}", now.unix_timestamp()));
    server.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let loopback = IpAddr::from(Ipv4Addr::LOCALHOST);
    server.subject_alt_names = vec![
        SanType::DnsName(HOST.try_into()?),
        SanType::IpAddress(loopback),
    ];
    if !address.is_unspecified() && address != loopback {
        server.subject_alt_names.push(SanType::IpAddress(address));
    }
    let key = KeyPair::generate()?;
    let certificate = server.signed_by(&key, &ca)?;
    Ok((
        format!("{}{}", certificate.pem(), ca.pem()),
        key.serialize_pem(),
    ))
}

/// Writes a file that is not there yet.
async fn create(path: &Path, content: &str, mode: u32) -> io::Result<()> {
    if let Some(directory) = path.parent() {
        fs::create_dir_all(directory).await?;
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .await?;
    file.write_all(content.as_bytes()).await?;
    file.flush().await
}

/// Makes the files of `serving`, unless both are there already from an earlier start.
pub(crate) async fn ensure(serving: &Serving) -> Result<(), TlsError> {
    let failed = |path: &Path| {
        let path = path.to_owned();
        move |source| TlsError::File { path, source }
    };
    let exists = async |path: &Path| fs::try_exists(path).await.map_err(failed(path));
    let (certificate, key) = (&serving.certificate, &serving.key);
    match (exists(certificate).await?, exists(key).await?) {
        (true, true) => return Ok(()),
        (false, false) => {}
        // Neither is overwritten: it may be somebody's.
        (true, false) => return Err(TlsError::Alone(certificate.clone())),
        (false, true) => return Err(TlsError::Alone(key.clone())),
    }
    let (chain, private) =
        generate(serving.address.ip()).map_err(|error| TlsError::Generate(error.into()))?;
    create(key, &private, PRIVATE).await.map_err(failed(key))?;
    create(certificate, &chain, PUBLIC)
        .await
        .map_err(failed(certificate))?;
    info!(certificate = %certificate.display(), "made a self-signed certificate");
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use tempfile::TempDir;

    use super::*;

    fn serving(directory: &TempDir) -> Serving {
        let directory = directory.path().join("made/here");
        Serving::new(
            "127.0.0.1:0".parse().unwrap(),
            directory.join("apiserver.crt"),
            directory.join("apiserver.key"),
        )
    }

    #[tokio::test]
    async fn makes_a_pair_once() {
        let directory = TempDir::new().unwrap();
        let serving = serving(&directory);

        ensure(&serving).await.unwrap();
        let made = fs::read(&serving.certificate).await.unwrap();
        ensure(&serving).await.unwrap();

        assert_eq!(fs::read(&serving.certificate).await.unwrap(), made);
        let mode = fs::metadata(&serving.key)
            .await
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0, "only the owner may read the key");
    }

    #[tokio::test]
    async fn overwrites_no_file_that_is_alone() {
        for keep_the_key in [true, false] {
            let directory = TempDir::new().unwrap();
            let serving = serving(&directory);
            let kept = if keep_the_key {
                &serving.key
            } else {
                &serving.certificate
            };
            create(kept, "somebody's", PRIVATE).await.unwrap();

            let refused = ensure(&serving).await;

            assert!(matches!(refused, Err(TlsError::Alone(path)) if path == *kept));
            assert_eq!(fs::read_to_string(kept).await.unwrap(), "somebody's");
        }
    }
}
