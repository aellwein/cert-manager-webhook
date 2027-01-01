// cert-manager-webhook, a library for cert-manager DNS01 webhook solvers
// Copyright (c) 2026-2027, Alexander Ellwein
// SPDX-License-Identifier: Apache-2.0

//! The webhook of the end-to-end test: the solver `challtestsrv` writes its records to the DNS
//! server that Pebble is tested with. It reads a secret as real solvers read their token.
//!
//! `challtestsrv` can only remove all values of a name, so this solver is not fit for two
//! challenges of one name at once, which cert-manager does not run.

use std::{env, error::Error, io, io::IsTerminal};

use cert_manager_webhook::{BoxError, Challenge, Serving, Solver, Webhook, read_secret};
use kube::Client;
use rustls::crypto::aws_lc_rs;
use serde::Deserialize;
use serde_json::{Value, json};
use tracing::info;

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Config {
    /// Where `challtestsrv` is managed.
    url: String,
    /// A secret that must have an `api-token`.
    secret_name: String,
}

struct Challtestsrv {
    client: Client,
    http: reqwest::Client,
}

impl Challtestsrv {
    async fn manage(&self, challenge: &Challenge, path: &str, body: Value) -> Result<(), BoxError> {
        let config: Config = challenge.config()?;
        read_secret(
            self.client.clone(),
            &challenge.resource_namespace,
            &config.secret_name,
            "api-token",
        )
        .await?;
        let url = format!("{}/{path}", config.url);
        let answer = self.http.post(url).json(&body).send().await?;
        answer.error_for_status()?;
        info!(fqdn = challenge.resolved_fqdn, path, "written");
        Ok(())
    }
}

impl Solver for Challtestsrv {
    type Error = BoxError;

    fn name(&self) -> &str {
        "challtestsrv"
    }

    async fn present(&self, challenge: &Challenge) -> Result<(), Self::Error> {
        let record = json!({ "host": challenge.resolved_fqdn, "value": challenge.key });
        self.manage(challenge, "set-txt", record).await
    }

    async fn clean_up(&self, challenge: &Challenge) -> Result<(), Self::Error> {
        let record = json!({ "host": challenge.resolved_fqdn });
        self.manage(challenge, "clear-txt", record).await
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    tracing_subscriber::fmt()
        .with_ansi(io::stdout().is_terminal())
        .init();
    // For `reqwest`, which leaves the choice to the application.
    let _ = aws_lc_rs::default_provider().install_default();
    let group = env::var("GROUP_NAME")?.parse()?;
    let serving = Serving::from_args(env::args().skip(1))?;
    let client = Client::try_default().await?;
    let solver = Challtestsrv {
        client: client.clone(),
        http: reqwest::Client::new(),
    };
    Webhook::new(group, client)
        .solver(solver)?
        .run(serving)
        .await?;
    Ok(())
}
