// cert-manager-webhook, a library for cert-manager DNS01 webhook solvers
// Copyright (c) 2026-2027, Alexander Ellwein
// SPDX-License-Identifier: Apache-2.0

//! A webhook that only logs what it is asked to do: the solver `log`. With the `config`
//! `{"fail": "why"}` of an issuer it fails with that message.
//!
//! ```sh
//! GROUP_NAME=acme.example.com cargo run --example log -- \
//!     --tls-cert-file=tls.crt --tls-private-key-file=tls.key --secure-port=8443
//! ```

use std::{env, error::Error};

use cert_manager_webhook::{Challenge, LogFormat, Serving, Solver, Webhook};
use serde::Deserialize;
use tracing::{Level, info};

#[derive(Default, Deserialize)]
struct Config {
    fail: Option<String>,
}

struct Log;

impl Solver for Log {
    type Error = String;

    fn name(&self) -> &str {
        "log"
    }

    async fn present(&self, challenge: &Challenge) -> Result<(), Self::Error> {
        info!(fqdn = challenge.resolved_fqdn, "present");
        let config: Config = challenge.config().map_err(|error| error.to_string())?;
        config.fail.map_or(Ok(()), Err)
    }

    async fn clean_up(&self, challenge: &Challenge) -> Result<(), Self::Error> {
        info!(fqdn = challenge.resolved_fqdn, "clean up");
        Ok(())
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let group = env::var("GROUP_NAME")?.parse()?;
    let serving = Serving::from_args(env::args().skip(1))?;
    let level = match serving.verbosity {
        0..=3 => Level::INFO,
        4..=5 => Level::DEBUG,
        _ => Level::TRACE,
    };
    let log = tracing_subscriber::fmt().with_max_level(level);
    match serving.log_format {
        LogFormat::Text => log.init(),
        LogFormat::Json => log.json().init(),
    }
    let client = kube::Client::try_default().await?;
    Webhook::new(group, client)
        .solver(Log)?
        .run(serving)
        .await?;
    Ok(())
}
