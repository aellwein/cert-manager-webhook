// cert-manager-webhook, a library for cert-manager DNS01 webhook solvers
// Copyright (c) 2026, Alexander Ellwein
// SPDX-License-Identifier: Apache-2.0

//! A webhook that only logs what it is asked to do: the solver `log`.
//!
//! ```sh
//! GROUP_NAME=acme.example.com cargo run --example log -- \
//!     --tls-cert-file=tls.crt --tls-private-key-file=tls.key --secure-port=8443
//! ```

use std::{convert::Infallible, env, error::Error};

use cert_manager_webhook::{Challenge, Serving, Solver, Webhook};
use tracing::info;

struct Log;

impl Solver for Log {
    type Error = Infallible;

    fn name(&self) -> &str {
        "log"
    }

    async fn present(&self, challenge: &Challenge) -> Result<(), Self::Error> {
        info!(fqdn = challenge.resolved_fqdn, "present");
        Ok(())
    }

    async fn clean_up(&self, challenge: &Challenge) -> Result<(), Self::Error> {
        info!(fqdn = challenge.resolved_fqdn, "clean up");
        Ok(())
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    tracing_subscriber::fmt::init();
    let group = env::var("GROUP_NAME")?.parse()?;
    let serving = Serving::from_args(env::args().skip(1))?;
    let client = kube::Client::try_default().await?;
    Webhook::new(group, client)
        .solver(Log)?
        .run(serving)
        .await?;
    Ok(())
}
