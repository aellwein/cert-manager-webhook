// cert-manager-webhook, a library for cert-manager DNS01 webhook solvers
// Copyright (c) 2026-2027, Alexander Ellwein
// SPDX-License-Identifier: Apache-2.0

//! A library for [cert-manager](https://cert-manager.io) ACME DNS01 webhook solvers.
//!
//! cert-manager reaches such a webhook through the Kubernetes API server, which treats it as an
//! aggregated API server. This crate is that server. A webhook implements [`Solver`] and hands it
//! to a [`Webhook`]:
//!
//! ```no_run
//! use cert_manager_webhook::{Challenge, Serving, Solver, Webhook};
//!
//! struct MyDns;
//!
//! impl Solver for MyDns {
//!     type Error = std::io::Error;
//!
//!     fn name(&self) -> &str {
//!         "my-dns"
//!     }
//!
//!     async fn present(&self, challenge: &Challenge) -> Result<(), Self::Error> {
//!         // Create the TXT record `challenge.resolved_fqdn` with the value `challenge.key`.
//!         Ok(())
//!     }
//!
//!     async fn clean_up(&self, challenge: &Challenge) -> Result<(), Self::Error> {
//!         Ok(())
//!     }
//! }
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     let client = kube::Client::try_default().await?;
//!     Webhook::new("acme.example.com".parse()?, client)
//!         .solver(MyDns)?
//!         .run(Serving::from_args(std::env::args().skip(1))?)
//!         .await?;
//!     Ok(())
//! }
//! ```

mod api;
mod auth;
mod challenge;
mod limits;
mod metrics;
mod review;
mod secret;
mod self_signed;
mod server;
mod serving;
mod solver;
mod tls;

pub use self::{
    auth::AuthConfigError,
    challenge::{Action, Challenge},
    secret::{Secret, SecretError, read_secret},
    server::{GroupName, GroupNameError, RegisterError, ServeError, Webhook},
    serving::{LogFormat, Serving, ServingError, TlsVersion},
    solver::{BoxError, Solver},
    tls::TlsError,
};
