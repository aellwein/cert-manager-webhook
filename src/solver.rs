// cert-manager-webhook, a library for cert-manager DNS01 webhook solvers
// Copyright (c) 2026-2027, Alexander Ellwein
// SPDX-License-Identifier: Apache-2.0

//! What a webhook implements.

use std::{error::Error, future::Future, iter, pin::Pin, sync::Arc};

use crate::challenge::{Action, Challenge};

/// The error of a solver, whatever its type. `anyhow::Error` and `String` turn into it.
pub type BoxError = Box<dyn Error + Send + Sync>;

/// Creates and removes the TXT records of DNS01 challenges at a DNS provider.
///
/// cert-manager repeats requests, and may send several at once, also for the same name with
/// different keys. Both methods must therefore be idempotent, and touch only the value of
/// [`Challenge::key`]. A call goes on to its end also if the caller no longer waits for it.
pub trait Solver: Send + Sync + 'static {
    /// Why a call failed. Its message and sources are shown in the `Challenge` resource.
    type Error: Into<BoxError>;

    /// The `solverName` of the issuer.
    fn name(&self) -> &str;

    /// Creates the TXT record.
    fn present(
        &self,
        challenge: &Challenge,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Removes the TXT record. A record that is not there is not an error.
    fn clean_up(
        &self,
        challenge: &Challenge,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;
}

/// The future of a solver call, which can run as a task of its own.
pub(crate) type Call = Pin<Box<dyn Future<Output = Result<(), String>> + Send>>;

/// A [`Solver`] of any type.
pub(crate) trait Erased: Send + Sync {
    fn call(self: Arc<Self>, challenge: Challenge) -> Call;
}

impl<S: Solver> Erased for S {
    fn call(self: Arc<Self>, challenge: Challenge) -> Call {
        Box::pin(async move {
            let done = match challenge.action {
                Action::Present => self.present(&challenge).await,
                Action::CleanUp => self.clean_up(&challenge).await,
            };
            done.map_err(|error| message(error.into().as_ref()))
        })
    }
}

/// The message of an error, followed by those of its sources.
fn message(error: &(dyn Error + Send + Sync)) -> String {
    iter::successors(error.source(), |&source| source.source())
        .fold(error.to_string(), |message, source| {
            format!("{message}: {source}")
        })
}
