// cert-manager-webhook, a library for cert-manager DNS01 webhook solvers
// Copyright (c) 2026-2027, Alexander Ellwein
// SPDX-License-Identifier: Apache-2.0

//! How much the server takes on, with the values of the Go webhooks. Like them, it does not limit
//! the number of connections.

use std::{future, sync::Arc, time::Duration};

use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, watch},
    time,
};

/// How many requests that only read, and that change something, are handled at a time.
const READING: usize = 400;
const MUTATING: usize = 200;
/// The size of the headers of a request. Users in many groups need a lot of them.
pub(crate) const HEADER_BYTES: u32 = 1 << 20;
/// The number of headers of an HTTP/1 request. HTTP/2 is only limited in size.
pub(crate) const HEADERS: usize = 4096;
/// How long a client may take to send the headers of an HTTP/1 request, or the next one.
pub(crate) const HEADER_PATIENCE: Duration = Duration::from_secs(32);
/// How long a connection may be without a request.
pub(crate) const IDLE: Duration = Duration::from_secs(90);

/// The requests that are handled.
pub(crate) struct InFlight {
    reading: Arc<Semaphore>,
    mutating: Arc<Semaphore>,
}

impl Default for InFlight {
    fn default() -> Self {
        Self {
            reading: Arc::new(Semaphore::new(READING)),
            mutating: Arc::new(Semaphore::new(MUTATING)),
        }
    }
}

impl InFlight {
    /// A place for one more request, which is free again once dropped, or `None` if all are taken.
    pub(crate) fn take(&self, mutating: bool) -> Option<OwnedSemaphorePermit> {
        let places = if mutating {
            &self.mutating
        } else {
            &self.reading
        };
        Arc::clone(places).try_acquire_owned().ok()
    }
}

/// Completes once no request has been running for `after`.
pub(crate) async fn idle(mut running: watch::Receiver<usize>, after: Duration) {
    loop {
        if running.wait_for(|&running| running == 0).await.is_err() {
            // Nothing counts any more, so nothing can be said.
            return future::pending().await;
        }
        if time::timeout(after, running.changed()).await.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::time::Instant;

    use super::*;

    #[test]
    fn has_only_so_many_places() {
        let places = InFlight::default();
        let taken: Vec<_> = (0..MUTATING).filter_map(|_| places.take(true)).collect();

        assert_eq!(taken.len(), MUTATING);
        assert!(places.take(true).is_none());
        assert!(places.take(false).is_some());
        drop(taken);
        assert!(places.take(true).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn is_idle_only_without_requests() {
        let (running, watched) = watch::channel(0);
        let started = Instant::now();
        let requests = async {
            time::sleep(IDLE / 2).await;
            running.send_replace(1);
            // A request that takes longer than a connection may be idle.
            time::sleep(IDLE * 2).await;
            running.send_replace(0);
        };

        tokio::join!(idle(watched, IDLE), requests);

        assert_eq!(started.elapsed(), IDLE / 2 + IDLE * 2 + IDLE);
    }
}
