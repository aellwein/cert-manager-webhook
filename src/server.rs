// cert-manager-webhook, a library for cert-manager DNS01 webhook solvers
// Copyright (c) 2026-2027, Alexander Ellwein
// SPDX-License-Identifier: Apache-2.0

//! Accepts connections until told to stop.

use std::{
    collections::BTreeMap, convert::Infallible, future::Future, io, pin::pin, str::FromStr,
    sync::Arc, time::Duration,
};

use futures_util::StreamExt;
use hyper::service::service_fn;
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto::Builder,
};
use k8s_openapi::api::core::v1::ConfigMap;
use kube::{
    Api, Client,
    runtime::{WatchStreamExt, watcher},
};
use thiserror::Error;
use tokio::{
    net::{TcpListener, TcpStream},
    signal::unix::{SignalKind, signal},
    sync::watch,
    time::{self, MissedTickBehavior},
};
use tokio_rustls::TlsAcceptor;
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use tracing::{debug, info, warn};

use crate::{
    api,
    limits::{self, InFlight},
    metrics::Metrics,
    review::Reviews,
    self_signed,
    serving::Serving,
    solver::{BoxError, Erased, Solver},
    tls::{self, Settings, Source, TlsError},
};

/// How often it is looked whether the files of the serving certificate have changed.
const RELOAD: Duration = Duration::from_secs(30);
/// How long a client may take for the TLS handshake.
const HANDSHAKE: Duration = Duration::from_secs(10);
/// How long a connection that is told to close may take.
const CLOSING: Duration = Duration::from_secs(90);
/// How long requests and solvers may go on once the server is to stop.
const DRAIN: Duration = Duration::from_secs(20);

/// Why a text cannot name the API group of a webhook.
#[derive(Debug, Error, PartialEq, Eq)]
#[error("{0:?} is no API group, such as `acme.example.com`")]
pub struct GroupNameError(String);

/// The API group of a webhook, the `groupName` of its issuers: a DNS subdomain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupName(String);

impl GroupName {
    /// The name itself.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for GroupName {
    type Err = GroupNameError;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        let label = |label: &str| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        };
        (name.len() <= 253 && name.split('.').all(label))
            .then(|| Self(name.to_owned()))
            .ok_or_else(|| GroupNameError(name.to_owned()))
    }
}

/// Why a solver cannot be added.
#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum RegisterError {
    /// The name cannot be part of a path.
    #[error("{0:?} cannot name a solver")]
    Name(String),
    /// Another solver has it.
    #[error("there are two solvers {0:?}")]
    Twice(String),
}

/// Why the server does not run.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ServeError {
    /// It cannot speak TLS.
    #[error(transparent)]
    Tls(#[from] TlsError),
    /// The metrics cannot be set up.
    #[error("cannot set up the metrics")]
    Metrics(#[source] BoxError),
    /// It cannot listen, or not be told to stop.
    #[error("cannot serve")]
    Io(#[from] io::Error),
}

/// What all requests share.
pub(crate) struct Shared {
    pub(crate) group: GroupName,
    pub(crate) client: Client,
    pub(crate) solvers: BTreeMap<String, Arc<dyn Erased>>,
    pub(crate) reviews: Reviews,
    pub(crate) metrics: Metrics,
    pub(crate) in_flight: InFlight,
    /// The connections and solver calls that run.
    pub(crate) tasks: TaskTracker,
}

/// The server of a webhook with its solvers.
#[must_use]
pub struct Webhook {
    group: GroupName,
    client: Client,
    solvers: BTreeMap<String, Arc<dyn Erased>>,
    reload: Duration,
}

impl Webhook {
    /// A webhook of the API group `group`. `client` reads the settings of authentication and
    /// reviews the access of callers.
    pub fn new(group: GroupName, client: Client) -> Self {
        Self {
            group,
            client,
            solvers: BTreeMap::new(),
            reload: RELOAD,
        }
    }

    /// Adds a solver.
    ///
    /// # Errors
    ///
    /// Fails if its name cannot be used or is taken.
    pub fn solver(mut self, solver: impl Solver) -> Result<Self, RegisterError> {
        let name = solver.name().to_owned();
        let usable = !name.is_empty()
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'));
        if !usable {
            return Err(RegisterError::Name(name));
        }
        if self.solvers.contains_key(&name) {
            return Err(RegisterError::Twice(name));
        }
        self.solvers.insert(name, Arc::new(solver));
        Ok(self)
    }

    /// How often it is looked whether the files of the serving certificate have changed, every 30
    /// seconds by default. The CA of the front proxy is watched and does not wait for this.
    pub fn reload_every(mut self, interval: Duration) -> Self {
        self.reload = interval;
        self
    }

    /// Serves until the process gets `SIGTERM` or `SIGINT`.
    ///
    /// # Errors
    ///
    /// Fails if the server cannot start.
    pub async fn run(self, serving: Serving) -> Result<(), ServeError> {
        let mut terminate = signal(SignalKind::terminate())?;
        let mut interrupt = signal(SignalKind::interrupt())?;
        let listener = TcpListener::bind(serving.address).await?;
        let stop = async move {
            tokio::select! {
                _ = terminate.recv() => {}
                _ = interrupt.recv() => {}
            }
        };
        self.serve(listener, serving, stop).await
    }

    /// Serves on `listener` until `stop` completes. The address of `serving` is not used.
    ///
    /// # Errors
    ///
    /// Fails if the certificates or the settings of authentication cannot be read at the start.
    /// Later failures to read them are logged, and the last ones stay.
    pub async fn serve(
        self,
        listener: TcpListener,
        serving: Serving,
        stop: impl Future<Output = ()>,
    ) -> Result<(), ServeError> {
        if !serving.ignored.is_empty() {
            warn!(flags = ?serving.ignored, "these arguments do nothing here");
        }
        let (http2, streams) = (serving.http2, serving.http2_max_streams);
        let shared = Arc::new(Shared {
            metrics: Metrics::new().map_err(|error| ServeError::Metrics(error.into()))?,
            reviews: Reviews::new(serving.allow_cache_ttl, serving.deny_cache_ttl),
            group: self.group,
            client: self.client,
            in_flight: InFlight::default(),
            solvers: self.solvers,
            tasks: TaskTracker::new(),
        });
        if serving.self_signed {
            self_signed::ensure(&serving).await?;
        }
        let source = Source::load(&serving, &shared.client).await?;
        let (settings, current) = watch::channel(source.settings(&serving)?);
        let reloading = reload(
            serving,
            shared.client.clone(),
            source,
            settings,
            self.reload,
        );
        let closing = CancellationToken::new();
        info!(group = shared.group.as_str(), "serving");

        let accepting = async {
            loop {
                match listener.accept().await {
                    Ok((stream, _)) => {
                        let connection = Connection {
                            shared: Arc::clone(&shared),
                            current: current.clone(),
                            closing: closing.clone(),
                            http2,
                            streams,
                        };
                        shared.tasks.spawn(connection.serve(stream));
                    }
                    // Such as too many open files, which may pass.
                    Err(error) => {
                        warn!(%error, "cannot accept a connection");
                        time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        };
        tokio::select! {
            () = stop => {}
            () = accepting => {}
            () = reloading => {}
        }

        info!("stopping");
        drop(listener);
        closing.cancel();
        shared.tasks.close();
        let drained = shared.tasks.wait();
        if time::timeout(DRAIN, drained).await.is_err() {
            warn!("leaving what still runs");
        }
        Ok(())
    }
}

/// Keeps `settings` up to date: the files are read every so often, the `ConfigMap` is watched.
async fn reload(
    serving: Serving,
    client: Client,
    mut applied: Source,
    settings: watch::Sender<Arc<Settings>>,
    every: Duration,
) {
    let mut ticks = time::interval(every);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let config_maps: Api<ConfigMap> = Api::namespaced(client, tls::NAMESPACE);
    let only = watcher::Config::default().fields(&format!("metadata.name={}", tls::NAME));
    let mut changes = pin!(watcher(config_maps, only).default_backoff());
    let mut latest = applied.clone();
    loop {
        tokio::select! {
            _ = ticks.tick() => {
                if let Err(error) = latest.reread(&serving).await {
                    warn!(?error, "cannot read the certificate, keeping the last one");
                }
            }
            Some(change) = changes.next() => match change {
                Ok(watcher::Event::Apply(found) | watcher::Event::InitApply(found)) => {
                    latest.take(found);
                }
                // A deleted one leaves the last settings in place.
                Ok(_) => {}
                Err(error) => warn!(%error, "cannot watch the front proxy, trying again"),
            },
        }
        if latest == applied {
            continue;
        }
        match latest.settings(&serving) {
            Ok(built) => {
                applied = latest.clone();
                settings.send_replace(built);
                info!("took over changed certificates");
            }
            Err(error) => warn!(
                ?error,
                "cannot use the changed certificates, keeping the last ones"
            ),
        }
    }
}

/// What a connection is served with.
struct Connection {
    shared: Arc<Shared>,
    /// The settings, of which the connection begins with the ones of now.
    current: watch::Receiver<Arc<Settings>>,
    /// Cancelled once the server stops.
    closing: CancellationToken,
    http2: bool,
    streams: u32,
}

impl Connection {
    async fn serve(self, stream: TcpStream) {
        let Self {
            shared,
            mut current,
            closing,
            http2,
            streams,
        } = self;
        let settings = Arc::clone(&current.borrow_and_update());
        let acceptor = TlsAcceptor::from(Arc::clone(&settings.tls));
        let stream = match time::timeout(HANDSHAKE, acceptor.accept(stream)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => {
                shared.metrics.handshake_failed();
                return debug!(%error, "no TLS connection");
            }
            Err(_) => {
                shared.metrics.handshake_failed();
                return debug!("the TLS handshake took too long");
            }
        };
        let peer = stream
            .get_ref()
            .1
            .peer_certificates()
            .and_then(<[_]>::first)
            .map(|certificate| certificate.clone().into_owned());
        let (running, watched) = watch::channel(0);
        let trusted = Arc::clone(&settings);
        let service = service_fn(move |request| {
            let (shared, settings, peer) =
                (Arc::clone(&shared), Arc::clone(&settings), peer.clone());
            let running = Running::new(running.clone());
            async move {
                let _running = running;
                let response = api::handle(&shared, &settings, peer.as_ref(), request).await;
                Ok::<_, Infallible>(response)
            }
        });
        let mut server = Builder::new(TokioExecutor::new());
        server
            .http1()
            .timer(TokioTimer::new())
            .header_read_timeout(limits::HEADER_PATIENCE)
            .max_headers(limits::HEADERS)
            .max_buf_size(limits::HEADER_BYTES as usize);
        server
            .http2()
            .timer(TokioTimer::new())
            .max_concurrent_streams(streams)
            .max_header_list_size(limits::HEADER_BYTES);
        if !http2 {
            server = server.http1_only();
        }
        let served = server.serve_connection(TokioIo::new(stream), service);
        let mut served = pin!(served.into_owned());
        let ended = tokio::select! {
            ended = served.as_mut() => ended,
            () = closing.cancelled() => {
                served.as_mut().graceful_shutdown();
                served.await
            }
            // The certificate was verified as the front proxy was trusted then. As the Go library,
            // do not go on with that once it has changed: the client has to show it again.
            () = async {
                drop(current.wait_for(|new| !new.same_front_proxy(&trusted)).await);
            } => {
                served.as_mut().graceful_shutdown();
                match time::timeout(CLOSING, served).await {
                    Ok(ended) => ended,
                    Err(_) => return debug!("the connection does not close"),
                }
            }
            () = limits::idle(watched, limits::IDLE) => {
                served.as_mut().graceful_shutdown();
                match time::timeout(CLOSING, served).await {
                    Ok(ended) => ended,
                    Err(_) => return debug!("the idle connection does not close"),
                }
            }
        };
        if let Err(error) = ended {
            debug!(%error, "the connection failed");
        }
    }
}

/// A request that a connection runs, counted until dropped.
struct Running(watch::Sender<usize>);

impl Running {
    fn new(count: watch::Sender<usize>) -> Self {
        count.send_modify(|count| *count += 1);
        Self(count)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.0.send_modify(|count| *count -= 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_group_names() {
        for name in ["acme.example.com", "a", "a-1.b"] {
            assert!(name.parse::<GroupName>().is_ok(), "{name}");
        }
        for name in ["", "a..b", "-a", "a-", "A", "a/b", "a_b"] {
            assert!(name.parse::<GroupName>().is_err(), "{name}");
        }
    }
}
