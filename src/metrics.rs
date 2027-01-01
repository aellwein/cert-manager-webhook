// cert-manager-webhook, a library for cert-manager DNS01 webhook solvers
// Copyright (c) 2026-2027, Alexander Ellwein
// SPDX-License-Identifier: Apache-2.0

//! What `/metrics` tells. The names, labels and buckets are those of the Go webhooks, which have them
//! from the Kubernetes API server library. Only what exists in this server is here.

use std::time::Duration;

#[cfg(target_os = "linux")]
use prometheus::process_collector::ProcessCollector;
use prometheus::{
    Error, Histogram, HistogramOpts, HistogramVec, IntCounter, IntCounterVec, IntGauge,
    IntGaugeVec, Opts, Registry, TextEncoder, core::Collector,
};

use crate::{challenge::VERSION, review::Decision};

const REQUEST: [&str; 9] = [
    "code",
    "component",
    "dry_run",
    "group",
    "resource",
    "scope",
    "subresource",
    "verb",
    "version",
];
const LATENCY: [&str; 8] = [
    "component",
    "dry_run",
    "group",
    "resource",
    "scope",
    "subresource",
    "verb",
    "version",
];
const SIZE: [&str; 7] = [
    "component",
    "group",
    "resource",
    "scope",
    "subresource",
    "verb",
    "version",
];

const REQUEST_SECONDS: &[f64] = &[
    0.005, 0.025, 0.05, 0.1, 0.2, 0.4, 0.6, 0.8, 1.0, 1.25, 1.5, 2.0, 3.0, 4.0, 5.0, 6.0, 8.0,
    10.0, 15.0, 20.0, 30.0, 45.0, 60.0,
];
const SLI_SECONDS: &[f64] = &[
    0.05, 0.1, 0.2, 0.4, 0.6, 0.8, 1.0, 1.25, 1.5, 2.0, 3.0, 4.0, 5.0, 6.0, 8.0, 10.0, 15.0, 20.0,
    30.0, 45.0, 60.0,
];
const FILTER_SECONDS: &[f64] = &[
    0.0001, 0.0003, 0.001, 0.003, 0.01, 0.03, 0.1, 0.3, 1.0, 5.0, 10.0, 15.0, 30.0,
];
const AUTH_SECONDS: &[f64] = &[
    0.001, 0.002, 0.004, 0.008, 0.016, 0.032, 0.064, 0.128, 0.256, 0.512, 1.024, 2.048, 4.096,
    8.192, 16.384,
];
const DELEGATED_SECONDS: &[f64] = &[0.25, 0.5, 0.7, 1.0, 1.5, 3.0, 5.0, 10.0];
const RESPONSE_BYTES: &[f64] = &[1e3, 1e4, 1e5, 1e6, 1e7, 1e8, 1e9];
const LIFETIME_SECONDS: &[f64] = &[
    0.0,
    1_800.0,
    3_600.0,
    7_200.0,
    21_600.0,
    43_200.0,
    86_400.0,
    172_800.0,
    345_600.0,
    604_800.0,
    2_592_000.0,
    7_776_000.0,
    15_552_000.0,
    31_104_000.0,
];

/// The labels of a request.
#[derive(Clone, Copy)]
pub(crate) enum Target<'a> {
    /// A call of a solver of `group`.
    Solver { group: &'a str, solver: &'a str },
    /// One of the health paths.
    Health(&'a str),
}

/// Which review was asked of the API server.
#[derive(Clone, Copy)]
pub(crate) enum Delegated {
    /// A `TokenReview`.
    Authentication,
    /// A `SubjectAccessReview`.
    Authorization,
}

/// The metrics of one webhook.
pub(crate) struct Metrics {
    registry: Registry,
    requests: IntCounterVec,
    durations: HistogramVec,
    sli_durations: HistogramVec,
    response_sizes: HistogramVec,
    body_sizes: HistogramVec,
    inflight: IntGaugeVec,
    filters: HistogramVec,
    handshake_errors: IntCounter,
    certificate_lifetime: Histogram,
    users: IntCounterVec,
    authentications: IntCounterVec,
    authentication_seconds: HistogramVec,
    authorizations: IntCounterVec,
    authorization_seconds: HistogramVec,
    token_reviews: IntCounterVec,
    token_review_seconds: HistogramVec,
    access_reviews: IntCounterVec,
    access_review_seconds: HistogramVec,
}

/// Adds `collector` to what is told.
fn register<C: Collector + Clone + 'static>(registry: &Registry, collector: C) -> Result<C, Error> {
    registry.register(Box::new(collector.clone()))?;
    Ok(collector)
}

fn counters(
    registry: &Registry,
    name: &str,
    help: &str,
    labels: &[&str],
) -> Result<IntCounterVec, Error> {
    register(registry, IntCounterVec::new(Opts::new(name, help), labels)?)
}

fn histograms(
    registry: &Registry,
    name: &str,
    help: &str,
    buckets: &[f64],
    labels: &[&str],
) -> Result<HistogramVec, Error> {
    let options = HistogramOpts::new(name, help).buckets(buckets.to_vec());
    register(registry, HistogramVec::new(options, labels)?)
}

/// The names that are told as they are. All others are lumped together, so that no name of a
/// user gets out and there are only few series.
fn kind_of_user(name: &str) -> &str {
    match name {
        "admin"
        | "client"
        | "kube_proxy"
        | "kubelet"
        | "system:serviceaccount:kube-system:default" => name,
        _ if name.contains('@') => "email_id",
        _ => "other",
    }
}

impl Metrics {
    pub(crate) fn new() -> Result<Self, Error> {
        let registry = Registry::new();
        let r = &registry;
        // Sizes from 50 kB to 3.05 MB.
        let body_bytes: Vec<f64> = (0..31).map(|i| 50e3 + 1e5 * f64::from(i)).collect();
        // Of the process, as the Go webhooks have it. Only Linux tells it.
        #[cfg(target_os = "linux")]
        r.register(Box::new(ProcessCollector::for_self()))?;
        Ok(Self {
            requests: counters(
                r,
                "apiserver_request_total",
                "Requests by verb, resource and HTTP response code.",
                &REQUEST,
            )?,
            durations: histograms(
                r,
                "apiserver_request_duration_seconds",
                "Response latency in seconds.",
                REQUEST_SECONDS,
                &LATENCY,
            )?,
            sli_durations: histograms(
                r,
                "apiserver_request_sli_duration_seconds",
                "Response latency in seconds, for service level indicators.",
                SLI_SECONDS,
                &SIZE,
            )?,
            response_sizes: histograms(
                r,
                "apiserver_response_sizes",
                "Response size in bytes.",
                RESPONSE_BYTES,
                &SIZE,
            )?,
            body_sizes: histograms(
                r,
                "apiserver_request_body_size_bytes",
                "Request body size in bytes.",
                &body_bytes,
                &["group", "resource", "verb"],
            )?,
            inflight: register(
                r,
                IntGaugeVec::new(
                    Opts::new(
                        "apiserver_current_inflight_requests",
                        "Requests that are handled right now.",
                    ),
                    &["request_kind"],
                )?,
            )?,
            filters: histograms(
                r,
                "apiserver_request_filter_duration_seconds",
                "Latency of authentication and authorization in seconds.",
                FILTER_SECONDS,
                &["filter"],
            )?,
            handshake_errors: register(
                r,
                IntCounter::new(
                    "apiserver_tls_handshake_errors_total",
                    "Connections dropped because the TLS handshake failed.",
                )?,
            )?,
            certificate_lifetime: register(
                r,
                Histogram::with_opts(
                    HistogramOpts::new(
                        "apiserver_client_certificate_expiration_seconds",
                        "Remaining lifetime of the certificates that authenticated requests.",
                    )
                    .buckets(LIFETIME_SECONDS.to_vec()),
                )?,
            )?,
            users: counters(
                r,
                "authenticated_user_requests",
                "Authenticated requests by kind of user.",
                &["username"],
            )?,
            authentications: counters(
                r,
                "authentication_attempts",
                "Authentication attempts.",
                &["result"],
            )?,
            authentication_seconds: histograms(
                r,
                "authentication_duration_seconds",
                "Authentication duration in seconds.",
                AUTH_SECONDS,
                &["result"],
            )?,
            authorizations: counters(
                r,
                "authorization_attempts_total",
                "Authorization attempts.",
                &["result"],
            )?,
            authorization_seconds: histograms(
                r,
                "authorization_duration_seconds",
                "Authorization duration in seconds.",
                AUTH_SECONDS,
                &["result"],
            )?,
            token_reviews: counters(
                r,
                "apiserver_delegated_authn_request_total",
                "Token reviews by HTTP status code.",
                &["code"],
            )?,
            token_review_seconds: histograms(
                r,
                "apiserver_delegated_authn_request_duration_seconds",
                "Latency of token reviews in seconds.",
                DELEGATED_SECONDS,
                &["code"],
            )?,
            access_reviews: counters(
                r,
                "apiserver_delegated_authz_request_total",
                "Access reviews by HTTP status code.",
                &["code"],
            )?,
            access_review_seconds: histograms(
                r,
                "apiserver_delegated_authz_request_duration_seconds",
                "Latency of access reviews in seconds.",
                DELEGATED_SECONDS,
                &["code"],
            )?,
            registry,
        })
    }

    /// Everything, in the text format of Prometheus.
    pub(crate) fn text(&self) -> Result<String, Error> {
        TextEncoder::new().encode_to_string(&self.registry.gather())
    }

    /// Counts a request as running until the returned guard is dropped.
    pub(crate) fn inflight(&self, mutating: bool) -> Inflight {
        let kind = if mutating { "mutating" } else { "readOnly" };
        let gauge = self.inflight.with_label_values(&[kind]);
        gauge.inc();
        Inflight(gauge)
    }

    pub(crate) fn answered(&self, target: Target<'_>, code: u16, bytes: u64, took: Duration) {
        let (component, group, resource, scope, subresource, verb, version) = match target {
            Target::Solver { group, solver } => {
                ("apiserver", group, solver, "resource", "", "POST", VERSION)
            }
            Target::Health(path) => ("", "", "", "", path, "GET", ""),
        };
        let code = code.to_string();
        let seconds = took.as_secs_f64();
        let latency = [
            component,
            "",
            group,
            resource,
            scope,
            subresource,
            verb,
            version,
        ];
        let size = [
            component,
            group,
            resource,
            scope,
            subresource,
            verb,
            version,
        ];
        self.requests
            .with_label_values(&[
                code.as_str(),
                component,
                "",
                group,
                resource,
                scope,
                subresource,
                verb,
                version,
            ])
            .inc();
        self.durations.with_label_values(&latency).observe(seconds);
        self.sli_durations.with_label_values(&size).observe(seconds);
        // Sizes are far below where an `f64` gets inexact.
        self.response_sizes
            .with_label_values(&size)
            .observe(bytes as f64);
    }

    pub(crate) fn received(&self, group: &str, solver: &str, bytes: usize) {
        self.body_sizes
            .with_label_values(&[group, solver, "create"])
            .observe(bytes as f64);
    }

    pub(crate) fn handshake_failed(&self) {
        self.handshake_errors.inc();
    }

    pub(crate) fn certificate_expires_in(&self, seconds: f64) {
        self.certificate_lifetime.observe(seconds);
    }

    /// An authentication that found `user`, or nobody, or failed.
    pub(crate) fn authenticated(&self, result: Result<Option<&str>, ()>, took: Duration) {
        let label = match result {
            Ok(Some(user)) => {
                self.users.with_label_values(&[kind_of_user(user)]).inc();
                "success"
            }
            Ok(None) => "failure",
            Err(()) => "error",
        };
        let seconds = took.as_secs_f64();
        self.authentications.with_label_values(&[label]).inc();
        self.authentication_seconds
            .with_label_values(&[label])
            .observe(seconds);
        self.filters
            .with_label_values(&["authentication"])
            .observe(seconds);
    }

    /// An authorization with its decision, or one that failed.
    pub(crate) fn authorized(&self, decision: Option<Decision>, took: Duration) {
        let label = match decision {
            Some(Decision::Allowed) => "allowed",
            Some(Decision::Denied) => "denied",
            Some(Decision::NoOpinion) => "no-opinion",
            None => "error",
        };
        let seconds = took.as_secs_f64();
        self.authorizations.with_label_values(&[label]).inc();
        self.authorization_seconds
            .with_label_values(&[label])
            .observe(seconds);
        self.filters
            .with_label_values(&["authorization"])
            .observe(seconds);
    }

    /// A review that the API server answered with `code`, or did not answer.
    pub(crate) fn reviewed(&self, review: Delegated, code: Option<u16>, took: Duration) {
        let (requests, durations) = match review {
            Delegated::Authentication => (&self.token_reviews, &self.token_review_seconds),
            Delegated::Authorization => (&self.access_reviews, &self.access_review_seconds),
        };
        let code = code.map_or_else(|| "<error>".to_owned(), |code| code.to_string());
        requests.with_label_values(&[&code]).inc();
        durations
            .with_label_values(&[&code])
            .observe(took.as_secs_f64());
    }
}

/// A request that runs.
pub(crate) struct Inflight(IntGauge);

impl Drop for Inflight {
    fn drop(&mut self) {
        self.0.dec();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_names_of_users_to_itself() {
        assert_eq!(kind_of_user("kubelet"), "kubelet");
        assert_eq!(kind_of_user("jane@example.com"), "email_id");
        assert_eq!(kind_of_user("system:serviceaccount:a:b"), "other");
    }

    #[test]
    fn counts_what_runs() {
        let metrics = Metrics::new().unwrap();
        let running = |text: &str| {
            let line =
                format!("apiserver_current_inflight_requests{{request_kind=\"mutating\"}} {text}");
            metrics.text().unwrap().contains(&line)
        };

        let guard = metrics.inflight(true);
        assert!(running("1"));
        drop(guard);
        assert!(running("0"));
    }
}
