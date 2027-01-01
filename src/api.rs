// cert-manager-webhook, a library for cert-manager DNS01 webhook solvers
// Copyright (c) 2026-2027, Alexander Ellwein
// SPDX-License-Identifier: Apache-2.0

//! The HTTP API: discovery, the challenges, health and metrics.

use std::{sync::Arc, time::Duration};

use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Body, Bytes},
    header,
};
use k8s_openapi::{
    api::{
        authentication::v1::{TokenReview, TokenReviewSpec},
        authorization::v1::{
            NonResourceAttributes, ResourceAttributes, SubjectAccessReview, SubjectAccessReviewSpec,
        },
    },
    apimachinery::pkg::apis::meta::v1::{
        APIGroup, APIGroupList, APIResource, APIResourceList, GroupVersionForDiscovery, Status,
    },
};
use kube::{Api, api::PostParams};
use rustls::pki_types::CertificateDer;
use serde::Serialize;
use serde_json::{Value, json};
use tokio::time::{self, Instant};
use tracing::{error, info, warn};

use crate::{
    auth::{self, User},
    challenge::{self, PAYLOAD_GROUP, PAYLOAD_KIND, VERSION},
    metrics::{Delegated, Target},
    review::Decision,
    server::Shared,
    solver::Erased,
    tls::Settings,
};

/// The largest request, as of the Kubernetes API server.
const LARGEST_BODY: usize = 3 * 1024 * 1024;
/// How long the caller is let wait, as of the Kubernetes API server.
const PATIENCE: Duration = Duration::from_secs(60);
/// Where discovery starts.
const ROOT: &str = "/apis";
/// The API group and the kind of aggregated discovery.
const DISCOVERY_GROUP: &str = "apidiscovery.k8s.io";
const DISCOVERY_KIND: &str = "APIGroupDiscoveryList";
/// Where the API server looks for the schemas of the group.
const OPENAPI: &str = "/openapi/v2";
/// Where the metrics are.
const METRICS: &str = "/metrics";
/// The group that may do everything.
const MASTERS: &str = "system:masters";

/// An answer that is not the wanted one.
struct Refusal {
    code: StatusCode,
    message: String,
}

impl Refusal {
    fn new(code: StatusCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// What a path stands for.
enum Route<'a> {
    /// All groups, in the version of aggregated discovery that was asked for, if any.
    Root(Option<Aggregated>),
    Group,
    Resources,
    OpenApi,
    Metrics,
    Solver(&'a str, Arc<dyn Erased>),
}

/// The versions of aggregated discovery. They differ in nothing that is written here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Aggregated {
    V2,
    V2Beta1,
}

impl Aggregated {
    /// What the `Accept` headers ask for. As for the Go library, the first type counts that can be
    /// answered, which is plain JSON as well.
    fn wanted(headers: &header::HeaderMap) -> Option<Self> {
        headers
            .get_all(header::ACCEPT)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(','))
            .find_map(Self::of_media_type)
            .flatten()
    }

    /// The version that a media type names, `Some(None)` for plain JSON, and `None` for a type that
    /// cannot be answered.
    fn of_media_type(media_type: &str) -> Option<Option<Self>> {
        let mut parts = media_type.split(';').map(str::trim);
        if !matches!(parts.next()?, "application/json" | "application/*" | "*/*") {
            return None;
        }
        let (mut group, mut version, mut kind) = (None, None, None);
        for (name, value) in parts.filter_map(|part| part.split_once('=')) {
            match name {
                "g" => group = Some(value),
                "v" => version = Some(value),
                "as" => kind = Some(value),
                _ => {}
            }
        }
        match (group, version, kind) {
            (None, None, None) => Some(None),
            (Some(DISCOVERY_GROUP), Some("v2"), Some(DISCOVERY_KIND)) => Some(Some(Self::V2)),
            (Some(DISCOVERY_GROUP), Some("v2beta1"), Some(DISCOVERY_KIND)) => {
                Some(Some(Self::V2Beta1))
            }
            _ => None,
        }
    }

    fn version(self) -> &'static str {
        match self {
            Self::V2 => "v2",
            Self::V2Beta1 => "v2beta1",
        }
    }

    /// The API server tells by the content type whether it got what it asked for.
    fn content_type(self) -> header::HeaderValue {
        header::HeaderValue::from_static(match self {
            Self::V2 => "application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList",
            Self::V2Beta1 => {
                "application/json;g=apidiscovery.k8s.io;v=v2beta1;as=APIGroupDiscoveryList"
            }
        })
    }
}

fn json(code: StatusCode, body: &impl Serialize) -> Response<Full<Bytes>> {
    // The types written here always serialize.
    let body = serde_json::to_vec(body).unwrap_or_default();
    let mut response = Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() = code;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    response
}

/// Answers a request of a connection that showed `peer`, if any.
pub(crate) async fn handle<B>(
    shared: &Shared,
    settings: &Settings,
    peer: Option<&CertificateDer<'_>>,
    request: Request<B>,
) -> Response<Full<Bytes>>
where
    B: Body,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let started = Instant::now();
    let path = request.uri().path();
    if request.method() == Method::GET && matches!(path, "/healthz" | "/livez" | "/readyz") {
        let response = Response::new(Full::new(Bytes::from_static(b"ok")));
        shared.metrics.answered(
            Target::Health(path),
            response.status().as_u16(),
            size(&response),
            started.elapsed(),
        );
        return response;
    }
    let _running = shared.metrics.inflight(request.method() == Method::POST);
    answer(shared, settings, peer, request)
        .await
        .unwrap_or_else(refuse)
}

fn refuse(Refusal { code, message }: Refusal) -> Response<Full<Bytes>> {
    let status = Status {
        status: Some("Failure".to_owned()),
        code: Some(code.as_u16().into()),
        message: Some(message),
        ..Status::default()
    };
    json(code, &status)
}

fn size(response: &Response<Full<Bytes>>) -> u64 {
    response.body().size_hint().exact().unwrap_or_default()
}

fn route<'a>(
    shared: &Shared,
    headers: &header::HeaderMap,
    path: &'a str,
) -> Result<Route<'a>, Refusal> {
    let not_found = || Refusal::new(StatusCode::NOT_FOUND, "there is nothing here");
    if path == METRICS {
        return Ok(Route::Metrics);
    }
    if path == OPENAPI {
        return Ok(Route::OpenApi);
    }
    if path == ROOT {
        return Ok(Route::Root(Aggregated::wanted(headers)));
    }
    let rest = path
        .strip_prefix("/apis/")
        .and_then(|path| path.strip_prefix(shared.group.as_str()))
        .ok_or_else(not_found)?;
    let mut parts = rest.split('/');
    let start = parts.next();
    match (start, parts.next(), parts.next(), parts.next()) {
        (Some(""), None, ..) => Ok(Route::Group),
        (Some(""), Some(VERSION), None, _) => Ok(Route::Resources),
        (Some(""), Some(VERSION), Some(name), None) => shared
            .solvers
            .get(name)
            .map(|solver| Route::Solver(name, Arc::clone(solver)))
            .ok_or_else(not_found),
        _ => Err(not_found()),
    }
}

async fn answer<B>(
    shared: &Shared,
    settings: &Settings,
    peer: Option<&CertificateDer<'_>>,
    request: Request<B>,
) -> Result<Response<Full<Bytes>>, Refusal>
where
    B: Body,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let started = Instant::now();
    // Before anything else, so that strangers learn nothing about what there is.
    let user = authenticate(shared, settings, peer, &request).await;
    shared.metrics.authenticated(
        match &user {
            Ok(user) => Ok(user.as_ref().map(|user| user.name.as_str())),
            Err(_) => Err(()),
        },
        started.elapsed(),
    );
    let user = user?
        .ok_or_else(|| Refusal::new(StatusCode::UNAUTHORIZED, "Unauthorized"))?
        .with_authenticated_group();
    let path = request.uri().path().to_owned();
    let route = route(shared, request.headers(), &path)?;
    let expected = match route {
        Route::Solver(..) => Method::POST,
        Route::Root(_) | Route::Group | Route::Resources | Route::OpenApi | Route::Metrics => {
            Method::GET
        }
    };
    if request.method() != expected {
        return Err(Refusal::new(
            StatusCode::METHOD_NOT_ALLOWED,
            "the method is not allowed here",
        ));
    }
    let mutating = expected == Method::POST;
    let place = shared.in_flight.take(mutating);
    // Those who may do everything are answered however busy it is.
    if place.is_none() && !user.groups.iter().any(|group| group == MASTERS) {
        return Ok(too_busy(shared, &route));
    }
    authorize(shared, user, &path, &route).await?;
    match route {
        Route::Root(None) => Ok(json(StatusCode::OK, &groups(shared))),
        Route::Root(Some(version)) => {
            let mut response = json(StatusCode::OK, &aggregated(shared, version));
            response
                .headers_mut()
                .insert(header::CONTENT_TYPE, version.content_type());
            Ok(response)
        }
        Route::Group => Ok(json(StatusCode::OK, &group(shared))),
        Route::Resources => Ok(json(StatusCode::OK, &resources(shared))),
        Route::OpenApi => Ok(json(StatusCode::OK, &openapi())),
        Route::Metrics => metrics(shared),
        Route::Solver(name, solver) => {
            let started = Instant::now();
            let response = solve(shared, name, solver, request.into_body())
                .await
                .unwrap_or_else(refuse);
            let target = Target::Solver {
                group: shared.group.as_str(),
                solver: name,
            };
            shared.metrics.answered(
                target,
                response.status().as_u16(),
                size(&response),
                started.elapsed(),
            );
            Ok(response)
        }
    }
}

/// Tells the caller to come back, as the Go library does.
fn too_busy(shared: &Shared, route: &Route<'_>) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from_static(
        b"Too many requests, please try again later.\n",
    )));
    *response.status_mut() = StatusCode::TOO_MANY_REQUESTS;
    let headers = response.headers_mut();
    headers.insert(header::RETRY_AFTER, header::HeaderValue::from_static("1"));
    headers.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    if let Route::Solver(name, _) = route {
        let target = Target::Solver {
            group: shared.group.as_str(),
            solver: name,
        };
        shared.metrics.answered(
            target,
            response.status().as_u16(),
            size(&response),
            Duration::ZERO,
        );
    }
    response
}

/// Who sent the request: the user that the front proxy names, or for the metrics, which the API
/// server does not forward, the one of a bearer token.
async fn authenticate<B>(
    shared: &Shared,
    settings: &Settings,
    peer: Option<&CertificateDer<'_>>,
    request: &Request<B>,
) -> Result<Option<User>, Refusal> {
    let proxied = peer.and_then(|peer| {
        let user = settings.front_proxy.user(peer, request.headers())?;
        Some((peer, user))
    });
    if let Some((peer, user)) = proxied {
        if let Some(seconds) = auth::lifetime_left(peer) {
            shared.metrics.certificate_expires_in(seconds);
        }
        return Ok(Some(user));
    }
    if request.uri().path() != METRICS {
        return Ok(None);
    }
    let token = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(' '))
        .filter(|(scheme, token)| scheme.eq_ignore_ascii_case("bearer") && !token.is_empty())
        .map(|(_, token)| token.to_owned());
    match token {
        Some(token) => review_token(shared, token).await,
        None => Ok(None),
    }
}

/// Asks the API server whose `token` this is.
async fn review_token(shared: &Shared, token: String) -> Result<Option<User>, Refusal> {
    let review = TokenReview {
        spec: TokenReviewSpec {
            token,
            ..TokenReviewSpec::default()
        },
        ..TokenReview::default()
    };
    let reviews: Api<TokenReview> = Api::all(shared.client.clone());
    let started = Instant::now();
    let review = reviews.create(&PostParams::default(), &review).await;
    shared.metrics.reviewed(
        Delegated::Authentication,
        status_of(&review),
        started.elapsed(),
    );
    let review = review.map_err(|error| {
        warn!(%error, "cannot review the token");
        Refusal::new(StatusCode::INTERNAL_SERVER_ERROR, "cannot review the token")
    })?;
    let user = review
        .status
        .filter(|status| status.authenticated == Some(true))
        .and_then(|status| status.user);
    Ok(user.and_then(|user| {
        Some(User {
            name: user.username.filter(|name| !name.is_empty())?,
            uid: user.uid,
            groups: user.groups.unwrap_or_default(),
            extra: user.extra.unwrap_or_default(),
        })
    }))
}

/// The HTTP status of a review, where the API server answered.
fn status_of<T>(review: &Result<T, kube::Error>) -> Option<u16> {
    match review {
        Ok(_) => Some(StatusCode::CREATED.as_u16()),
        Err(kube::Error::Api(status)) => Some(status.code),
        Err(_) => None,
    }
}

fn metrics(shared: &Shared) -> Result<Response<Full<Bytes>>, Refusal> {
    let text = shared.metrics.text().map_err(|error| {
        error!(%error, "cannot write the metrics");
        Refusal::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "cannot write the metrics",
        )
    })?;
    let mut response = Response::new(Full::new(Bytes::from(text)));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    Ok(response)
}

/// Asks the API server whether `user` may do this, unless it said so a moment ago.
async fn authorize(
    shared: &Shared,
    user: User,
    path: &str,
    route: &Route<'_>,
) -> Result<(), Refusal> {
    let started = Instant::now();
    if user.groups.iter().any(|group| group == MASTERS) {
        shared
            .metrics
            .authorized(Some(Decision::Allowed), started.elapsed());
        return Ok(());
    }
    let mut spec = SubjectAccessReviewSpec {
        user: Some(user.name),
        uid: user.uid,
        groups: Some(user.groups),
        extra: Some(user.extra),
        ..SubjectAccessReviewSpec::default()
    };
    match route {
        Route::Solver(name, _) => {
            spec.resource_attributes = Some(ResourceAttributes {
                group: Some(shared.group.as_str().to_owned()),
                version: Some(VERSION.to_owned()),
                resource: Some((*name).to_owned()),
                verb: Some("create".to_owned()),
                ..ResourceAttributes::default()
            });
        }
        Route::Root(_) | Route::Group | Route::Resources | Route::OpenApi | Route::Metrics => {
            spec.non_resource_attributes = Some(NonResourceAttributes {
                path: Some(path.to_owned()),
                verb: Some("get".to_owned()),
            });
        }
    }
    // All that the answer depends on. The maps are ordered, so equal questions read the same.
    let question = serde_json::to_string(&spec).map_err(|error| {
        error!(%error, "cannot write the question of an access review");
        Refusal::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "cannot review the access",
        )
    })?;
    let decision = match shared.reviews.recall(&question) {
        Some(decision) => Ok(decision),
        None => review(shared, spec)
            .await
            .inspect(|&decision| shared.reviews.remember(question, decision)),
    };
    shared
        .metrics
        .authorized(decision.as_ref().ok().copied(), started.elapsed());
    match decision? {
        Decision::Allowed => Ok(()),
        Decision::Denied | Decision::NoOpinion => {
            Err(Refusal::new(StatusCode::FORBIDDEN, "Forbidden"))
        }
    }
}

/// What the API server says to what `spec` asks. A review that fails is no answer.
async fn review(shared: &Shared, spec: SubjectAccessReviewSpec) -> Result<Decision, Refusal> {
    let review = SubjectAccessReview {
        spec,
        ..SubjectAccessReview::default()
    };
    let reviews: Api<SubjectAccessReview> = Api::all(shared.client.clone());
    let started = Instant::now();
    let review = reviews.create(&PostParams::default(), &review).await;
    shared.metrics.reviewed(
        Delegated::Authorization,
        status_of(&review),
        started.elapsed(),
    );
    let review = review.map_err(|error| {
        warn!(%error, "cannot review the access");
        Refusal::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "cannot review the access",
        )
    })?;
    Ok(match review.status {
        Some(status) if status.denied == Some(true) => Decision::Denied,
        Some(status) if status.allowed => Decision::Allowed,
        _ => Decision::NoOpinion,
    })
}

/// A document that describes nothing. Without one the API server reports an error for the group
/// and asks again and again. It needs `paths`, even empty.
fn openapi() -> Value {
    json!({
        "swagger": "2.0",
        "info": { "title": "cert-manager-webhook", "version": env!("CARGO_PKG_VERSION") },
        "paths": {},
    })
}

fn groups(shared: &Shared) -> APIGroupList {
    APIGroupList {
        groups: vec![group(shared)],
    }
}

/// Everything at once. The API server asks for this first, and for the resources of the version if
/// there is no such answer. Without either it takes the group for stale, and then no namespace of
/// the cluster can be deleted.
fn aggregated(shared: &Shared, version: Aggregated) -> Value {
    let resources: Vec<_> = shared
        .solvers
        .keys()
        .map(|name| {
            json!({
                "resource": name,
                "responseKind": {
                    "group": PAYLOAD_GROUP,
                    "version": VERSION,
                    "kind": PAYLOAD_KIND,
                },
                "scope": "Cluster",
                "singularResource": PAYLOAD_KIND,
                "verbs": ["create"],
            })
        })
        .collect();
    json!({
        "kind": DISCOVERY_KIND,
        "apiVersion": format!("{DISCOVERY_GROUP}/{}", version.version()),
        "metadata": {},
        "items": [{
            "metadata": { "name": shared.group.as_str() },
            "versions": [{
                "version": VERSION,
                "resources": resources,
                "freshness": "Current",
            }],
        }],
    })
}

fn group(shared: &Shared) -> APIGroup {
    let version = GroupVersionForDiscovery {
        group_version: format!("{}/{VERSION}", shared.group.as_str()),
        version: VERSION.to_owned(),
    };
    APIGroup {
        name: shared.group.as_str().to_owned(),
        preferred_version: Some(version.clone()),
        versions: vec![version],
        server_address_by_client_cidrs: None,
    }
}

fn resources(shared: &Shared) -> APIResourceList {
    let resources = shared
        .solvers
        .keys()
        .map(|name| APIResource {
            name: name.clone(),
            singular_name: PAYLOAD_KIND.to_owned(),
            namespaced: false,
            group: Some(PAYLOAD_GROUP.to_owned()),
            version: Some(VERSION.to_owned()),
            kind: PAYLOAD_KIND.to_owned(),
            verbs: vec!["create".to_owned()],
            ..APIResource::default()
        })
        .collect();
    APIResourceList {
        group_version: format!("{}/{VERSION}", shared.group.as_str()),
        resources,
    }
}

async fn solve<B>(
    shared: &Shared,
    name: &str,
    solver: Arc<dyn Erased>,
    body: B,
) -> Result<Response<Full<Bytes>>, Refusal>
where
    B: Body,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let body = time::timeout(
        PATIENCE,
        Box::pin(Limited::new(body, LARGEST_BODY).collect()),
    )
    .await
    .map_err(|_| Refusal::new(StatusCode::REQUEST_TIMEOUT, "the request took too long"))?
    .map_err(|error| Refusal::new(StatusCode::BAD_REQUEST, error.to_string()))?
    .to_bytes();
    shared
        .metrics
        .received(shared.group.as_str(), name, body.len());
    let challenge::Request { request } = serde_json::from_slice(&body)
        .map_err(|error| Refusal::new(StatusCode::BAD_REQUEST, format!("no challenge: {error}")))?;
    let (uid, action, fqdn) = (
        request.uid.clone(),
        request.action,
        request.resolved_fqdn.clone(),
    );
    // A task of its own: a caller that hangs up must not stop a solver halfway.
    let call = shared.tasks.spawn(solver.call(request));
    let done = match time::timeout(PATIENCE, call).await {
        Ok(Ok(done)) => done,
        Ok(Err(panicked)) => {
            error!(solver = name, %uid, %panicked, "the solver panicked");
            return Err(Refusal::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the solver panicked",
            ));
        }
        Err(_) => {
            return Err(Refusal::new(
                StatusCode::GATEWAY_TIMEOUT,
                "the solver takes too long, and goes on",
            ));
        }
    };
    match &done {
        Ok(()) => info!(solver = name, %uid, ?action, %fqdn, "done"),
        Err(why) => warn!(solver = name, %uid, ?action, %fqdn, why, "failed"),
    }
    Ok(json(
        StatusCode::CREATED,
        &challenge::Response::new(uid, done),
    ))
}
