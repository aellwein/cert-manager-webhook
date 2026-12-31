// cert-manager-webhook, a library for cert-manager DNS01 webhook solvers
// Copyright (c) 2026, Alexander Ellwein
// SPDX-License-Identifier: Apache-2.0

//! The HTTP API: discovery, the challenges and health.

use std::{sync::Arc, time::Duration};

use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Body, Bytes},
    header,
};
use k8s_openapi::{
    api::authorization::v1::{
        NonResourceAttributes, ResourceAttributes, SubjectAccessReview, SubjectAccessReviewSpec,
    },
    apimachinery::pkg::apis::meta::v1::{
        APIGroup, APIResource, APIResourceList, GroupVersionForDiscovery, Status,
    },
};
use kube::{Api, api::PostParams};
use rustls::pki_types::CertificateDer;
use serde::Serialize;
use tokio::time;
use tracing::{error, info, warn};

use crate::{
    auth::User,
    challenge::{self, PAYLOAD_GROUP, PAYLOAD_KIND, VERSION},
    server::Shared,
    solver::Erased,
    tls::Settings,
};

/// The largest request, as of the Kubernetes API server.
const LARGEST_BODY: usize = 3 * 1024 * 1024;
/// How long the caller is let wait, as of the Kubernetes API server.
const PATIENCE: Duration = Duration::from_secs(60);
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
    Group,
    Resources,
    Solver(&'a str, Arc<dyn Erased>),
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
    if request.method() == Method::GET
        && matches!(request.uri().path(), "/healthz" | "/livez" | "/readyz")
    {
        return Response::new(Full::new(Bytes::from_static(b"ok")));
    }
    answer(shared, settings, peer, request)
        .await
        .unwrap_or_else(|Refusal { code, message }| {
            let status = Status {
                status: Some("Failure".to_owned()),
                code: Some(code.as_u16().into()),
                message: Some(message),
                ..Status::default()
            };
            json(code, &status)
        })
}

fn route<'a>(shared: &Shared, path: &'a str) -> Result<Route<'a>, Refusal> {
    let not_found = || Refusal::new(StatusCode::NOT_FOUND, "there is nothing here");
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
    // Before anything else, so that strangers learn nothing about what there is.
    let user = peer
        .and_then(|peer| settings.front_proxy.user(peer, request.headers()))
        .ok_or_else(|| Refusal::new(StatusCode::UNAUTHORIZED, "Unauthorized"))?;
    let path = request.uri().path().to_owned();
    let route = route(shared, &path)?;
    let expected = match route {
        Route::Solver(..) => Method::POST,
        Route::Group | Route::Resources => Method::GET,
    };
    if request.method() != expected {
        return Err(Refusal::new(
            StatusCode::METHOD_NOT_ALLOWED,
            "the method is not allowed here",
        ));
    }
    authorize(shared, user, &path, &route).await?;
    match route {
        Route::Group => Ok(json(StatusCode::OK, &group(shared))),
        Route::Resources => Ok(json(StatusCode::OK, &resources(shared))),
        Route::Solver(name, solver) => solve(shared, name, solver, request.into_body()).await,
    }
}

/// Asks the API server whether `user` may do this, unless it said so a moment ago.
async fn authorize(
    shared: &Shared,
    user: User,
    path: &str,
    route: &Route<'_>,
) -> Result<(), Refusal> {
    if user.groups.iter().any(|group| group == MASTERS) {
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
        Route::Group | Route::Resources => {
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
    let allowed = match shared.reviews.recall(&question) {
        Some(allowed) => allowed,
        None => {
            let allowed = review(shared, spec).await?;
            shared.reviews.remember(question, allowed);
            allowed
        }
    };
    allowed
        .then_some(())
        .ok_or_else(|| Refusal::new(StatusCode::FORBIDDEN, "Forbidden"))
}

/// Whether the API server allows what `spec` asks. A review that fails is no answer.
async fn review(shared: &Shared, spec: SubjectAccessReviewSpec) -> Result<bool, Refusal> {
    let review = SubjectAccessReview {
        spec,
        ..SubjectAccessReview::default()
    };
    let reviews: Api<SubjectAccessReview> = Api::all(shared.client.clone());
    let review = reviews
        .create(&PostParams::default(), &review)
        .await
        .map_err(|error| {
            warn!(%error, "cannot review the access");
            Refusal::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "cannot review the access",
            )
        })?;
    Ok(review
        .status
        .is_some_and(|status| status.allowed && status.denied != Some(true)))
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
