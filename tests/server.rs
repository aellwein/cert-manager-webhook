// cert-manager-webhook, a library for cert-manager DNS01 webhook solvers
// Copyright (c) 2026-2027, Alexander Ellwein
// SPDX-License-Identifier: Apache-2.0

//! Talks to the server over TLS as the API server does, with a fake Kubernetes API behind it.

use std::{
    fs,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use cert_manager_webhook::{Challenge, Serving, Solver, TlsVersion, Webhook, read_secret};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair,
};
use reqwest::{Certificate, Client, Identity, StatusCode, Version, tls};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::{
    net::TcpListener,
    sync::{Semaphore, oneshot},
    task::{JoinHandle, JoinSet},
    time,
};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{body_partial_json, method, path, query_param, query_param_is_missing},
};

const CONFIG_MAP: &str =
    "/api/v1/namespaces/kube-system/configmaps/extension-apiserver-authentication";
const REVIEWS: &str = "/apis/authorization.k8s.io/v1/subjectaccessreviews";
const GROUP: &str = "acme.example.com";

struct Test {
    /// Counts the calls that ran to their end.
    ended: Arc<AtomicUsize>,
    /// The calls with the key `held` wait for this.
    held: Arc<Semaphore>,
    holding: Arc<AtomicUsize>,
}

impl Solver for Test {
    type Error = String;

    fn name(&self) -> &str {
        "test"
    }

    async fn present(&self, challenge: &Challenge) -> Result<(), Self::Error> {
        if challenge.key == "held" {
            self.holding.fetch_add(1, Ordering::SeqCst);
            drop(self.held.acquire().await);
        }
        if challenge.key == "slow" {
            self.holding.fetch_add(1, Ordering::SeqCst);
            time::sleep(Duration::from_millis(300)).await;
        }
        self.ended.fetch_add(1, Ordering::SeqCst);
        match challenge.key.as_str() {
            "fail" => Err("no such zone".to_owned()),
            _ => Ok(()),
        }
    }

    async fn clean_up(&self, _: &Challenge) -> Result<(), Self::Error> {
        Ok(())
    }
}

type Ca = CertifiedIssuer<'static, KeyPair>;

fn ca(name: &str) -> Ca {
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, name);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap()
}

/// A certificate and its key in PEM.
fn issue(ca: &Ca, name: &str, usage: ExtendedKeyUsagePurpose) -> (String, String) {
    let mut params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    params.distinguished_name.push(DnType::CommonName, name);
    params.extended_key_usages = vec![usage];
    let key = KeyPair::generate().unwrap();
    let certificate = params.signed_by(&key, ca).unwrap();
    (certificate.pem(), key.serialize_pem())
}

struct Server {
    url: String,
    api: MockServer,
    serving_ca: Ca,
    proxy_ca: Ca,
    ended: Arc<AtomicUsize>,
    held: Arc<Semaphore>,
    holding: Arc<AtomicUsize>,
    stop: oneshot::Sender<()>,
    served: JoinHandle<()>,
    files: TempDir,
}

const CONFIG_MAPS: &str = "/api/v1/namespaces/kube-system/configmaps";

fn config_map(ca: &Ca) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(config_map_of(ca))
}

fn config_map_of(ca: &Ca) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": { "name": "extension-apiserver-authentication" },
        "data": {
            "requestheader-client-ca-file": ca.pem(),
            "requestheader-allowed-names": r#"["front-proxy-client"]"#,
            "requestheader-username-headers": r#"["X-Remote-User"]"#,
            "requestheader-group-headers": r#"["X-Remote-Group"]"#,
        },
    })
}

/// What a watch of the `ConfigMap` answers: its changes, after a moment, so that it is not asked
/// again at once.
fn watched(events: &[Value]) -> ResponseTemplate {
    let lines: String = events.iter().map(|event| format!("{event}\n")).collect();
    ResponseTemplate::new(200)
        .set_body_raw(lines, "application/json")
        .set_delay(Duration::from_millis(50))
}

async fn start() -> Server {
    start_with(|_| {}).await
}

async fn start_with(configure: impl FnOnce(&mut Serving)) -> Server {
    start_with_reload(Duration::from_millis(50), configure).await
}

async fn start_with_reload(reload: Duration, configure: impl FnOnce(&mut Serving)) -> Server {
    // For `reqwest`, which the tests use as the API server.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let (serving_ca, proxy_ca) = (ca("serving"), ca("front proxy"));
    let api = MockServer::start().await;
    Mock::given(path(CONFIG_MAP))
        .respond_with(config_map(&proxy_ca))
        .with_priority(5)
        .mount(&api)
        .await;
    Mock::given(path(CONFIG_MAPS))
        .and(query_param("watch", "true"))
        .respond_with(watched(&[]))
        .with_priority(5)
        .mount(&api)
        .await;
    let mut listed = config_map_of(&proxy_ca);
    listed["metadata"]["resourceVersion"] = json!("1");
    Mock::given(path(CONFIG_MAPS))
        .and(query_param_is_missing("watch"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "apiVersion": "v1",
            "kind": "ConfigMapList",
            "metadata": { "resourceVersion": "1" },
            "items": [listed],
        })))
        .mount(&api)
        .await;
    for (user, allowed) in [("cert-manager", true), ("stranger", false)] {
        Mock::given(method("POST"))
            .and(path(REVIEWS))
            .and(body_partial_json(json!({ "spec": { "user": user } })))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "apiVersion": "authorization.k8s.io/v1",
                "kind": "SubjectAccessReview",
                "metadata": {},
                "spec": {},
                "status": { "allowed": allowed },
            })))
            .mount(&api)
            .await;
    }

    let files = TempDir::new().unwrap();
    let (certificate, key) = issue(&serving_ca, "webhook", ExtendedKeyUsagePurpose::ServerAuth);
    let mut serving = Serving::new(
        "127.0.0.1:0".parse().unwrap(),
        files.path().join("tls.crt"),
        files.path().join("tls.key"),
    );
    configure(&mut serving);
    // Else the server makes its own.
    if !serving.self_signed {
        fs::write(&serving.certificate, certificate).unwrap();
        fs::write(&serving.key, key).unwrap();
    }

    let listener = TcpListener::bind(serving.address).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let client = kube::Client::try_from(kube::Config::new(api.uri().parse().unwrap())).unwrap();
    let ended = Arc::new(AtomicUsize::new(0));
    let held = Arc::new(Semaphore::new(0));
    let holding = Arc::new(AtomicUsize::new(0));
    let webhook = Webhook::new(GROUP.parse().unwrap(), client)
        .solver(Test {
            ended: Arc::clone(&ended),
            held: Arc::clone(&held),
            holding: Arc::clone(&holding),
        })
        .unwrap()
        .reload_every(reload);
    let (stop, stopped) = oneshot::channel();
    let served = tokio::spawn(async move {
        let stopped = async { drop(stopped.await) };
        webhook.serve(listener, serving, stopped).await.unwrap();
    });
    Server {
        url: format!("https://localhost:{port}"),
        api,
        serving_ca,
        proxy_ca,
        ended,
        held,
        holding,
        stop,
        served,
        files,
    }
}

impl Server {
    fn client(&self, identity: Option<(&Ca, &str)>) -> Client {
        let root = Certificate::from_pem(self.serving_ca.pem().as_bytes()).unwrap();
        let mut builder = Client::builder().tls_certs_only([root]);
        if let Some((ca, name)) = identity {
            let (certificate, key) = issue(ca, name, ExtendedKeyUsagePurpose::ClientAuth);
            let pem = format!("{certificate}{key}");
            builder = builder.identity(Identity::from_pem(pem.as_bytes()).unwrap());
        }
        builder.build().unwrap()
    }

    fn proxy(&self) -> Client {
        self.client(Some((&self.proxy_ca, "front-proxy-client")))
    }

    /// The status and body of a challenge sent for `user`.
    async fn challenge(&self, user: &str, action: &str, key: &str) -> (StatusCode, Value) {
        let body = json!({ "request": {
            "uid": "1", "action": action, "type": "dns-01", "dnsName": "example.com", "key": key,
            "resourceNamespace": "default", "allowAmbientCredentials": false,
        }});
        let answer = self
            .proxy()
            .post(format!("{}/apis/{GROUP}/v1alpha1/test", self.url))
            .header("X-Remote-User", user)
            .json(&body)
            .send()
            .await
            .unwrap();
        (answer.status(), answer.json().await.unwrap())
    }
}

#[tokio::test]
async fn solves_challenges() {
    let server = start().await;

    for (action, key, success) in [
        ("Present", "k", true),
        ("CleanUp", "k", true),
        ("Present", "fail", false),
    ] {
        let (status, body) = server.challenge("cert-manager", action, key).await;

        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(body["response"]["uid"], "1");
        assert_eq!(body["response"]["success"], success, "{body}");
    }
    let (_, body) = server.challenge("cert-manager", "Present", "fail").await;
    assert_eq!(body["response"]["status"]["message"], "no such zone");
}

#[tokio::test]
async fn tells_what_it_serves() {
    let server = start().await;
    let get = async |path: &str| {
        let answer = server
            .proxy()
            .get(format!("{}{path}", server.url))
            .header("X-Remote-User", "system:kube-aggregator")
            .header("X-Remote-Group", "system:masters")
            .send()
            .await
            .unwrap();
        (answer.status(), answer.text().await.unwrap())
    };

    let (status, body) = get(&format!("/apis/{GROUP}/v1alpha1")).await;
    assert_eq!(status, StatusCode::OK);
    let body: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(body["kind"], "APIResourceList");
    assert_eq!(body["resources"][0]["name"], "test");
    assert_eq!(body["resources"][0]["verbs"], json!(["create"]));

    let (status, body) = get(&format!("/apis/{GROUP}")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("\"APIGroup\""), "{body}");

    let (status, body) = get("/openapi/v2").await;
    assert_eq!(status, StatusCode::OK);
    let body: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(body["paths"], json!({}));

    for path in ["/openapi/v3", "/apis/other.example.com/v1alpha1", "/"] {
        assert_eq!(get(path).await.0, StatusCode::NOT_FOUND, "{path}");
    }
    let resource = format!("/apis/{GROUP}/v1alpha1/test");
    assert_eq!(get(&resource).await.0, StatusCode::METHOD_NOT_ALLOWED);
}

/// The API server asks for aggregated discovery first.
#[tokio::test]
async fn tells_all_it_serves_at_once() {
    let server = start().await;
    let get = async |user: &str, accept: &str| {
        let answer = server
            .proxy()
            .get(format!("{}/apis", server.url))
            .header("X-Remote-User", user)
            .header("Accept", accept)
            .send()
            .await
            .unwrap();
        let content_type = answer.headers()["Content-Type"].to_str().unwrap();
        let content_type = content_type.to_owned();
        let status = answer.status();
        (status, content_type, answer.json::<Value>().await.unwrap())
    };
    let aggregated = |version: &str| {
        format!("application/json;g=apidiscovery.k8s.io;v={version};as=APIGroupDiscoveryList")
    };

    for version in ["v2", "v2beta1"] {
        let wanted = aggregated(version);
        let (status, content_type, body) = get("cert-manager", &wanted).await;

        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(content_type, wanted);
        assert_eq!(
            body,
            json!({
                "kind": "APIGroupDiscoveryList",
                "apiVersion": format!("apidiscovery.k8s.io/{version}"),
                "metadata": {},
                "items": [{
                    "metadata": { "name": GROUP },
                    "versions": [{
                        "version": "v1alpha1",
                        "resources": [{
                            "resource": "test",
                            "responseKind": {
                                "group": "webhook.acme.cert-manager.io",
                                "version": "v1alpha1",
                                "kind": "ChallengePayload",
                            },
                            "scope": "Cluster",
                            "singularResource": "ChallengePayload",
                            "verbs": ["create"],
                        }],
                        "freshness": "Current",
                    }],
                }],
            })
        );
    }

    // The first type that can be answered counts.
    let (v2, v2beta1) = (aggregated("v2"), aggregated("v2beta1"));
    for (accept, wanted) in [
        (format!("{v2},{v2beta1},application/json"), v2.as_str()),
        (format!("{}, {v2beta1}", aggregated("v3")), v2beta1.as_str()),
        (format!("application/json, {v2}"), "application/json"),
        ("*/*".to_owned(), "application/json"),
        ("text/html".to_owned(), "application/json"),
    ] {
        let (status, content_type, body) = get("cert-manager", &accept).await;

        assert_eq!(status, StatusCode::OK, "{accept}");
        assert_eq!(content_type, wanted, "{accept}");
        if wanted == "application/json" {
            assert_eq!(body["kind"], "APIGroupList", "{accept}");
            assert_eq!(body["groups"][0]["name"], GROUP, "{accept}");
        }
    }

    assert_eq!(get("stranger", &v2).await.0, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn lets_in_only_the_front_proxy() {
    let server = start().await;
    let other = ca("other");
    let url = format!("{}/apis/{GROUP}/v1alpha1", server.url);
    let get = |client: Client| {
        let request = client.get(&url).header("X-Remote-User", "cert-manager");
        request.send()
    };

    for client in [
        server.client(None),
        server.client(Some((&server.proxy_ca, "another-name"))),
    ] {
        assert_eq!(
            get(client).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
    }
    // A certificate of another CA does not pass the handshake.
    let stranger = server.client(Some((&other, "front-proxy-client")));
    assert!(get(stranger).await.is_err());

    // Health needs no certificate.
    for path in ["healthz", "livez", "readyz"] {
        let answer = server
            .client(None)
            .get(format!("{}/{path}", server.url))
            .send()
            .await
            .unwrap();
        assert_eq!(answer.status(), StatusCode::OK, "{path}");
    }
}

#[tokio::test]
async fn asks_whether_the_user_may() {
    let server = start().await;

    let (status, body) = server.challenge("stranger", "Present", "k").await;

    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(server.ended.load(Ordering::SeqCst), 0);
    let requests = server.api.received_requests().await.unwrap();
    let review = requests.iter().find(|r| r.url.path() == REVIEWS).unwrap();
    let review: Value = review.body_json().unwrap();
    assert_eq!(
        review["spec"]["resourceAttributes"],
        json!({ "group": GROUP, "version": "v1alpha1", "resource": "test", "verb": "create" })
    );
}

/// How many access reviews the fake API server was asked for.
async fn reviews(server: &Server) -> usize {
    let requests = server.api.received_requests().await.unwrap();
    requests.iter().filter(|r| r.url.path() == REVIEWS).count()
}

#[tokio::test]
async fn remembers_what_a_review_said() {
    let server = start().await;

    for _ in 0..2 {
        let (status, _) = server.challenge("cert-manager", "Present", "k").await;
        assert_eq!(status, StatusCode::CREATED);
        let (status, _) = server.challenge("stranger", "Present", "k").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    // One for each user, and none of them was given the answer of the other.
    assert_eq!(reviews(&server).await, 2);
}

#[tokio::test]
async fn asks_again_if_nothing_is_remembered() {
    let server = start_with(|serving| {
        serving.allow_cache_ttl = Duration::ZERO;
        serving.deny_cache_ttl = Duration::ZERO;
    })
    .await;

    for user in ["cert-manager", "cert-manager", "stranger", "stranger"] {
        server.challenge(user, "Present", "k").await;
    }

    assert_eq!(reviews(&server).await, 4);
}

#[tokio::test]
async fn does_not_remember_a_review_that_failed() {
    let server = start().await;
    Mock::given(method("POST"))
        .and(path(REVIEWS))
        .respond_with(ResponseTemplate::new(500))
        .with_priority(1)
        .up_to_n_times(1)
        .mount(&server.api)
        .await;
    let (status, _) = server.challenge("cert-manager", "Present", "k").await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);

    let (status, body) = server.challenge("cert-manager", "Present", "k").await;

    assert_eq!(status, StatusCode::CREATED, "{body}");
}

const TOKEN_REVIEWS: &str = "/apis/authentication.k8s.io/v1/tokenreviews";

/// Lets the fake API server know the token of `user`. Every other token is nobody's.
async fn knows_the_token_of(server: &Server, token: &str, user: &str) {
    let review = |status: Value| {
        ResponseTemplate::new(201).set_body_json(json!({
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenReview",
            "metadata": {},
            "spec": {},
            "status": status,
        }))
    };
    Mock::given(path(TOKEN_REVIEWS))
        .and(body_partial_json(json!({ "spec": { "token": token } })))
        .respond_with(review(
            json!({ "authenticated": true, "user": { "username": user } }),
        ))
        .with_priority(1)
        .mount(&server.api)
        .await;
    Mock::given(path(TOKEN_REVIEWS))
        .respond_with(review(json!({ "authenticated": false })))
        .with_priority(5)
        .mount(&server.api)
        .await;
}

#[tokio::test]
async fn tells_metrics_of_what_it_did() {
    let server = start().await;
    server.challenge("cert-manager", "Present", "k").await;
    server.challenge("stranger", "Present", "k").await;

    let answer = server
        .proxy()
        .get(format!("{}/metrics", server.url))
        .header("X-Remote-User", "admin")
        .header("X-Remote-Group", "system:masters")
        .send()
        .await
        .unwrap();

    assert_eq!(answer.status(), StatusCode::OK);
    let text = answer.text().await.unwrap();
    for line in [
        r#"apiserver_request_total{code="201",component="apiserver",dry_run="",group="acme.example.com",resource="test",scope="resource",subresource="",verb="POST",version="v1alpha1"} 1"#,
        r#"apiserver_request_body_size_bytes_count{group="acme.example.com",resource="test",verb="create"} 1"#,
        r#"authentication_attempts{result="success"} 3"#,
        r#"authenticated_user_requests{username="admin"} 1"#,
        r#"authorization_attempts_total{result="allowed"} 2"#,
        r#"authorization_attempts_total{result="no-opinion"} 1"#,
        r#"apiserver_delegated_authz_request_total{code="201"} 2"#,
        "apiserver_client_certificate_expiration_seconds_count 3",
    ] {
        assert!(text.lines().any(|found| found == line), "{line} in\n{text}");
    }
    assert!(!text.contains("cert-manager"), "{text}");
    // Only Linux tells about the process.
    assert_eq!(
        text.contains("process_start_time_seconds "),
        cfg!(target_os = "linux"),
        "{text}"
    );
}

#[tokio::test]
async fn lets_a_token_read_only_the_metrics() {
    let server = start().await;
    knows_the_token_of(&server, "not-a-real-token", "cert-manager").await;
    knows_the_token_of(&server, "another-fake-token", "stranger").await;
    let get = async |path: &str, token: Option<&str>| {
        let mut request = server.client(None).get(format!("{}{path}", server.url));
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        // A name in a header is not believed without the certificate of the front proxy.
        let request = request.header("X-Remote-User", "cert-manager");
        request.send().await.unwrap().status()
    };

    assert_eq!(
        get("/metrics", Some("not-a-real-token")).await,
        StatusCode::OK
    );
    assert_eq!(
        get("/metrics", Some("another-fake-token")).await,
        StatusCode::FORBIDDEN
    );
    for token in [Some("unknown"), None] {
        assert_eq!(get("/metrics", token).await, StatusCode::UNAUTHORIZED);
    }
    let discovery = format!("/apis/{GROUP}/v1alpha1");
    assert_eq!(
        get(&discovery, Some("not-a-real-token")).await,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn takes_only_so_many_calls_at_a_time() {
    let server = start().await;
    let client = server.proxy();
    let url = format!("{}/apis/{GROUP}/v1alpha1/test", server.url);
    let call = |group: &str, key: &str| {
        let body = json!({ "request": {
            "uid": "1", "action": "Present", "type": "dns-01", "dnsName": "example.com", "key": key,
            "resourceNamespace": "default", "allowAmbientCredentials": false,
        }});
        client
            .post(&url)
            .header("X-Remote-User", "cert-manager")
            .header("X-Remote-Group", group)
            .json(&body)
            .send()
    };
    // Opens the connection that the calls then share, instead of one for each.
    let first = call("some", "k").await.unwrap();
    assert_eq!(first.status(), StatusCode::CREATED);
    let mut held = JoinSet::new();
    for _ in 0..200 {
        held.spawn(call("some", "held"));
    }
    let all_held = async {
        while server.holding.load(Ordering::SeqCst) < 200 {
            time::sleep(Duration::from_millis(10)).await;
        }
    };
    time::timeout(Duration::from_secs(60), all_held)
        .await
        .unwrap();

    let refused = call("some", "k").await.unwrap();
    assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(refused.headers()["retry-after"], "1");
    let admin = call("system:masters", "k").await.unwrap();
    assert_eq!(admin.status(), StatusCode::CREATED);

    server.held.add_permits(200);
    for answer in held.join_all().await {
        assert_eq!(answer.unwrap().status(), StatusCode::CREATED);
    }
    let again = call("some", "k").await.unwrap();
    assert_eq!(again.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn takes_the_headers_of_a_user_in_many_groups() {
    for http2 in [true, false] {
        let server = start_with(|serving| serving.http2 = http2).await;
        let mut request = server
            .proxy()
            .get(format!("{}/apis/{GROUP}/v1alpha1", server.url))
            .header("X-Remote-User", "cert-manager");
        // More than 100 headers and 16 KiB.
        for group in 0..300 {
            request = request.header("X-Remote-Group", format!("{group:-<100}"));
        }

        let answer = request.send().await.unwrap();

        assert_eq!(answer.status(), StatusCode::OK, "HTTP/2: {http2}");
    }
}

#[tokio::test]
async fn refuses_what_is_no_challenge() {
    let server = start().await;

    let (status, body) = server.challenge("cert-manager", "Destroy", "k").await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["kind"], "Status");
}

#[tokio::test]
async fn speaks_what_the_arguments_ask_for() {
    let health = async |server: &Server, newest: tls::Version| {
        let root = Certificate::from_pem(server.serving_ca.pem().as_bytes()).unwrap();
        let client = Client::builder()
            .tls_certs_only([root])
            .tls_version_max(newest)
            .build()
            .unwrap();
        let request = client.get(format!("{}/healthz", server.url));
        request.send().await.map(|answer| answer.version())
    };

    let server = start().await;
    let version = health(&server, tls::Version::TLS_1_2).await.unwrap();
    assert_eq!(version, Version::HTTP_2);

    let server = start_with(|serving| {
        serving.min_tls_version = TlsVersion::Tls13;
        serving.http2 = false;
    })
    .await;
    assert!(health(&server, tls::Version::TLS_1_2).await.is_err());
    let version = health(&server, tls::Version::TLS_1_3).await.unwrap();
    assert_eq!(version, Version::HTTP_11);
}

#[tokio::test]
async fn takes_over_a_new_ca_of_the_front_proxy() {
    // So rarely are the files read that only the watch can bring the CA in time.
    let server = start_with_reload(Duration::from_secs(3600), |_| {}).await;
    let renewed = ca("renewed front proxy");
    let new = server.client(Some((&renewed, "front-proxy-client")));
    // Both keep their connection open from one request to the next.
    let old = server.proxy();
    let url = format!("{}/apis/{GROUP}/v1alpha1", server.url);
    let get = |client: &Client| {
        let request = client.get(&url).header("X-Remote-User", "u");
        request.header("X-Remote-Group", "system:masters").send()
    };
    assert_eq!(get(&old).await.unwrap().status(), StatusCode::OK);
    assert!(get(&new).await.is_err());

    let mut changed = config_map_of(&renewed);
    changed["metadata"]["resourceVersion"] = json!("2");
    Mock::given(path(CONFIG_MAPS))
        .and(query_param("watch", "true"))
        .respond_with(watched(&[json!({ "type": "MODIFIED", "object": changed })]))
        .with_priority(1)
        .mount(&server.api)
        .await;

    let taken = async {
        while get(&new).await.is_err() {
            time::sleep(Duration::from_millis(20)).await;
        }
        // The connection that was opened under the old CA is gone, and no new one is accepted.
        while get(&old).await.is_ok() {
            time::sleep(Duration::from_millis(20)).await;
        }
    };
    time::timeout(Duration::from_secs(5), taken).await.unwrap();
}

#[tokio::test]
async fn serves_with_a_certificate_of_its_own_if_none_is_given() {
    let server = start_with(|serving| serving.self_signed = true).await;
    let made = server.files.path().join("tls.crt");
    let written = async {
        loop {
            match fs::read(&made) {
                Ok(pem) if !pem.is_empty() => break pem,
                _ => time::sleep(Duration::from_millis(20)).await,
            }
        }
    };
    let pem = time::timeout(Duration::from_secs(5), written)
        .await
        .unwrap();
    // The chain is written in one go, the CA comes last.
    let ca = Certificate::from_pem_bundle(&pem).unwrap().pop().unwrap();
    let client = Client::builder().tls_certs_only([ca]).build().unwrap();

    for host in ["localhost", "127.0.0.1"] {
        let url = format!("{}/healthz", server.url.replace("localhost", host));
        let answer = client.get(url).send().await.unwrap();
        assert_eq!(answer.status(), StatusCode::OK, "{host}");
    }
}

#[tokio::test]
async fn keeps_the_last_settings_if_the_new_ones_cannot_be_used() {
    let server = start().await;
    let url = format!("{}/apis/{GROUP}/v1alpha1", server.url);
    let get = async || {
        // A new connection each time, which is verified with the settings of now.
        let request = server.proxy().get(&url).header("X-Remote-User", "u");
        let answer = request.header("X-Remote-Group", "system:masters").send();
        answer.await.map(|answer| answer.status())
    };
    assert_eq!(get().await.unwrap(), StatusCode::OK);
    let mut broken = config_map_of(&server.proxy_ca);
    broken["metadata"]["resourceVersion"] = json!("2");
    broken["data"]["requestheader-client-ca-file"] = json!("no certificate");
    let gone = json!({
        "apiVersion": "v1", "kind": "Status", "code": 500, "message": "no watch for now",
    });
    // First a watch that fails, then a change that cannot be used.
    for (event, times) in [
        (json!({ "type": "ERROR", "object": gone }), 1),
        (json!({ "type": "MODIFIED", "object": broken }), u64::MAX),
    ] {
        Mock::given(path(CONFIG_MAPS))
            .and(query_param("watch", "true"))
            .respond_with(watched(&[event]))
            .with_priority(if times == 1 { 1 } else { 2 })
            .up_to_n_times(times)
            .mount(&server.api)
            .await;
    }
    fs::remove_file(server.files.path().join("tls.key")).unwrap();

    // Long enough for the watch to be taken up again and the files to be read.
    time::sleep(Duration::from_secs(2)).await;

    assert_eq!(get().await.unwrap(), StatusCode::OK);
}

#[tokio::test]
async fn takes_over_a_renewed_serving_certificate() {
    let server = start().await;
    let renewed = ca("renewed serving");
    let (certificate, key) = issue(&renewed, "webhook", ExtendedKeyUsagePurpose::ServerAuth);
    let client = Client::builder()
        .tls_certs_only([Certificate::from_pem(renewed.pem().as_bytes()).unwrap()])
        .build()
        .unwrap();
    let url = format!("{}/healthz", server.url);
    assert!(client.get(&url).send().await.is_err());

    fs::write(server.files.path().join("tls.crt"), certificate).unwrap();
    fs::write(server.files.path().join("tls.key"), key).unwrap();

    let taken = async {
        while client.get(&url).send().await.is_err() {
            time::sleep(Duration::from_millis(20)).await;
        }
    };
    time::timeout(Duration::from_secs(5), taken).await.unwrap();
}

#[tokio::test]
async fn ends_a_solver_call_that_nobody_waits_for() {
    let server = start().await;
    let started = async {
        while server.holding.load(Ordering::SeqCst) == 0 {
            time::sleep(Duration::from_millis(5)).await;
        }
    };

    // The caller hangs up as soon as the solver runs.
    tokio::select! {
        _ = server.challenge("cert-manager", "Present", "slow") => panic!("the call was not slow"),
        () = started => {}
    }
    assert_eq!(server.ended.load(Ordering::SeqCst), 0);
    server.stop.send(()).unwrap();
    server.served.await.unwrap();

    assert_eq!(server.ended.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn reads_secrets_without_showing_them() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let api = MockServer::start().await;
    Mock::given(path("/api/v1/namespaces/n/secrets/s"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": { "name": "s" },
            // "not-a-real-token", an empty value and a byte that is no UTF-8.
            "data": { "token": "bm90LWEtcmVhbC10b2tlbg==", "empty": "", "binary": "/w==" },
        })))
        .mount(&api)
        .await;
    let client = kube::Client::try_from(kube::Config::new(api.uri().parse().unwrap())).unwrap();
    let read = |name: &'static str, key: &'static str| read_secret(client.clone(), "n", name, key);

    let token = read("s", "token").await.unwrap();

    assert_eq!(token.expose(), "not-a-real-token");
    assert_eq!(format!("{token:?}"), "Secret([redacted])");
    for (key, wanted) in [
        ("empty", "has no"),
        ("absent", "has no"),
        ("binary", "not UTF-8"),
    ] {
        let error = read("s", key).await.unwrap_err().to_string();
        assert!(error.contains(wanted), "{error}");
    }
    let error = read("other", "token").await.unwrap_err().to_string();
    assert!(error.contains("cannot read the secret n/other"), "{error}");
}
