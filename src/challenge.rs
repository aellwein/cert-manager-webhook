// cert-manager-webhook, a library for cert-manager DNS01 webhook solvers
// Copyright (c) 2026-2027, Alexander Ellwein
// SPDX-License-Identifier: Apache-2.0

//! What cert-manager asks of a solver, and what it is answered. The types follow
//! `pkg/acme/webhook/apis/acme/v1alpha1` of cert-manager.

use k8s_openapi::apimachinery::pkg::apis::meta::v1::Status;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;

/// The group and version of the payload, which is not the group of the webhook.
pub(crate) const PAYLOAD_GROUP: &str = "webhook.acme.cert-manager.io";
pub(crate) const VERSION: &str = "v1alpha1";
pub(crate) const PAYLOAD_KIND: &str = "ChallengePayload";

/// What is to be done with the record of a challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum Action {
    /// Create it.
    Present,
    /// Remove it.
    CleanUp,
}

/// One DNS01 challenge.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Challenge {
    /// Identifies the request, and returns with the answer.
    pub uid: String,
    /// Which method of the solver is called.
    pub action: Action,
    /// The type of the challenge, such as `dns-01`.
    #[serde(rename = "type")]
    pub kind: String,
    /// The name that is validated, such as `*.example.com`.
    pub dns_name: String,
    /// The value of the TXT record.
    pub key: String,
    /// Where the things that the configuration refers to are, such as secrets.
    pub resource_namespace: String,
    /// The name of the TXT record, such as `_acme-challenge.example.com.`.
    #[serde(rename = "resolvedFQDN", default)]
    pub resolved_fqdn: String,
    /// The zone that holds it, such as `example.com.`.
    #[serde(default)]
    pub resolved_zone: String,
    /// Whether the solver may use credentials of its surroundings.
    #[serde(default)]
    pub allow_ambient_credentials: bool,
    #[serde(default)]
    config: Option<Value>,
}

impl Challenge {
    /// The `config` of the issuer, the default if it has none.
    ///
    /// # Errors
    ///
    /// Fails if the configuration is not what `T` reads.
    pub fn config<T: DeserializeOwned + Default>(&self) -> Result<T, serde_json::Error> {
        match &self.config {
            Some(config) if !config.is_null() => T::deserialize(config),
            _ => Ok(T::default()),
        }
    }
}

/// The body of a request.
#[derive(Deserialize)]
pub(crate) struct Request {
    pub(crate) request: Challenge,
}

/// The body of the answer.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Response {
    api_version: String,
    kind: &'static str,
    response: Outcome,
}

#[derive(Serialize)]
struct Outcome {
    uid: String,
    success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<Status>,
}

impl Response {
    /// Tells that the request `uid` was done, or why it was not.
    pub(crate) fn new(uid: String, done: Result<(), String>) -> Self {
        let status = done.err().map(|message| Status {
            status: Some("Failed".to_owned()),
            message: Some(message),
            ..Status::default()
        });
        Self {
            api_version: format!("{PAYLOAD_GROUP}/{VERSION}"),
            kind: PAYLOAD_KIND,
            response: Outcome {
                uid,
                success: status.is_none(),
                status,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[derive(Debug, Default, PartialEq, Deserialize)]
    #[serde(rename_all = "camelCase", default)]
    struct Config {
        secret_ref: String,
    }

    fn challenge(config: Value) -> Challenge {
        serde_json::from_value(json!({
            "uid": "u",
            "action": "CleanUp",
            "type": "dns-01",
            "dnsName": "example.com",
            "key": "k",
            "resourceNamespace": "default",
            "resolvedFQDN": "_acme-challenge.example.com.",
            "resolvedZone": "example.com.",
            "allowAmbientCredentials": true,
            "config": config,
        }))
        .unwrap()
    }

    #[test]
    fn reads_a_challenge_as_cert_manager_writes_it() {
        let challenge = challenge(json!({ "secretRef": "token" }));

        assert_eq!(challenge.action, Action::CleanUp);
        assert_eq!(challenge.resolved_fqdn, "_acme-challenge.example.com.");
        assert!(challenge.allow_ambient_credentials);
        assert_eq!(challenge.config::<Config>().unwrap().secret_ref, "token");
    }

    #[test]
    fn takes_the_default_without_a_config() {
        let challenge = challenge(Value::Null);

        assert_eq!(challenge.config::<Config>().unwrap(), Config::default());
    }

    #[test]
    fn answers_with_the_message_of_a_failure_in_status() {
        let failed = Response::new("u".to_owned(), Err("no zone".to_owned()));

        let written = serde_json::to_value(failed).unwrap();

        assert_eq!(written["response"]["success"], false);
        assert_eq!(written["response"]["status"]["message"], "no zone");
        assert_eq!(written["kind"], PAYLOAD_KIND);
    }
}
