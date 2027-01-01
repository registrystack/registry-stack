// SPDX-License-Identifier: Apache-2.0
//! Bounded authenticated calls. The service rechecks both pins on the
//! replica that handles the command, even after a successful discovery.
use super::*;
use registry_platform_canonical_json::{parse_json_strict, parse_json_strict_within, ParseLimits};
use registry_platform_httputil::{
    client::{build_client, OutboundOptions},
    read_bounded, validate_response_headers, ResponseHeaderError,
};
use std::time::Duration;

const DISCOVER: &str = ".well-known/registry-adapter/effective-contract";
const CONTRACT: &str = "x-registry-adapter-contract";
const PROFILE: &str = "x-registry-adapter-native-profile";
const PIN: &str = "x-registry-adapter-native-binding";
const RETENTION: &str = "x-registry-adapter-retention-seconds";
const REQUEST: &str = "x-registry-request-id";
const CREATE: &str = "v1/inspection/book";

impl Adapter {
    pub(super) async fn discover(&self) -> Result<()> {
        let (status, reply) = self.send(DISCOVER, None).await?;
        if status != 200 {
            return Err(Error::Incompatible);
        }
        if reply["readiness"] != json!({"ready":true,"configuration":"ready","audit":"ready"}) {
            return Err(Error::Unavailable);
        }
        check_manifest(&reply, &self.binding.audience, &self.config.contract_digest)
    }

    pub(super) async fn attempt(
        &self,
        req: &Invocation,
        mode: Mode,
        digest: &str,
    ) -> Result<(u16, Value)> {
        let key =
            Digest::new(&req.operation_key).map_err(|_invalid_operation_key| Error::Invalid)?;
        // A path segment may not contain a colon. Only this fixed-position
        // representation omits the algorithm. The key on the wire is intact.
        let path = format!("{CREATE}/by-request/{}", key.hex());
        match mode {
            Mode::Dispatch => {
                self.send(
                    CREATE,
                    Some((
                        mode,
                        &key,
                        json!({"request":{"application_ref":req.call["values"]["applicationRef"]}}),
                    )),
                )
                .await
            }
            Mode::Lookup => self.send(&path, None).await,
            Mode::Close => {
                self.send(
                    &format!("{path}/settle"),
                    Some((mode, &key, json!({"request":{"request_digest":digest}}))),
                )
                .await
            }
            Mode::ResumeUpload => Err(Error::Invalid),
        }
    }

    async fn send(
        &self,
        path: &str,
        write: Option<(Mode, &Digest, Value)>,
    ) -> Result<(u16, Value)> {
        let url = self
            .endpoint
            .join(path)
            .map_err(|_invalid_adapter_path| Error::Incompatible)?;
        let timeout = Duration::from_millis(self.binding.attempt_timeout_milliseconds);
        let client = build_client(OutboundOptions {
            request_timeout: timeout,
            connect_timeout: timeout,
            user_agent: None,
            trusted_root_certificates: None,
        })
        .map_err(|_invalid_adapter_connection| Error::Incompatible)?;
        let request = match write {
            None => client.get(url),
            Some((mode, key, value)) => {
                let request = match mode {
                    Mode::Dispatch => client.post(url),
                    Mode::Close => client.put(url),
                    _ => return Err(Error::Invalid),
                };
                request
                    .header("idempotency-key", key.as_str())
                    .header("content-type", "application/json")
                    .body(
                        canonicalize_json(&value)
                            .map_err(|_noncanonical_adapter_request| Error::Invalid)?,
                    )
            }
        };
        let auth = self.token.bearer_token().await.map_err(crate::no_token)?;
        let response = request
            .header("accept", "application/json")
            .header("authorization", auth.authorization_header_value())
            .header(CONTRACT, self.config.contract_digest.as_str())
            .header(PROFILE, &self.profile)
            .header(PIN, self.config.native_binding_digest.as_str())
            .send()
            .await
            .map_err(|_adapter_exchange_failed| Error::Unavailable)?;
        let headers = response.headers();
        let status = response.status().as_u16();
        validate_response_headers(headers, self.peer).map_err(|e| {
            if e == ResponseHeaderError::DevelopmentPeer {
                Error::Invalid
            } else {
                crate::foreign_answer(status)
            }
        })?;
        // The Adapter numbers each of its answers. A page without a number comes
        // from something in front of it, and says nothing about a request that
        // may have arrived.
        if !headers.contains_key(REQUEST) {
            return Err(crate::foreign_answer(status));
        }
        let one = |name: &str| {
            let mut values = headers.get_all(name).iter();
            let value = values.next()?.to_str().ok()?;
            values.next().is_none().then_some(value)
        };
        let media = |expected: &str| {
            one("content-type").is_some_and(|v| {
                v.split(';')
                    .next()
                    .is_some_and(|t| t.trim().eq_ignore_ascii_case(expected))
            })
        };
        match status {
            408 | 429 | 500..=599 => return Err(Error::Unavailable),
            200 | 201 if media("application/json") => {}
            400..=499 if media("application/problem+json") => {
                // The pack of the operator names the codes, so any code will do.
                let problem = read_bounded(response, 8192)
                    .await
                    .map_err(|_unreadable_bounded_problem| Error::Unavailable)?;
                if !parse_json_strict(&problem).is_ok_and(|p| p["code"].is_string()) {
                    return Err(crate::foreign_answer(status));
                }
                return match status {
                    401 => Err(Error::Unauthenticated),
                    403 | 412 => Err(Error::Denied),
                    _ => Ok((status, Value::Null)),
                };
            }
            _ => return Err(crate::foreign_answer(status)),
        }
        let limit = if path == DISCOVER {
            let retention = one(RETENTION)
                .and_then(|v| v.parse::<i64>().ok())
                .ok_or(Error::Incompatible)?;
            if one(PIN) != Some(self.config.native_binding_digest.as_str())
                || retention < self.binding.receipt_seconds
                || retention > i64::from(self.config.guarantee_seconds.get())
            {
                return Err(Error::Incompatible);
            }
            1_048_576
        } else {
            8192
        };
        let bytes = read_bounded(response, limit)
            .await
            .map_err(|_unreadable_bounded_reply| Error::Unavailable)?;
        let body = parse_json_strict_within(
            &bytes,
            ParseLimits {
                memory: limit as usize * 8,
                depth: 32,
            },
        )
        .map_err(|_invalid_adapter_json| Error::Invalid)?;
        Ok((status, body))
    }
}

/// Gateway exports intentionally withhold writes. Only a separate, live
/// native grant for the independently reviewed artifacts permits them.
pub(super) fn check_manifest(reply: &Value, audience: &str, expected: &Digest) -> Result<()> {
    const VERSION: &str = "id.registrystack.org/formats/adapter/effective-contract/v1alpha1";
    const KIND: &str = "AdapterEffectiveContract";
    let c = &reply["contract"];
    let computed = digest(
        &json!({"domain":"registry-adapter/effective-contract/v1alpha1",
        "apiVersion":VERSION,"kind":KIND,"contract":c}),
    )?;
    let [lookup] = c["operations"]
        .as_array()
        .ok_or(Error::Incompatible)?
        .as_slice()
    else {
        return Err(Error::Incompatible);
    };
    let withheld = c["unserved"].as_array().ok_or(Error::Incompatible)?;
    let write = |name: &str, id: &str, method: &str| {
        withheld.iter().any(|w| {
            w["operationId"] == format!("{name}.book")
                && w["bindingId"] == id
                && w["version"] == "1"
                && w["method"] == method
                && w["effect"] == "write"
                && w["support"] == "unserved"
                && w["profileOperationId"] == name
                && w["reasonCode"] == "adapter.operation.gateway-write-disabled"
        })
    };
    (reply["apiVersion"] == VERSION
        && reply["kind"] == KIND
        && reply["digest"] == computed
        && computed == expected.as_str()
        && c["profileVersion"] == "1"
        && c["project"] == json!({"id":"inspection","version":"1"})
        && c["authentication"]
            == json!({"scheme":"bearer","audience":audience,"clientAdmission":"allowlist"})
        && c["authority"]["callerMode"] == "trusted-machine"
        && lookup["id"] == "lookup.book"
        && lookup["bindingId"] == "lookup"
        && lookup["path"] == "/v1/inspection/book/by-request/{key}"
        && lookup["version"] == "1"
        && lookup["method"] == "GET"
        && lookup["effect"] == "read"
        && lookup["support"] == "served"
        && lookup["successStatus"] == 200
        && withheld.len() == 2
        && write("inspection", "create", "POST")
        && write("settle", "settle", "PUT"))
    .then_some(())
    .ok_or(Error::Incompatible)
}
