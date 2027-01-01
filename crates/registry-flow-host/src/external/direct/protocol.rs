// SPDX-License-Identifier: Apache-2.0
//! Status codes alone never prove acceptance, non-commit or retirement.
use super::{
    transport::{single, Response},
    *,
};
use chrono::{DateTime, Utc};
use registry_platform_canonical_json::{parse_json_strict_within, ParseLimits};
use registry_platform_yaml::{Digest, ExternalId};

pub(super) struct Proof<'a> {
    pub key: &'a str,
    pub digest: String,
    pub mode: Mode,
    pub first: bool,
    pub accepted: Option<&'a Acceptance>,
}

fn valid(ok: bool) -> Result<()> {
    ok.then_some(()).ok_or(Error::Invalid)
}

fn id(value: &Value) -> Result<&str> {
    let s = value.as_str().ok_or(Error::Invalid)?;
    valid(s.trim() == s && ExternalId::new(s).is_ok())?;
    Ok(s)
}

impl Response {
    fn data(&self, text: bool) -> Result<Value> {
        if self.body.is_empty() {
            return Ok(Value::Null);
        }
        let mime = single(&self.headers, "content-type")?.ok_or(Error::Invalid)?;
        let mut parts = mime.split(';').map(str::trim);
        let kind = parts.next().ok_or(Error::Invalid)?;
        valid(
            parts
                .next()
                .is_none_or(|p| p.eq_ignore_ascii_case("charset=utf-8"))
                && parts.next().is_none(),
        )?;
        if text {
            valid(kind.eq_ignore_ascii_case("text/plain"))?;
            Ok(Value::from(
                std::str::from_utf8(&self.body).map_err(|_non_utf8_response| Error::Invalid)?,
            ))
        } else {
            valid(
                kind.eq_ignore_ascii_case("application/json")
                    || kind.eq_ignore_ascii_case("application/problem+json"),
            )?;
            parse_json_strict_within(
                &self.body,
                ParseLimits {
                    memory: 8 * 1024 * 1024,
                    depth: 64,
                },
            )
            .map_err(|_invalid_response_json| Error::Invalid)
        }
    }

    fn project(&self, rule: &external::HttpResponse, data: &Value) -> Result<Value> {
        valid(rule.when.as_ref().is_none_or(|w| w.matches(data)))?;
        let mut output = json!({"status":rule.status});
        for (name, f) in &rule.fields {
            let value = if name == "httpStatus" {
                Some(Value::from(self.status))
            } else if let Some(h) = &f.header {
                single(&self.headers, h)?.map(Value::from)
            } else if let Some(p) = &f.pointer {
                data.pointer(p).cloned()
            } else if f.body.is_some() && data.is_string() {
                Some(data.clone())
            } else {
                None
            };
            match value {
                Some(v) if matches!(v, Value::String(_) | Value::Bool(_) | Value::Number(_)) => {
                    output[name] = v
                }
                None if f.optional => {}
                _ => return Err(Error::Invalid),
            }
        }
        Ok(output)
    }
}

impl Proof<'_> {
    fn binding(&self, receipt: &str, created: DateTime<Utc>, until: DateTime<Utc>) -> Value {
        json!({"key":self.key,"requestDigest":self.digest,"acceptanceDigest":receipt,
            "createdAt":created,"availableUntil":until})
    }

    pub(super) fn check_prior(&self, owner: &Direct) -> Result<()> {
        if let Some(a) = self.accepted {
            let seconds = owner
                .config
                .protocol
                .as_ref()
                .and_then(|p| p.acceptance_seconds)
                .ok_or(Error::Invalid)?;
            let receipt = a.binding["acceptanceDigest"]
                .as_str()
                .ok_or(Error::Invalid)?;
            let now = Utc::now();
            valid(
                owner.named
                    && Digest::new(receipt).is_ok()
                    && a.binding == self.binding(receipt, a.created_at, a.available_until)
                    && a.due_at.is_none()
                    && a.created_at < a.available_until
                    && now < a.available_until
                    && a.available_until - a.created_at
                        <= chrono::Duration::seconds(i64::from(seconds.get())),
            )?;
            crate::clock::check_moment(&owner.operation, a.created_at, now)?;
        }
        Ok(())
    }

    fn acceptance(&self, owner: &Direct, data: &Value) -> Result<Observation> {
        valid(
            self.mode != Mode::Close
                && data["durable"] == true
                && data["requestDigest"] == self.digest,
        )?;
        let receipt = sha256_uri(id(&data["acceptanceId"])?.as_bytes());
        let created_at: DateTime<Utc> = serde_json::from_value(data["createdAt"].clone())?;
        let available_until: DateTime<Utc> =
            serde_json::from_value(data["availableUntil"].clone())?;
        let new = Acceptance {
            binding: self.binding(&receipt, created_at, available_until),
            created_at,
            available_until,
            due_at: None,
        };
        let candidate = Proof {
            accepted: Some(&new),
            key: self.key,
            digest: self.digest.clone(),
            mode: self.mode,
            first: false,
        };
        candidate.check_prior(owner)?;
        if let Some(prior) = self.accepted {
            valid(prior == &new)?;
            Ok(Observation::Pending)
        } else {
            Ok(Observation::Accepted(new))
        }
    }

    pub(super) fn observe(&self, owner: &Direct, response: Response) -> Result<Observation> {
        let status = response.status;
        let mut rule = owner.mapping.response(status);
        let text = rule.is_some_and(|r| r.fields.values().any(|f| f.body.is_some()));
        let data = match response.data(text) {
            // A page of something in front of the partner.
            Err(_unreadable) if owner.config.protocol.is_some() => {
                return Err(crate::foreign_answer(status))
            }
            data => data?,
        };
        if let Some(p) = &owner.config.protocol {
            // Only the key that a partner repeats shows that it speaks about
            // this request. An API gateway answers an unknown route with a 404
            // too. Such an answer proves nothing, so the partner is asked again.
            let missing = status == 404 && self.mode == Mode::Lookup;
            if data
                .get("requestKey")
                .is_none_or(|key| missing && key != self.key)
            {
                return Err(crate::foreign_answer(status));
            }
            if missing {
                valid(data.get("requestDigest").is_none_or(|v| v == &self.digest))?;
                return Ok(if self.accepted.is_some() {
                    Observation::Pending
                } else {
                    Observation::NoReceipt
                });
            }
            valid(
                data["requestKey"] == self.key
                    && data.get("requestDigest").is_none_or(|v| v == &self.digest),
            )?;
            match status {
                401 => return Err(Error::Unauthenticated),
                403 | 451 => return Err(Error::Denied),
                _ => {}
            }
            if let Some(prior) = self.accepted {
                valid(
                    prior.binding["acceptanceDigest"]
                        == sha256_uri(id(&data["acceptanceId"])?.as_bytes()),
                )?;
            }
            match status {
                410 if self.mode == Mode::Close => {
                    valid(
                        data["requestDigest"] == self.digest
                            && p.retired.matches(&data)
                            && data.pointer(&p.id_pointer).is_none(),
                    )?;
                    return Ok(Observation::Closed {
                        evidence: json!({"key":self.key,"requestDigest":self.digest,"prevented":true,"responseDigest":sha256_uri(&response.body)}),
                    });
                }
                409 if self.mode == Mode::Dispatch => {
                    if !self.first
                        || p.retired.matches(&data)
                        || data.get("acceptanceId").is_some()
                        || !p.non_commit.as_ref().is_some_and(|w| w.matches(&data))
                        || data.pointer(&p.id_pointer).is_some()
                    {
                        return Ok(Observation::Unknown);
                    }
                }
                202 if owner.named => {
                    valid(
                        data.pointer(&p.id_pointer).is_none()
                            && !p.retired.matches(&data)
                            && !p.non_commit.as_ref().is_some_and(|w| w.matches(&data)),
                    )?;
                    return self.acceptance(owner, &data);
                }
                202 if self.mode == Mode::Dispatch => {}
                code if u32::from(code) == p.committed_status.get()
                    || code == 200 && self.mode != Mode::Dispatch =>
                {
                    id(data.pointer(&p.id_pointer).ok_or(Error::Invalid)?)?;
                    valid(
                        !p.retired.matches(&data)
                            && !p.non_commit.as_ref().is_some_and(|w| w.matches(&data)),
                    )?;
                    rule = owner.mapping.response(p.committed_status.get() as u16);
                }
                _ => return Err(Error::Invalid),
            }
        } else if owner.named && status == 202
            || owner.mapping.effect == Effect::Write && status >= 400
        {
            return Err(Error::Invalid);
        }
        let output = response.project(rule.ok_or(Error::Invalid)?, &data)?;
        owner
            .mapping
            .validate_values(&owner.outputs, &output)
            .map_err(|_outputs_outside_mapping| Error::Invalid)?;
        let response_digest = digest(&(status, sha256_uri(&response.body), &output))?;
        Ok(Observation::Confirmed {
            output,
            evidence: json!({"key":self.key,"requestDigest":self.digest,"responseDigest":response_digest,
                "recipient":owner.config.recipient}),
            completed_at: None,
        })
    }
}
