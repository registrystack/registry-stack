// SPDX-License-Identifier: Apache-2.0
use super::*;
use registry_documents_client::{ActorKind, GrantState, GranteeRef};
use registry_flow_delivery::{
    documents::Status,
    notices::{Notice, Progress},
};
use registry_notifications_client::MessageStatus;
use serde::de::DeserializeOwned;

#[cfg(test)]
mod tests;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Trace {
    step: String,
    operation: String,
    key: String,
    scope: String,
    request: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof<T> {
    trace: Trace,
    receipt: T,
    /// What became of the access that a document notice announced, unless it
    /// was still active. The times are for the record. They come from two
    /// services, so nothing compares them.
    #[serde(
        rename = "announcedAccess",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    announced_access: Option<Value>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rendered {
    key: String,
    content: ContentRef,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    application: String,
    ready: Ready,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Issued {
    application: String,
    selector: String,
    grant: Grant,
}

impl Trace {
    // Flow may have crashed between journalling Notifications’ receipt and
    // committing the corresponding acceptance. Neither may be overwritten.
    fn prevented(
        &self,
        notice: &Notice<'_>,
        accepted: Option<&Acceptance>,
        recorded: Option<&Value>,
    ) -> Result<Observation> {
        require(accepted.is_none() && recorded.is_none())?;
        Ok(Observation::Closed {
            evidence: json!({"prevented":true, "key":self.key, "messageKey":notice.key(),
                "requestDigest":notice.digest()}),
        })
    }

    fn confirm<T: Serialize>(self, receipt: T, output: Value) -> Result<Observation> {
        self.confirm_notice(receipt, output, None)
    }

    fn confirm_notice<T: Serialize>(
        self,
        receipt: T,
        output: Value,
        announced_access: Option<Value>,
    ) -> Result<Observation> {
        Ok(Observation::Confirmed {
            output,
            evidence: serde_json::to_value(Proof {
                trace: self,
                receipt,
                announced_access,
            })?,
            completed_at: None,
        })
    }
}

impl Source {
    pub(super) fn entry<'a>(&self, r: &'a Invocation) -> Result<&'a Value> {
        let chosen = text(&r.protected["roles"], &self.role)?;
        let (step, field) = chosen.split_once('.').ok_or(Error::Invalid)?;
        let entry = &r.protected["steps"][&self.step];
        require(
            step == self.step
                && step != r.step
                && (self.required_fields.contains(field)
                    || self.fields.values().any(|f| f == field))
                && entry["output"]
                    .get(field)
                    .is_some_and(|value| !value.is_null())
                && entry["operation"] == self.operation
                && entry["output"].is_object()
                && self.fields.iter().all(|(name, field)| {
                    entry["output"]
                        .get(field)
                        .is_some_and(|v| !v.is_null() && r.call["values"].get(name) == Some(v))
                }),
        )?;
        Ok(entry)
    }

    fn receipt<T: DeserializeOwned>(&self, r: &Invocation, scope: &str) -> Result<T> {
        let entry = self.entry(r)?;
        let proof: Proof<T> = serde_json::from_value(entry["evidence"].clone())?;
        let trace = proof.trace;
        require(
            trace.scope == scope
                && trace.step == self.step
                && trace.operation == self.operation
                && trace.key != r.operation_key
                && Digest::new(&trace.key).is_ok()
                && Digest::new(trace.request).is_ok()
                && entry.get("operationKey").is_none_or(|v| *v == trace.key)
                && entry["acceptance"].is_null(),
        )?;
        Ok(proof.receipt)
    }

    fn ready(&self, r: &Invocation, scope: &str) -> Result<Ready> {
        let stored: Stored = self.receipt(r, scope)?;
        require(
            stored.application == text(&r.call["values"], "application")?
                && self.entry(r)?["output"]
                    == json!({"status":"ready","document":stored.ready.document(),"version":stored.ready.version()}),
        )?;
        Ok(stored.ready)
    }
}

impl GrantCheck {
    fn grant(
        &self,
        r: &Invocation,
        scope: &str,
        target: &directory::Entry,
        selector: &str,
    ) -> Result<Grant> {
        let ready = self.document.ready(r, scope)?;
        let issued: Issued = self.grant.receipt(r, scope)?;
        let grant = issued.grant;
        require(
            issued.selector == selector
                && issued.application == text(&r.call["values"], "application")?
                && target.recipient.as_str() == grant.recipient()
                && target
                    .recipient_issuer
                    .as_ref()
                    .is_none_or(|issuer| Some(issuer.as_str()) == grant.recipient_issuer())
                && grant.valid_binding()
                && grant.covers(&ready)
                && self.grant.entry(r)?["output"]
                    == json!({"status":"active","grant":grant.id(),"expiry":grant.expires_at().map_err(failure)?}),
        )?;
        Ok(grant)
    }
}

impl Delivery {
    async fn binding(&self, r: &Invocation) -> Result<(Trace, BearerToken, Option<Value>)> {
        require(
            !r.run.is_nil()
                && r.step == self.step
                && r.operation == self.operation
                && r.deadline_seconds.is_none()
                && r.service_role == self.binding.role
                && r.destination == self.binding.destination
                && r.audience == self.binding.audience
                && Digest::new(&r.operation_key).is_ok()
                && !r.binding_revision.is_empty()
                && r.protected["process"] == self.process
                && r.protected["steps"].is_object(),
        )?;
        let mut call = json!(self.settings);
        call["step"] = json!(r.step);
        call["operation"] = json!(r.operation);
        call["values"] = r.call["values"].clone();
        let values = call["values"].as_object().ok_or(Error::Invalid)?;
        require(
            call == r.call
                && values.len() == self.fields.len()
                && values
                    .iter()
                    .all(|(k, v)| self.fields.get(k).is_some_and(|field| field.accepts(v))),
        )?;
        let origin = match (r.protected.get("caller"), r.protected.get("producer")) {
            (Some(c), None) => {
                let _: registry_flow::VerifiedCaller = serde_json::from_value(c.clone())?;
                c
            }
            (None, Some(event)) => {
                let _: registry_flow::VerifiedEvent = serde_json::from_value(event.clone())?;
                event
            }
            _ => return Err(Error::Denied),
        };
        let message = match &self.task {
            Task::Grant { directory, .. } => {
                match directory {
                    Some(directory) => drop(directory.resolve(self, r)?),
                    None => drop(applicant(r)?),
                }
                None
            }
            Task::Message {
                directory,
                data,
                notice,
                ..
            } => {
                let recipient = directory.resolve(self, r)?;
                Some(match notice {
                    Some(notice) => notice.project(r, &recipient)?,
                    None => project(data, &r.call["values"], &["application"])?,
                })
            }
            _ => None,
        };
        let bearer = token(&self.token).await?;
        let caller = bearer.caller_digest();
        if caller.is_none() && !matches!(self.task, Task::Render { .. }) {
            return Err(Error::Denied);
        }
        let scope = digest(&(
            "delivery-scope-v2",
            r.run,
            &self.process,
            &r.binding_revision,
            origin,
        ))?;
        let request = digest(&(
            &self.pin,
            &scope,
            &r.operation_key,
            &r.call,
            &r.protected["roles"],
            &r.protected["steps"],
            caller,
        ))?;
        let trace = Trace {
            operation: r.operation.clone(),
            step: r.step.clone(),
            key: r.operation_key.clone(),
            request,
            scope,
        };
        if let Some(prepared) = r.protected.get("prepared") {
            require(*prepared == json!(trace))?;
        }
        Ok((trace, bearer, message))
    }

    async fn attempt(
        &self,
        r: &Invocation,
        mode: Mode,
        accepted: Option<&Acceptance>,
    ) -> Result<Observation> {
        let close = mode == Mode::Close
            && match &self.task {
                Task::Message { settles, .. } => *settles,
                Task::Render { .. } | Task::Store { .. } | Task::Grant { .. } => true,
            };
        require(
            r.protected.get("prepared").is_some()
                && (matches!(mode, Mode::Dispatch | Mode::Lookup) || close)
                && (accepted.is_none()
                    || (mode == Mode::Lookup || close)
                        && matches!(
                            self.task,
                            Task::Message {
                                evidence: Evidence::Delivered,
                                ..
                            }
                        )),
        )?;
        let (trace, bearer, message) = match self.binding(r).await {
            // No credential, so nothing was sent to anyone.
            Err(Error::Unavailable) if mode == Mode::Dispatch => {
                return Ok(Observation::NotDispatched)
            }
            bound => bound?,
        };
        let client = self
            .database
            .as_ref()
            .ok_or(Error::Unavailable)?
            .protected_session()
            .await?;
        let journal = Handoff::new(&client);
        let run = r.run.to_string();
        let effect = Effect {
            institution: &r.service_role,
            run: &run,
            element: &r.operation_key,
            operation: &r.operation,
            destination: &r.destination,
        };
        let values = &r.call["values"];
        let budget = TimeDelta::seconds(self.binding.recovery_seconds);
        let first = mode == Mode::Dispatch;
        let exchange = if first {
            Exchange::First
        } else {
            Exchange::Lookup
        };
        match &self.task {
            Task::Render {
                template,
                client,
                data,
                consumed,
            } => {
                let issued: DateTime<Utc> = serde_json::from_value(values["issuedAt"].clone())?;
                let facts = project(data, values, &["issuedAt"])?;
                let render = template
                    .project(effect, &trace.scope, issued, &facts)
                    .map_err(failure)?;
                if first {
                    journal
                        .attach(&trace.key, &[render.key()])
                        .await
                        .map_err(failure)?;
                }
                let content = if close {
                    // A worker that died before its first render has not
                    // registered the key that is closed here.
                    journal
                        .attach(&trace.key, &[render.key()])
                        .await
                        .map_err(failure)?;
                    let Some(content) = journal.close_render(&render).await.map_err(failure)?
                    else {
                        return Ok(Observation::Closed {
                            evidence: json!({"prevented":true, "key":trace.key,
                                "documentKey":render.key(), "requestDigest":render.digest()}),
                        });
                    };
                    content
                } else {
                    match journal.render(&render, client, &bearer, exchange).await {
                        Ok(content) => content,
                        // Rendering has no durable mutation. The protected staging
                        // table is the authoritative receipt for this operation.
                        Err(Failure::NoReceipt) => return Ok(Observation::NoReceipt),
                        Err(Failure::Refused) => return Ok(Observation::Refused),
                        Err(Failure::NotSent) => return Ok(Observation::NotDispatched),
                        Err(Failure::Busy(retry_after_seconds)) => {
                            return Ok(Observation::Busy {
                                retry_after_seconds,
                            })
                        }
                        Err(error) => return Err(failure(error)),
                    }
                };
                if !consumed {
                    journal
                        .clear(render.key(), &content)
                        .await
                        .map_err(failure)?;
                }
                let output = json!({"status":"rendered","content":render.key(),"digest":content.digest(),"length":content.length(),"mediaType":"pdf"});
                trace.confirm(
                    Rendered {
                        key: render.key().into(),
                        content,
                    },
                    output,
                )
            }
            Task::Store {
                store,
                source,
                file,
                reuse_after_ready,
                reuse_after_rejection,
            } => {
                let (key, content) = if let Some(office) = file {
                    let (content, id, file) =
                        office.reference(source.entry(r)?, r, &trace.scope)?;
                    let key = effect.key("file").map_err(failure)?;
                    if first {
                        journal.attach(&trace.key, &[&key]).await.map_err(failure)?;
                        let bytes = match office.read(id, &file).await {
                            Err(Error::Unavailable) => return Ok(Observation::NotDispatched),
                            bytes => bytes?,
                        };
                        journal
                            .stage_file(&key, &content, bytes)
                            .await
                            .map_err(failure)?;
                    }
                    (key, content)
                } else {
                    let render: Rendered = source.receipt(r, &trace.scope)?;
                    require(
                        render.content.subject() == trace.scope
                            && render.key == text(values, "content")?
                            && source.entry(r)?["output"]
                                == json!({"status":"rendered","content":render.key,"digest":render.content.digest(),"length":render.content.length(),"mediaType":"pdf"}),
                    )?;
                    (render.key, render.content)
                };
                let label = values
                    .get("label")
                    .map(|_| text(values, "label"))
                    .transpose()?;
                let request = store
                    .prepare_document(effect, &content, label)
                    .map_err(failure)?;
                let children = [request.key(), request.upload_key()];
                let closed = |removed: bool| {
                    Ok(Observation::Closed {
                        evidence: json!({"prevented":true, "key":trace.key,
                            "reservationKey":request.key(), "requestDigest":request.digest(),
                            "removed":removed}),
                    })
                };
                let status = if close {
                    // A worker that died before its first request has not
                    // registered the keys that are closed here.
                    journal
                        .attach(&trace.key, &children)
                        .await
                        .map_err(failure)?;
                    match journal
                        .close_archive(&key, &request, store, &bearer, budget)
                        .await
                    {
                        Err(Failure::Busy(retry_after_seconds)) => {
                            return Ok(Observation::Busy {
                                retry_after_seconds,
                            })
                        }
                        Ok(None) => return closed(false),
                        Ok(Some(Status::Removed)) => return closed(true),
                        status => status.map_err(failure)?,
                    }
                } else {
                    let mode = dispatch_mode(&journal, &trace.key, &children, exchange).await?;
                    match journal
                        .archive(&key, &request, store, &bearer, mode, budget)
                        .await
                    {
                        Err(Failure::NotSent) => return Ok(Observation::NotDispatched),
                        status => status.map_err(failure)?,
                    }
                };
                if matches!(status, Some(Status::Ready(_))) && !reuse_after_ready
                    || matches!(status, Some(Status::Rejected)) && !reuse_after_rejection
                {
                    journal.clear(&key, &content).await.map_err(failure)?;
                }
                match status {
                    Some(Status::Ready(ready)) => {
                        let output = json!({"status":"ready","document":ready.document(),"version":ready.version()});
                        trace.confirm(
                            Stored {
                                ready,
                                application: text(values, "application")?.into(),
                            },
                            output,
                        )
                    }
                    Some(Status::Rejected) => trace.confirm(
                        json!({"reservation":request.key(),"upload":request.upload_key()}),
                        json!({"status":"rejected"}),
                    ),
                    Some(Status::Pending) => Ok(Observation::Pending),
                    None | Some(Status::AwaitingContent) if !first => Ok(Observation::NoReceipt),
                    _ => Ok(Observation::Unknown),
                }
            }
            Task::Grant {
                store,
                directory,
                source,
                ..
            } => {
                let row = directory
                    .as_ref()
                    .map(|directory| directory.resolve(self, r))
                    .transpose()?;
                let doc = text(values, "document")?;
                let version = text(values, "version")?;
                let prior = source
                    .as_ref()
                    .map(|s| s.ready(r, &trace.scope))
                    .transpose()?;
                let listed = row.as_ref().map(|row| (row.document, row.version));
                let (listed, edition) = listed.unwrap_or_default();
                if (prior.is_none() || listed.is_some())
                    && (listed.is_none_or(|v| v.to_string() != doc)
                        || edition.is_none_or(|v| v.to_string() != version))
                {
                    return Err(Error::Denied);
                }
                let ready = if close {
                    store
                        .known(&bearer, doc, version, &trace.scope, prior.as_ref())
                        .await
                } else {
                    store
                        .ready(&bearer, doc, version, &trace.scope, prior.as_ref())
                        .await
                };
                let ready = match ready {
                    // The document is read before the access is given.
                    Err(Failure::Unavailable | Failure::Unknown) if first => {
                        return Ok(Observation::NotDispatched)
                    }
                    ready => ready.map_err(failure)?,
                };
                let (issuer, subject) = match row {
                    Some(row) => (row.recipient_issuer, row.recipient),
                    None => {
                        let (issuer, subject) = applicant(r)?;
                        (Some(issuer), subject)
                    }
                };
                let reader = GranteeRef {
                    issuer,
                    subject,
                    kind: ActorKind::Human,
                };
                let request = store
                    .prepare_release(effect, reader, &ready)
                    .map_err(failure)?;
                let grant = if close {
                    let grant = match store.settle_grant(&request, &bearer).await {
                        Err(Failure::Busy(retry_after_seconds)) => {
                            return Ok(Observation::Busy {
                                retry_after_seconds,
                            })
                        }
                        grant => grant.map_err(failure)?,
                    };
                    match grant {
                        Some(grant) if grant.state() == GrantState::Active => grant,
                        // Access that ended is never given again. Name it, so
                        // that nobody reads this as access that never was.
                        ended => {
                            return Ok(Observation::Closed {
                                evidence: json!({"prevented":true, "key":trace.key,
                                    "grantKey":request.key(), "requestDigest":request.digest(),
                                    "ended":ended.map(|grant| json!({"grant":grant.id(),"state":grant.state()}))}),
                            });
                        }
                    }
                } else {
                    let mode =
                        dispatch_mode(&journal, &trace.key, &[request.key()], exchange).await?;
                    let grant = match journal
                        .release(&request, store, &bearer, mode, budget)
                        .await
                    {
                        Err(Failure::NotSent) => return Ok(Observation::NotDispatched),
                        // The Document Store accepts no sign-in from the issuer
                        // of this person. It gave no access.
                        Err(Failure::Refused) => return Ok(Observation::RecipientIssuerUnknown),
                        grant => grant.map_err(failure)?,
                    };
                    let Some(grant) = grant else {
                        return Ok(Observation::NoReceipt);
                    };
                    grant
                };
                let output = json!({"status":"active","grant":grant.id(),"expiry":grant.expires_at().map_err(failure)?});
                trace.confirm(
                    Issued {
                        grant,
                        application: text(values, "application")?.into(),
                        selector: self.settings["selector"].clone(),
                    },
                    output,
                )
            }
            Task::Message {
                template,
                sender,
                directory,
                access,
                evidence,
                ..
            } => {
                let target = directory.resolve(self, r)?;
                let grant = access
                    .as_ref()
                    .map(|a| a.grant(r, &trace.scope, &target, &self.settings["selector"]))
                    .transpose()?;
                let address = target.address.ok_or(Error::Denied)?;
                let notice = template
                    .message(
                        effect,
                        &trace.request,
                        &address,
                        message.ok_or(Error::Invalid)?,
                        grant.as_ref(),
                    )
                    .map_err(failure)?;
                let reader = if let Some(a) = access {
                    match token(&a.connection.token).await {
                        Err(Error::Unavailable) if first => return Ok(Observation::NotDispatched),
                        // What became of the message counts without the access.
                        Err(Error::Unavailable) if self.v2 => None,
                        reader => Some(reader?),
                    }
                } else {
                    None
                };
                let check = access
                    .as_ref()
                    .zip(reader.as_ref())
                    .map(|(a, t)| (&a.store, t));
                // The worker dispatches again only after Notifications itself
                // answered that it holds no receipt for this key.
                let exchange =
                    dispatch_mode(&journal, &trace.key, &[&trace.key, notice.key()], exchange)
                        .await?;
                let recorded = [
                    (trace.key.as_str(), trace.request.as_str()),
                    (notice.key(), notice.digest()),
                ];
                match exchange {
                    Exchange::First => journal
                        .begin(recorded[0], recorded[1], budget)
                        .await
                        .map_err(failure)?,
                    // The same two rows, unchanged and still inside the window.
                    Exchange::Repeat => {
                        for (key, binding) in recorded {
                            journal
                                .attempt(key, binding, exchange, budget)
                                .await
                                .map_err(failure)?;
                        }
                    }
                    Exchange::Lookup => (),
                }
                // A submission receipt can expire while the message is
                // still readable. Its ID is durable even if the first
                // status read failed before the worker saved acceptance.
                let saved = if exchange != Exchange::First {
                    journal
                        .receipt(notice.key(), notice.digest())
                        .await
                        .map_err(failure)?
                } else {
                    None
                };
                let receipt = if let Some(receipt) = saved {
                    if *evidence == Evidence::Accepted {
                        // Recheck current visibility before confirming a
                        // saved acceptance. No delivery report is required.
                        sender
                            .observe(&notice, &receipt, &bearer, check)
                            .await
                            .map_err(failure)?;
                    }
                    receipt
                } else {
                    let receipt = if close {
                        require(accepted.is_none_or(|a| a.binding["trace"] == json!(trace)))?;
                        // Settle the original key. A missing lookup cannot prove prevention.
                        let settled = match sender.settle(&notice, &bearer).await {
                            Err(Failure::Busy(retry_after_seconds)) => {
                                return Ok(Observation::Busy {
                                    retry_after_seconds,
                                })
                            }
                            settled => settled.map_err(failure)?,
                        };
                        let Some(receipt) = settled else {
                            return trace.prevented(&notice, accepted, None);
                        };
                        require(accepted.is_none_or(|a| a.binding["receipt"] == json!(receipt)))?;
                        receipt
                    } else {
                        let answer = match sender.exchange(&notice, &bearer, exchange, check).await
                        {
                            // Nobody gets a link that no longer opens. An earlier
                            // try may have left, so its key is closed first.
                            Err(Failure::InactiveGrant) if self.v2 => {
                                match sender.settle(&notice, &bearer).await {
                                    Ok(Some(receipt)) => Ok(receipt),
                                    Ok(None) => {
                                        let receipt = json!({"prevented":true,
                                            "messageKey":notice.key(),"requestDigest":notice.digest()});
                                        return trace.confirm_notice(
                                            receipt,
                                            json!({"status":"access-ended"}),
                                            announced(&notice, None)?,
                                        );
                                    }
                                    // Closing sends nothing, so it costs no
                                    // attempt and is asked again.
                                    Err(Failure::Unknown | Failure::Unavailable) => {
                                        Err(Failure::Busy(None))
                                    }
                                    Err(error) => Err(error),
                                }
                            }
                            answer => answer,
                        };
                        match answer {
                            Ok(receipt) => receipt,
                            Err(Failure::NoReceipt) if accepted.is_none() => {
                                return Ok(Observation::NoReceipt)
                            }
                            Err(Failure::Refused) => return Ok(Observation::Refused),
                            Err(Failure::NotSent) => return Ok(Observation::NotDispatched),
                            Err(Failure::Busy(retry_after_seconds)) => {
                                return Ok(Observation::Busy {
                                    retry_after_seconds,
                                })
                            }
                            Err(error) => return Err(failure(error)),
                        }
                    };
                    journal
                        .record(notice.key(), notice.digest(), &receipt)
                        .await
                        .map_err(failure)?;
                    receipt
                };
                if *evidence == Evidence::Accepted {
                    let output = json!({"status":"accepted","message":receipt.id()});
                    journal
                        .record(&trace.key, &trace.request, &output)
                        .await
                        .map_err(failure)?;
                    return trace.confirm(receipt, output);
                }
                let binding = json!({"trace":trace,"receipt":receipt});
                require(accepted.is_none_or(|a| a.binding == binding))?;
                let mut view = sender
                    .observe(&notice, &receipt, &bearer, check)
                    .await
                    .map_err(failure)?;
                // Nobody needs a link that no longer opens. When Notifications
                // does not take this back now, the next check asks it again.
                if self.v2
                    && view.progress == Progress::InactiveGrant
                    && view.status == MessageStatus::Queued
                    && sender.withdraw(&receipt, &bearer).await.is_ok()
                {
                    let ended = view.access_ended_at;
                    view = sender
                        .observe(&notice, &receipt, &bearer, check)
                        .await
                        .map_err(failure)?;
                    // An access that has ended never comes back, also when
                    // Document Store gives no answer this time.
                    view.progress = Progress::InactiveGrant;
                    view.access_ended_at = view.access_ended_at.or(ended);
                }
                let ack = Acceptance {
                    binding,
                    created_at: view.accepted_at,
                    due_at: None,
                    // Pin the original send deadline for replay. Only the
                    // owner can say whether the message is still available.
                    available_until: view.expires_at,
                };
                require(accepted.is_none_or(|a| *a == ack))?;
                let status = match view.status {
                    MessageStatus::Failed => "failed",
                    MessageStatus::Expired => "delivery-expired",
                    MessageStatus::Cancelled
                        if self.v2 && view.progress == Progress::InactiveGrant =>
                    {
                        "access-ended"
                    }
                    MessageStatus::Cancelled => "cancelled",
                    MessageStatus::Delivered => "delivered",
                    MessageStatus::Unknown => return Ok(Observation::Unknown),
                    _ => {
                        return Ok(if accepted.is_none() {
                            Observation::Accepted(ack)
                        } else {
                            Observation::Pending
                        })
                    }
                };
                let report = json!({"receipt":receipt,"status":view.status,"dispatch":view.dispatch,"report":view.report,
                    "acceptedAt":view.accepted_at,"expiresAt":view.expires_at,"reportedAt":view.reported_at});
                journal
                    .record(&trace.key, &trace.request, &report)
                    .await
                    .map_err(failure)?;
                if self.v2 {
                    let output = if status == "access-ended" {
                        json!({"status":status})
                    } else {
                        json!({"status":status,"message":receipt.id()})
                    };
                    let access = if matches!(status, "access-ended" | "delivered") {
                        announced(&notice, Some(&view))?
                    } else {
                        None
                    };
                    return trace.confirm_notice(report, output, access);
                }
                if view.status == MessageStatus::Delivered {
                    match view.progress {
                        Progress::Confirmed => (),
                        Progress::InactiveGrant => {
                            return Ok(Observation::DeliveredAccessInactive {
                                evidence: json!({"trace":trace,"receipt":report,"grant":notice.grant_id().ok_or(Error::Invalid)?}),
                            })
                        }
                        _ => return Ok(Observation::Unknown),
                    }
                }
                trace.confirm(report, json!({"status":status,"message":receipt.id()}))
            }
        }
    }
}

/// The access that this message announces, when it had ended or could not be
/// checked. Without a view the message never left.
fn announced(
    notice: &Notice<'_>,
    view: Option<&registry_flow_delivery::notices::Observation>,
) -> Result<Option<Value>> {
    let state = match view.map(|view| view.progress) {
        None | Some(Progress::InactiveGrant) => "ended",
        Some(Progress::Unresolved) => "not-confirmed",
        Some(_) => return Ok(None),
    };
    let grant = notice.grant_id().ok_or(Error::Invalid)?;
    let mut access = json!({"state":state,"grant":grant});
    if let Some(ended) = view.and_then(|view| view.access_ended_at) {
        access["endedAt"] = json!(ended);
    }
    if let Some(sent) = view.and_then(|view| view.sent_at) {
        access["sentAt"] = json!(sent);
    }
    Ok(Some(access))
}

/// The person who applied, as the verified sign-in that started the run names
/// them. The service that filed for them never stands in. A run without a
/// person stops here, before anything leaves.
pub(super) fn applicant(r: &Invocation) -> Result<(ExternalId, ExternalId)> {
    let person = r.protected.get("person").ok_or(Error::Denied)?;
    let person: registry_flow::VerifiedPerson = serde_json::from_value(person.clone())?;
    let id = |value| ExternalId::new(value).map_err(|_may_quote_person| Error::Invalid);
    Ok((id(person.issuer)?, id(person.subject)?))
}

/// The first request of a key, or the same one again.
async fn dispatch_mode(
    journal: &Handoff<'_>,
    parent: &str,
    keys: &[&str],
    mode: Exchange,
) -> Result<Exchange> {
    if mode == Exchange::Lookup {
        return Ok(mode);
    }
    journal.attach(parent, keys).await.map_err(failure)?;
    Ok(if journal.attempted(keys[0]).await.map_err(failure)? {
        Exchange::Repeat
    } else {
        Exchange::First
    })
}

#[async_trait]
impl Owner for Delivery {
    fn migrations(&self) -> &'static [registry_flow::Migration] {
        super::migrations()
    }
    async fn preflight(&self) -> Result<()> {
        let bearer = token(&self.token).await?;
        match &self.task {
            Task::Store { store, .. } => {
                store.check_policy(&bearer).await.map_err(failure)?;
                // A cancel must be able to close what this step has asked for.
                if self.v2 && !store.closes_keys(&bearer).await.map_err(failure)? {
                    return Err(Error::Incompatible);
                }
            }
            Task::Grant {
                store,
                directory,
                check_grant_terms,
                ..
            } => {
                if let Some(directory) = directory {
                    directory.check(
                        &self.resolver,
                        &self.process,
                        &self.settings["selector"],
                        None,
                        self.v2,
                    )?;
                }
                // A lower limit for new grants must not prevent a restart
                // from reading an existing grant. Documents still checks
                // the current policy on every issuance.
                if *check_grant_terms {
                    store.check_policy(&bearer).await.map_err(failure)?;
                }
            }
            Task::Message {
                template,
                directory,
                access,
                ..
            } => directory.check(
                &self.resolver,
                &self.process,
                &self.settings["selector"],
                Some(template.transport()),
                self.v2 && access.is_some(),
            )?,
            Task::Render {
                client, template, ..
            } => template.preflight(client, &bearer).await.map_err(failure)?,
        }
        Ok(())
    }
    async fn access(&self, r: &Invocation) -> Result<()> {
        self.binding(r).await.map(|_| ())
    }
    async fn permits(&self, r: &Invocation) -> bool {
        self.access(r).await.is_ok()
    }
    async fn prepare(&self, r: &Invocation) -> Result<Option<Value>> {
        require(r.protected.get("prepared").is_none())?;
        Ok(Some(serde_json::to_value(self.binding(r).await?.0)?))
    }
    async fn observe(
        &self,
        r: &Invocation,
        mode: Mode,
        accepted: Option<&Acceptance>,
    ) -> Observation {
        let answer = self.attempt(r, mode, accepted).await;
        crate::known_to_format(self.v2, answer.unwrap_or_else(crate::failed_attempt))
    }
}
