// SPDX-License-Identifier: Apache-2.0
use super::*;
use binding::proof;
use registry_flow_delivery::{
    delivery::{Approval, Refusal},
    documents::{AccessRequest, ContentRef, Grant, Ready, Render, Reservation, Status},
    notices::{Notice, Progress},
};
use registry_notifications_client::MessageStatus;
use registry_review_protocol::ReviewCreateRequest;

pub(super) enum Command<'a> {
    Review(Box<ReviewCreateRequest>),
    Render(Render<'a>),
    Store(Render<'a>, Box<Reservation>),
    Grant(Box<AccessRequest>),
    Message(Box<Message>),
}

pub(super) enum Message {
    Ready(Approval, Box<Grant>),
    Refused(Refusal),
}

impl Message {
    /// The credential that a notice about a document checks its access with.
    async fn reader(&self, owner: &Delivery) -> Result<Option<BearerToken>> {
        Ok(match self {
            Self::Ready(..) => Some(token(&owner.grant_token).await?),
            Self::Refused(_) => None,
        })
    }

    fn notice<'a>(
        &'a self,
        owner: &Delivery,
        r: &Invocation,
        reader: Option<&BearerToken>,
    ) -> Result<Notice<'a>> {
        let run = r.run.to_string();
        let effect = owner.effect(&run, &r.operation_key, NOTICE)?;
        match self {
            Self::Ready(approval, grant) => {
                let reader = reader.ok_or(Error::Denied)?;
                owner.ready.ready(effect, approval, grant, reader)
            }
            Self::Refused(refusal) => owner.refused.refusal(effect, refusal),
        }
        .map_err(failure)
    }
}

impl Command<'_> {
    pub(super) async fn digest(&self, owner: &Delivery, r: &Invocation) -> Result<String> {
        let value = match self {
            Self::Review(_) => return Err(Error::Invalid),
            Self::Render(cmd) => cmd.digest(),
            Self::Store(_, cmd) => cmd.digest(),
            Self::Grant(cmd) => cmd.digest(),
            Self::Message(message) => {
                let reader = message.reader(owner).await?;
                return Ok(message.notice(owner, r, reader.as_ref())?.digest().into());
            }
        };
        Ok(value.into())
    }
}

fn content_output(render: &Render<'_>, content: &ContentRef) -> Value {
    json!({"status":"rendered","content":render.key(),"digest":content.digest(),
        "length":content.length(),"mediaType":"pdf"})
}

fn ready_output(ready: &Ready) -> Value {
    json!({"status":"ready","document":ready.document(),"version":ready.version()})
}

fn grant_output(grant: &Grant) -> Result<Value> {
    Ok(json!({"status":"active","grant":grant.id(),"expiry":grant.expires_at().map_err(failure)?}))
}

pub(super) fn check_call(
    r: &Invocation,
    mut settings: Value,
    values: Value,
    predecessors: usize,
) -> Result<()> {
    settings["step"] = json!(r.step);
    settings["operation"] = json!(r.operation);
    settings["values"] = values;
    require(
        r.call == settings
            && r.protected["steps"].as_object().is_some_and(|s| {
                if r.protected.get("producer").is_none() {
                    return s.len() == predecessors;
                }
                s.values()
                    .filter(|v| {
                        matches!(
                            v["operation"].as_str(),
                            Some(REVIEW | RENDER | STORE | GRANT | NOTICE)
                        )
                    })
                    .count()
                    == predecessors
            }),
    )
}

pub(super) fn check_message(
    r: &Invocation,
    template: &str,
    version: &str,
    values: Value,
    prior: usize,
    selector: Option<&str>,
) -> Result<()> {
    let mut settings = json!({"sender":"counter","template":template,"version":version,
        "locale":"en","evidence":"delivered"});
    if let Some(selector) = selector {
        settings["selector"] = json!(selector);
    }
    check_call(r, settings, values, prior)
}

impl DocumentOwner {
    pub(super) fn command<'a>(
        &'a self,
        r: &Invocation,
        input: &Admission,
        bound: &Bound,
        contact: Recipient,
    ) -> Result<Command<'a>> {
        if r.operation == REVIEW {
            input.check_review(r, &self.office)?;
            let submission = self.office.submission(r, input, &r.operation_key)?;
            return Ok(Command::Review(Box::new(submission)));
        }
        let (reviewed, decision) = self.reviewed(r, input, bound, contact)?;
        let start = &input.start;
        let approval = match reviewed {
            Reviewed::Approved(approval) => approval,
            Reviewed::Refused(refusal) => {
                require(r.operation == NOTICE)?;
                check_message(
                    r,
                    "refused",
                    "1",
                    json!({"contact":start.contact,
                    "reason":decision["publicReason"]}),
                    1,
                    None,
                )?;
                return Ok(Command::Message(Box::new(Message::Refused(refusal))));
            }
        };
        let run = r.run.to_string();
        let effect = self.delivery.effect(&run, &r.operation_key, &r.operation)?;
        if r.operation == RENDER {
            check_call(
                r,
                json!({"template":"certificate","version":"2","documentType":"certificate"}),
                json!({"issuedAt":decision["completedAt"],"name":start.name}),
                1,
            )?;
            return self
                .certificate
                .prepare(effect, &approval)
                .map(Command::Render)
                .map_err(failure);
        }
        self.delivery.custody(
            r,
            bound,
            approval,
            RecipientRoute::Applicant(start),
            std::slice::from_ref(&self.certificate),
        )
    }
}

pub(super) enum RecipientRoute<'a> {
    Applicant(&'a registry_flow::DocumentStart),
    Counter {
        application: &'a str,
        selector: Option<&'a str>,
    },
}

impl RecipientRoute<'_> {
    pub(super) fn bound(&self, original: &Bound) -> Result<Bound> {
        match self {
            Self::Counter {
                selector: Some(selector),
                ..
            } => digest(&(original, selector)),
            _ => Ok(original.clone()),
        }
    }
}

impl Delivery {
    pub(super) fn custody<'a>(
        &'a self,
        r: &Invocation,
        bound: &Bound,
        approval: Approval,
        route: RecipientRoute<'_>,
        templates: &'a [DocumentTemplate],
    ) -> Result<Command<'a>> {
        let run = r.run.to_string();
        let effect = self.effect(&run, &r.operation_key, &r.operation)?;
        let make = proof::<ContentRef>(r, bound, RENDER)?;
        let original = self.effect(&run, &make.trace.key, RENDER)?;
        let mut matches = templates
            .iter()
            .filter_map(|template| template.prepare(original, &approval).ok())
            .filter(|command| command.digest() == make.trace.digest);
        let render = matches.next().ok_or(Error::Invalid)?;
        require(matches.next().is_none())?;
        let content = make.receipt;
        render.validate_reference(&content).map_err(failure)?;
        require(
            render.digest() == make.trace.digest
                && *make.output == content_output(&render, &content),
        )?;
        if r.operation == STORE {
            check_call(
                r,
                json!({"policy":"issued_certificates","custodian":"office"}),
                json!({"content":render.key(),"digest":content.digest(),"length":content.length(),"mediaType":"pdf"}),
                2,
            )?;
            let reservation = self
                .store
                .prepare_reservation(effect, &approval, &content)
                .map_err(failure)?;
            return Ok(Command::Store(render, Box::new(reservation)));
        }
        let stored = proof::<Ready>(r, bound, STORE)?;
        let reservation = self
            .store
            .prepare_reservation(
                self.effect(&run, &stored.trace.key, STORE)?,
                &approval,
                &content,
            )
            .map_err(failure)?;
        let ready = stored.receipt;
        require(
            ready.holds(&content)
                && reservation.digest() == stored.trace.digest
                && *stored.output == ready_output(&ready),
        )?;
        let mut grant_settings = json!({"granteeKind":"human","expiryHours":"48"});
        let mut grant_values = json!({"document":ready.document(),"version":ready.version()});
        let mut notice_values = json!({"document":ready.document()});
        let selector = match &route {
            RecipientRoute::Applicant(start) => {
                grant_values["recipient"] = json!(start.recipient);
                if let Some(issuer) = &start.recipient_sign_in_issuer {
                    grant_values["recipientSignInIssuer"] = json!(issuer);
                }
                notice_values["contact"] = json!(start.contact);
                None
            }
            RecipientRoute::Counter {
                application,
                selector,
            } => {
                let selected = selector.ok_or(Error::Invalid)?;
                grant_settings["selector"] = json!(selected);
                grant_values["application"] = json!(application);
                notice_values["application"] = json!(application);
                Some(selected)
            }
        };
        if r.operation == GRANT {
            check_call(r, grant_settings, grant_values, 3)?;
            let cmd = self
                .store
                .prepare_grant(effect, &approval, &ready)
                .map_err(failure)?;
            return Ok(Command::Grant(Box::new(cmd)));
        }
        require(r.operation == NOTICE)?;
        let access = proof::<Grant>(r, &route.bound(bound)?, GRANT)?;
        let grant_op = self
            .store
            .prepare_grant(
                self.effect(&run, &access.trace.key, GRANT)?,
                &approval,
                &ready,
            )
            .map_err(failure)?;
        require(
            access.receipt.covers(&ready)
                && grant_op.digest() == access.trace.digest
                && *access.output == grant_output(&access.receipt)?,
        )?;
        check_message(r, "ready", "2", notice_values, 4, selector)?;
        Ok(Command::Message(Box::new(Message::Ready(
            approval,
            Box::new(access.receipt),
        ))))
    }
}

impl Delivery {
    pub(super) async fn dispatch(
        &self,
        r: &Invocation,
        mode: Mode,
        accepted: Option<&Acceptance>,
        trace: Trace,
        command: Command<'_>,
    ) -> Result<Observation> {
        require(accepted.is_none() || r.operation == NOTICE)?;
        let exchange = || match mode {
            Mode::Dispatch if accepted.is_none() => Ok(Exchange::First),
            Mode::Lookup => Ok(Exchange::Lookup),
            _ => Err(Error::Invalid),
        };
        let db = self.database.protected_session().await?;
        let journal = Handoff::new(&db);
        match command {
            Command::Render(render) => {
                let mode = exchange()?;
                let bearer = token(&self.document_generation_token).await?;
                if mode == Exchange::First {
                    journal
                        .attach(&trace.key, &[render.key()])
                        .await
                        .map_err(failure)?;
                }
                let content = journal
                    .render(&render, &self.document_generation, &bearer, mode)
                    .await
                    .map_err(failure)?;
                let output = content_output(&render, &content);
                Ok(trace.confirm(&content, output))
            }
            Command::Store(render, reservation) => {
                let bearer = token(&self.store_token).await?;
                let status = if mode == Mode::ResumeUpload {
                    journal
                        .resume_upload(&render, &reservation, &self.store, &bearer, self.budget)
                        .await
                } else {
                    let exchange = exchange()?;
                    if exchange == Exchange::First {
                        journal
                            .attach(&trace.key, &[reservation.key(), reservation.upload_key()])
                            .await
                            .map_err(failure)?;
                    }
                    journal
                        .store(
                            &render,
                            &reservation,
                            &self.store,
                            &bearer,
                            exchange,
                            self.budget,
                        )
                        .await
                }
                .map_err(failure)?;
                Ok(match status {
                    Status::Ready(ready) => trace.confirm(&ready, ready_output(&ready)),
                    Status::Rejected => trace.confirm(
                        &json!({"reservation":reservation.key(),
                        "upload":reservation.upload_key()}),
                        json!({"status":"rejected"}),
                    ),
                    Status::Pending => Observation::Pending,
                    Status::AwaitingContent if mode == Mode::Lookup => Observation::UploadRequired,
                    Status::AwaitingContent | Status::Removed => Observation::Unknown,
                })
            }
            Command::Grant(cmd) => {
                let mode = exchange()?;
                let bearer = token(&self.grant_token).await?;
                if mode == Exchange::First {
                    journal
                        .attach(&trace.key, &[cmd.key()])
                        .await
                        .map_err(failure)?;
                }
                let grant = journal
                    .grant(&cmd, &self.store, &bearer, mode, self.budget)
                    .await;
                let grant = match grant {
                    Ok(grant) => grant,
                    Err(Failure::SignInIssuerMissing) => {
                        return Ok(Observation::RecipientSignInMissing)
                    }
                    Err(Failure::SignInIssuerChanged) => {
                        return Ok(Observation::RecipientSignInChanged)
                    }
                    Err(error) => return Err(failure(error)),
                };
                Ok(trace.confirm(&grant, grant_output(&grant)?))
            }
            Command::Message(message) => {
                let mode = exchange()?;
                let reader = message.reader(self).await?;
                let notice = message.notice(self, r, reader.as_ref())?;
                self.message(&journal, mode, accepted, trace, &notice, reader.as_ref())
                    .await
            }
            Command::Review(_) => Err(Error::Invalid),
        }
    }

    /// The queued receipt and the subsequent report are independent facts.
    /// Retain both, including late delivery after access has been revoked.
    async fn message(
        &self,
        journal: &Handoff<'_>,
        mode: Exchange,
        accepted: Option<&Acceptance>,
        trace: Trace,
        notice: &Notice<'_>,
        reader: Option<&BearerToken>,
    ) -> Result<Observation> {
        let bearer = token(&self.message_token).await?;
        let access = reader.map(|token| (&self.store, token));
        let saved = if mode == Exchange::First {
            journal
                .attach(&trace.key, &[&trace.key, notice.key()])
                .await
                .map_err(failure)?;
            journal
                .attempt(&trace.key, &trace.digest, mode, self.budget)
                .await
                .map_err(failure)?;
            journal
                .attempt(notice.key(), notice.digest(), mode, self.budget)
                .await
                .map_err(failure)?;
            None
        } else {
            // The submission receipt may expire before the message.
            // Recover its ID even if the first status read was lost.
            journal
                .receipt(notice.key(), notice.digest())
                .await
                .map_err(failure)?
        };
        let queued = if let Some(queued) = saved {
            queued
        } else {
            let queued = self
                .sender
                .exchange(notice, &bearer, mode, access)
                .await
                .map_err(failure)?;
            journal
                .record(notice.key(), notice.digest(), &queued)
                .await
                .map_err(failure)?;
            queued
        };
        let binding = json!({"trace":trace,"receipt":queued});
        require(accepted.is_none_or(|prior| prior.binding == binding))?;
        let observed = self
            .sender
            .observe(notice, &queued, &bearer, access)
            .await
            .map_err(failure)?;
        let acknowledgement = Acceptance {
            binding,
            created_at: observed.accepted_at,
            due_at: None,
            available_until: observed.expires_at,
        };
        require(accepted.is_none_or(|prior| *prior == acknowledgement))?;
        let status = observed.status;
        let terminal = matches!(
            status,
            MessageStatus::Delivered
                | MessageStatus::Failed
                | MessageStatus::Expired
                | MessageStatus::Cancelled
        );
        let receipt = json!({"message":queued.id(),"status":status,"acceptedAt":observed.accepted_at,
            "reportedAt":observed.reported_at});
        if terminal {
            journal
                .record(&trace.key, &trace.digest, &receipt)
                .await
                .map_err(failure)?;
        }
        match observed.progress {
            Progress::Confirmed
                if status == MessageStatus::Delivered && observed.reported_at.is_some() =>
            {
                Ok(trace.confirm(
                    &receipt,
                    json!({"status":"delivered","message":queued.id()}),
                ))
            }
            Progress::Waiting | Progress::InactiveGrant if !terminal => Ok(if accepted.is_none() {
                Observation::Accepted(acknowledgement)
            } else {
                Observation::Pending
            }),
            Progress::InactiveGrant
                if status == MessageStatus::Delivered && observed.reported_at.is_some() =>
            {
                let grant = notice.grant_id().ok_or(Error::Invalid)?;
                Ok(Observation::DeliveredAccessInactive {
                    evidence: json!({"trace":trace,"receipt":receipt,"grant":grant}),
                })
            }
            Progress::InactiveGrant => Err(Error::Denied),
            Progress::Unresolved => Ok(Observation::Unknown),
            _ => Err(Error::Invalid),
        }
    }
}
