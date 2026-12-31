// SPDX-License-Identifier: Apache-2.0

//! A direct call from a page carries Session's Flow credential. Flow checks
//! the signed caller against the approved flow and the owner of the run.

use super::{
    random_call_id, random_hex, CallContextCall, CallContextDetails, CallContextPerson,
    CallContextSigningInput, Checker, ContextSigningFailure, Decision, Grants, Instant, Method,
    ModuleConfig, SessionKey, View, MAX_CALL_CONTEXT_LIFETIME_SECS,
};

pub(super) fn route(module: &ModuleConfig, original: &str, method: &Method) -> bool {
    let (path, query) = original
        .split_once('?')
        .map_or((original, None), |(path, query)| (path, Some(query)));
    let Some(path) = path.strip_prefix(module.prefix.trim_end_matches('/')) else {
        return false;
    };
    let segment = |text: &str| !text.is_empty() && !text.contains(['/', '%', '#']);
    match *method {
        Method::POST => {
            query.is_none()
                && path
                    .strip_prefix("/v1/flows/")
                    .and_then(|path| path.strip_suffix("/runs"))
                    .is_some_and(segment)
        }
        Method::GET if path == "/v1/runs" => query.is_none_or(|query| {
            query
                .strip_prefix("cursor=")
                .is_some_and(|cursor| !cursor.contains(['&', '#', ';']))
        }),
        Method::GET => query.is_none() && path.strip_prefix("/v1/runs/").is_some_and(segment),
        _ => false,
    }
}

impl<G: Grants> Checker<G> {
    pub(super) async fn flow_page(
        &self,
        module: &ModuleConfig,
        key: &SessionKey,
        live: &View,
        deadline: Instant,
    ) -> Result<Decision, Decision> {
        let audience = self
            .module_audience_for(module, live)
            .ok_or(Decision::Refused)?;
        if live.acting_for.is_some() {
            return Err(Decision::ActingForUnsupported);
        }
        let inner = &self.inner;
        let journal = inner.journal.as_ref().ok_or(Decision::Unavailable)?;
        let person = journal
            .person_at(&live.issuer, &live.subject)
            .map_err(|_pseudonym_failure| Decision::Unavailable)?;
        crate::public::App::<G>::admit(&inner.per_person, &person)
            .await
            .map_err(|wait| Decision::RateLimited {
                retry_after: wait.as_secs() + u64::from(wait.subsec_nanos() > 0),
            })?;
        let authorization = inner
            .service_tokens
            .as_ref()
            .ok_or(Decision::Unavailable)?
            .page_token(module.id.as_str(), audience, journal, deadline)
            .await
            .ok_or(Decision::Unavailable)?;
        let current = self.current_person(key, live).await?;
        let person_roles = self.person_roles(key, &current, audience, deadline).await?;
        let issued_at = inner.store.clock().wall_now().unix_timestamp();
        let expires_at = issued_at
            .checked_add(MAX_CALL_CONTEXT_LIFETIME_SECS)
            .ok_or(Decision::Internal)?;
        let input = CallContextSigningInput {
            call_id: random_call_id().map_err(|_call_id_randomness| Decision::Unavailable)?,
            audience: audience.to_owned(),
            call: CallContextCall::DirectPageWithRoles {
                person: CallContextPerson {
                    sign_in_issuer: current.issuer,
                    subject: current.subject,
                    sign_in: current.kind,
                },
                person_roles,
            },
        };
        let details = CallContextDetails {
            context_id: Some(
                random_hex(16).map_err(|_context_id_randomness| Decision::Unavailable)?,
            ),
            sign_in_external: Some(current.external),
            product_issuer: Some(inner.config.issuer.id.to_string()),
        };
        let context = self
            .sign_call_context(
                "a page call to Flow was refused",
                (&input, &details),
                &authorization,
                issued_at,
                expires_at,
            )
            .await
            .map_err(|error| match error {
                ContextSigningFailure::Unavailable => Decision::Unavailable,
                ContextSigningFailure::Internal => Decision::Internal,
            })?;
        Ok(Decision::AllowFlowPage {
            authorization,
            context,
        })
    }
}
