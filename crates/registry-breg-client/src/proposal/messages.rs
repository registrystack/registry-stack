// SPDX-License-Identifier: Apache-2.0
use super::*;
use serde_json::json;

const MAX_MESSAGES_PER_SIDE: u16 = 1000;

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BRegProposalMessageSide {
    Party,
    Official,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BRegProposalMessage {
    pub id: String,
    pub from: BRegProposalMessageSide,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub party_role: Option<BRegProposalPartyRole>,
    pub mine: bool,
    pub sent_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BRegProposalMessages {
    pub count: u16,
    pub unread: u16,
    /// The read position that produced `unread`, supplied by review-context batches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reader_side: Option<BRegProposalMessageSide>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sent_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub items: Option<Vec<BRegProposalMessage>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub links: BTreeMap<String, BRegProposalLink>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BRegProposalMessagePage {
    pub items: Vec<BRegProposalMessage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    /// The thread's links, with the write's current condition.
    pub links: BTreeMap<String, BRegProposalLink>,
}

pub enum BRegProposalMessageTarget<'a> {
    Proposal(&'a BRegProposal),
    Review {
        binding: &'a BRegProposalReviewBinding,
        document: &'a BRegProposalReviewDocument,
    },
}

pub enum BRegProposalMessageOutcome {
    Proposal(Box<BRegProposal>),
    Review(Box<BRegProposalReviewDocument>),
    /// The thread alone: the answer to a reviewer without Get while no
    /// review context is readable, between rounds or after the Action
    /// changed.
    Thread(Box<BRegProposalMessages>),
    /// Mark Read completed without a caller-visible response document.
    NoContent,
}

impl BRegProposal {
    pub fn messages(&self) -> Option<&BRegProposalMessages> {
        self.messages.as_ref()
    }
}

/// The server's text rule: no control character but a line break or tab
/// (a carriage return only before a line feed), and no character that
/// reorders text or does not display.
pub(super) fn valid_text(text: &str) -> bool {
    let mut characters = text.chars().peekable();
    while let Some(character) = characters.next() {
        let allowed = match character {
            '\r' => characters.peek() == Some(&'\n'),
            '\n' | '\t' => true,
            _ => {
                !character.is_control()
                    && !matches!(
                        character,
                        '\u{061C}'
                            | '\u{200B}'..='\u{200F}'
                            | '\u{2028}'..='\u{202E}'
                            | '\u{2060}'..='\u{2064}'
                            | '\u{2066}'..='\u{2069}'
                            | '\u{FEFF}'
                            | '\u{E0000}'..='\u{E007F}'
                    )
            }
        };
        if !allowed {
            return false;
        }
    }
    !text.trim().is_empty() && text.len() <= 2000
}

fn valid_items(items: &[BRegProposalMessage], maximum: usize) -> bool {
    let mut ids = std::collections::BTreeSet::new();
    items.len() <= maximum
        && items.iter().all(|message| {
            canonical_proposal_id(&message.id)
                && ids.insert(&message.id)
                && proposal_instant(&message.sent_at).is_some()
                && (message.from == BRegProposalMessageSide::Party) == message.party_role.is_some()
                && message.text.as_deref().is_none_or(valid_text)
        })
}

pub(super) fn valid_thread(thread: &BRegProposalMessages, id: &str, revision: u64) -> bool {
    thread.count <= 2 * MAX_MESSAGES_PER_SIDE
        && thread.unread <= MAX_MESSAGES_PER_SIDE
        && thread.unread <= thread.count
        && thread
            .last_sent_at
            .as_deref()
            .is_none_or(|value| proposal_instant(value).is_some())
        && thread
            .items
            .as_ref()
            .is_none_or(|items| items.len() <= usize::from(thread.count) && valid_items(items, 20))
        && thread
            .links
            .iter()
            .all(|(name, link)| valid_thread_link(name, link, id, revision))
}

pub(super) fn links_match_profile(document: &BRegProposalReviewDocument, profile: &str) -> bool {
    document.context.messages.as_ref().is_none_or(|thread| {
        thread
            .links
            .values()
            .all(|link| link.access_profile == profile)
    })
}

fn valid_thread_link(name: &str, link: &BRegProposalLink, id: &str, revision: u64) -> bool {
    let (method, tail, keyed) = match name {
        "message" => ("POST", "", true),
        "markRead" => ("POST", "/read", false),
        "list" => ("GET", "", false),
        _ => return false,
    };
    identifier(&link.access_profile)
        && link.method == method
        && link.operation == "message"
        && link.path == format!("/v1/proposals/{id}/messages{tail}")
        && (if keyed {
            valid_condition(link.if_match.as_deref())
        } else {
            link.if_match.is_none()
        })
        && link
            .availability
            .as_ref()
            .is_some_and(|value| valid_availability_pair(value, revision))
}

impl<'a> BRegProposalMessageTarget<'a> {
    fn identity(&self) -> (&str, &str, u64) {
        match self {
            Self::Proposal(value) => (&value.id, &value.action_id, value.revision),
            Self::Review { document, .. } => (&document.id, &document.action_id, document.revision),
        }
    }

    fn link(
        &self,
        source: &str,
        operation: &str,
    ) -> Result<&BRegProposalLink, BaseRegistryClientError> {
        match self {
            Self::Proposal(value) if value.source.as_deref() == Some(source) => value
                .messages()
                .and_then(|thread| thread.links.get(operation)),
            Self::Review { binding, document }
                if binding.source == source
                    && binding.action == document.action_id
                    && binding.operation == "get-review-context"
                    && canonical_proposal_id(&document.id)
                    && valid_review_document(document, true, false) =>
            {
                document
                    .context
                    .messages
                    .as_ref()
                    .and_then(|thread| thread.links.get(operation))
                    .filter(|link| link.access_profile == binding.profile)
            }
            _ => None,
        }
        .ok_or_else(refusal)
    }
}

impl BaseRegistryClient {
    pub async fn send_proposal_message(
        &self,
        target: BRegProposalMessageTarget<'_>,
        text: &str,
        key: &BRegIdempotencyKey,
    ) -> Result<BRegComplete<BRegProposalMessageOutcome>, BaseRegistryClientError> {
        if !valid_text(text) {
            return Err(refusal());
        }
        self.proposal_message_command(target, "message", json!({"text":text}), Some(key))
            .await
    }

    pub async fn mark_proposal_messages_read(
        &self,
        target: BRegProposalMessageTarget<'_>,
        through: &str,
    ) -> Result<BRegComplete<BRegProposalMessageOutcome>, BaseRegistryClientError> {
        if !canonical_proposal_id(through) {
            return Err(refusal());
        }
        self.proposal_message_command(target, "markRead", json!({"through":through}), None)
            .await
    }

    pub async fn list_proposal_messages(
        &self,
        target: BRegProposalMessageTarget<'_>,
        cursor: Option<&str>,
        limit: u8,
    ) -> Result<BRegComplete<BRegProposalMessagePage>, BaseRegistryClientError> {
        if !(1..=50).contains(&limit)
            || cursor.is_some_and(|value| cursor_position(value).is_none())
        {
            return Err(refusal());
        }
        let source = self.source_binding();
        let link = target.link(&source, "list")?;
        let mut query = vec![
            ("accessProfile".into(), link.access_profile.clone()),
            ("limit".into(), limit.to_string()),
        ];
        if let Some(cursor) = cursor {
            query.push(("cursor".into(), cursor.into()));
        }
        let result = self
            .proposal_list_exchange(&link.path, &query, ProblemContext::ProposalThreadList)
            .await?;
        let invalid = || {
            BaseRegistryClientError::protocol(
                200,
                BRegProtocolFailure::Body,
                Some(result.metadata.trace_id().clone()),
            )
        };
        let page: BRegProposalMessagePage =
            response::decode(result.value.as_bytes(), response::message_page)
                .map_err(|_| invalid())?;
        let (id, _, _) = target.identity();
        let observed = page
            .links
            .values()
            .filter_map(|item| item.availability.as_ref())
            .map(|availability| availability.observed_revision)
            .collect::<std::collections::BTreeSet<_>>();
        if !valid_items(&page.items, usize::from(limit))
            || page.links.iter().any(|(name, item)| {
                item.access_profile != link.access_profile
                    || !item.availability.as_ref().is_some_and(|availability| {
                        availability.observed_revision != 0
                            && valid_thread_link(name, item, id, availability.observed_revision)
                    })
            })
            || observed.len() > 1
            || page.next_cursor.as_deref().is_some_and(|next| {
                cursor_position(next).is_none()
                    || page.items.len() != usize::from(limit)
                    || cursor.is_some_and(|prior| cursor_position(next) >= cursor_position(prior))
            })
        {
            return Err(invalid());
        }
        Ok(BRegComplete {
            value: page,
            metadata: result.metadata,
        })
    }

    async fn proposal_message_command(
        &self,
        target: BRegProposalMessageTarget<'_>,
        operation: &str,
        body: Value,
        key: Option<&BRegIdempotencyKey>,
    ) -> Result<BRegComplete<BRegProposalMessageOutcome>, BaseRegistryClientError> {
        let source = self.source_binding();
        let link = target.link(&source, operation)?;
        if let Some(availability) = link.availability.as_ref().filter(|value| !value.available) {
            return Err(unavailable(availability));
        }
        let (id, action, prior) = target.identity();
        let request = serde_json::to_vec(&body).map_err(|_| refusal())?;
        let response = if operation == "markRead" {
            let result = self.proposal_mark_read_exchange(link, request).await?;
            let Some(value) = result.value else {
                return Ok(BRegComplete {
                    value: BRegProposalMessageOutcome::NoContent,
                    metadata: result.metadata,
                });
            };
            BRegComplete {
                value,
                metadata: result.metadata,
            }
        } else {
            self.proposal_exchange(link, Some(request), key).await?
        };
        let invalid = || {
            BaseRegistryClientError::protocol(
                200,
                BRegProtocolFailure::Body,
                Some(response.metadata.trace_id().clone()),
            )
        };
        let valid_revision = |revision| {
            if key.is_some() {
                Some(revision) == prior.checked_add(1)
            } else {
                revision >= prior
            }
        };
        let text = body.get("text").and_then(Value::as_str);
        let matches_outcome = |thread: &BRegProposalMessages| {
            text.is_none_or(|text| {
                thread
                    .items
                    .as_ref()
                    .and_then(|items| items.first())
                    .is_some_and(|entry| entry.mine && entry.text.as_deref() == Some(text))
            })
        };
        let document =
            crate::strict_json::from_slice(response.value.as_bytes()).map_err(|_| invalid())?;
        let proposal_reply =
            |action_revision: &str, submission_version, effect_digest: Option<&str>| {
                let bytes = response.value.as_bytes();
                let current = if key.is_some() {
                    BRegProposal::from_response(bytes)
                } else {
                    BRegProposal::from_current_response(bytes)
                }
                .map_err(|_| invalid())?;
                if current.id != id
                    || current.action_id != action
                    || !valid_revision(current.revision)
                    || key.is_some()
                        && (current.action_revision != action_revision
                            || current.submission_version != submission_version
                            || current.effect_digest.as_deref() != effect_digest)
                    || current
                        .messages
                        .as_ref()
                        .is_none_or(|thread| !matches_outcome(thread))
                    || current.discloses_application_actor()
                {
                    return Err(invalid());
                }
                current
                    .bind_profile(source.clone(), &link.access_profile)
                    .map(Box::new)
                    .map(BRegProposalMessageOutcome::Proposal)
                    .map_err(|_| invalid())
            };
        let value = match target {
            BRegProposalMessageTarget::Proposal(prior) => proposal_reply(
                &prior.action_revision,
                prior.submission_version,
                prior.effect_digest.as_deref(),
            )?,
            BRegProposalMessageTarget::Review {
                document: prior, ..
            } => {
                let proposal = proposal_reply(
                    &prior.action_revision,
                    prior.submission_version,
                    Some(&prior.effect_digest),
                )
                .ok();
                let review = (|| {
                    let current: BRegProposalReviewDocument =
                        response::decode_value(document.clone(), response::review_context).ok()?;
                    if current.id != id
                        || current.action_id != action
                        || !valid_revision(current.revision)
                        || key.is_some()
                            && (current.action_revision != prior.action_revision
                                || current.submission_version != prior.submission_version
                                || current.effect_digest != prior.effect_digest
                                || current.subject != prior.subject)
                        || current.context.messages.as_ref().is_none_or(|thread| {
                            !matches_outcome(thread)
                                || thread
                                    .links
                                    .values()
                                    .any(|item| item.access_profile != link.access_profile)
                        })
                        || !valid_review_document(&current, true, false)
                        || !current.context.asks.is_empty()
                    {
                        return None;
                    }
                    Some(BRegProposalMessageOutcome::Review(Box::new(current)))
                })();
                let thread = (|| {
                    let thread: BRegProposalMessages =
                        response::decode_value(document, response::thread).ok()?;
                    let observed = thread
                        .links
                        .values()
                        .filter_map(|item| item.availability.as_ref())
                        .map(|availability| availability.observed_revision)
                        .collect::<std::collections::BTreeSet<_>>();
                    if !matches_outcome(&thread)
                        || observed.len() != 1
                        || observed.iter().any(|revision| !valid_revision(*revision))
                        || !valid_thread(&thread, id, observed.into_iter().next().unwrap_or(0))
                        || thread
                            .links
                            .values()
                            .any(|item| item.access_profile != link.access_profile)
                    {
                        return None;
                    }
                    Some(BRegProposalMessageOutcome::Thread(Box::new(thread)))
                })();
                // Additive fields can look like members of another reply.
                // Only a fully validated and correlated view can disambiguate.
                match (proposal, review, thread) {
                    (Some(value), None, None)
                    | (None, Some(value), None)
                    | (None, None, Some(value)) => value,
                    _ => return Err(invalid()),
                }
            }
        };
        Ok(BRegComplete {
            value,
            metadata: response.metadata,
        })
    }
}

fn cursor_position(value: &str) -> Option<i64> {
    value
        .parse::<i64>()
        .ok()
        .filter(|position| *position > 0 && position.to_string() == value)
}
