// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::contract::FieldTypeSource;
use crate::postgres::compiled_api_name;

pub(crate) struct ProposalTargetRead<'a> {
    pub(super) service: &'a HttpService,
    pub(super) headers: &'a HeaderMap,
    pub(super) claims: &'a VerifiedRequestClaims,
}

impl ProposalTargetRead<'_> {
    /// A named party binds the title reads too. A title is read through the
    /// caller's own Get grant on the target Record type; when that grant
    /// cannot be narrowed to the party, the titled list is refused with
    /// `400 request.acting-for-not-applicable` rather than read unnarrowed.
    pub(crate) fn acting_for_refusal(&self, authorities: &[ProposalAuthority]) -> Option<Response> {
        for authority in authorities {
            if authority.common.acting_for().is_none() {
                continue;
            }
            let Some(action) = self
                .service
                .registry
                .actions()
                .actions
                .iter()
                .find(|action| action.id == authority.common.action_id())
            else {
                continue;
            };
            for input in &action.inputs {
                let FieldTypeSource::Reference { target, .. } = &input.field_type else {
                    continue;
                };
                if self.title_read_narrowable(target, authority.common.access_profile())
                    == Some(false)
                {
                    return Some(super::super::acting_for::acting_for_not_applicable());
                }
            }
        }
        None
    }

    /// `None` when no title read of `entity` runs under `profile`; otherwise
    /// whether that read's Get grant can be narrowed to a named party.
    fn title_read_narrowable(&self, entity: &str, profile: &str) -> Option<bool> {
        let route = self
            .service
            .registry
            .routes()
            .routes
            .iter()
            .find(|route| route.entity_id == entity && route.batch_get_path().is_some())?;
        let options =
            QueryOptions::for_admission(Some(&format!("accessProfile={profile}"))).ok()?;
        let surface =
            authorize_route_with_reason(self.service, route, self.claims, &options).ok()?;
        super::super::metadata::title_fields(self.service, &surface)
            .into_iter()
            .next()?;
        Some(crate::acting_for::grant_supports_acting_for(
            &self.service.registry,
            crate::acting_for::record_target(surface.entity, surface.context.selected_profile()),
        ))
    }

    pub(crate) async fn add_to_page(
        &self,
        page: &mut Value,
        authorities: &[ProposalAuthority],
        correlation: &RequestCorrelation,
        maximum_bytes: usize,
    ) -> Result<(), MutationError> {
        let items = page["items"]
            .as_array_mut()
            .ok_or(MutationError::Unavailable)?;
        let mut bytes_remaining = maximum_bytes;
        for index in 0..items.len() {
            let item = &mut items[index];
            if !self
                .add_targets(item, authorities, correlation, &mut bytes_remaining)
                .await?
            {
                let Some(previous) = index.checked_sub(1) else {
                    return Err(MutationError::Unavailable);
                };
                let cursor = items[previous]["id"].clone();
                items.truncate(index);
                page["nextCursor"] = cursor;
                return Ok(());
            }
        }
        Ok(())
    }

    async fn add_targets(
        &self,
        item: &mut Value,
        authorities: &[ProposalAuthority],
        correlation: &RequestCorrelation,
        bytes_remaining: &mut usize,
    ) -> Result<bool, MutationError> {
        let action_id = item["actionId"]
            .as_str()
            .ok_or(MutationError::Unavailable)?;
        let action = self
            .service
            .registry
            .actions()
            .actions
            .iter()
            .find(|action| action.id == action_id)
            .ok_or(MutationError::Unavailable)?;
        let authority = authorities
            .iter()
            .find(|authority| {
                authority.common.action_id() == action_id
                    && item.get("partyRole") == authority.party.map(|party| json!(party)).as_ref()
            })
            .ok_or(MutationError::Unavailable)?;
        let mut targets = Vec::new();
        let mut reads = Vec::new();
        let mut title_fields = Vec::new();
        for input in &action.inputs {
            let FieldTypeSource::Reference { target, .. } = &input.field_type else {
                continue;
            };
            let Some(id) = item["input"][&input.api_name].as_str() else {
                continue;
            };
            if let Some((request, api_name)) = self.title_read(
                target,
                id,
                authority.common.access_profile(),
                authority.common.acting_for(),
                correlation,
            ) {
                title_fields.push((targets.len(), api_name));
                reads.push(request);
            }
            targets.push(json!({"input":input.id,"recordType":target,"id":id}));
        }
        item["targets"] = json!(targets);
        let bytes = serde_json::to_vec(item)
            .map_err(|_| MutationError::Unavailable)?
            .len()
            + 1;
        let Some(mut remaining) = bytes_remaining.checked_sub(bytes) else {
            return Ok(false);
        };
        let retained = if reads.is_empty() {
            true
        } else {
            self.service
                .records
                .get_many_if(
                    reads,
                    ExactReadSelection(Box::new(|index, record| {
                        let Some(record) = record else {
                            return Ok(true);
                        };
                        let (target_index, field) = title_fields[index];
                        let value: Value = serde_json::from_slice(record.body())
                            .map_err(|_| ReadServiceError::Unavailable)?;
                        let Some(title) = value["data"]["domainData"][field]
                            .as_str()
                            .filter(|title| !title.is_empty())
                        else {
                            return Ok(true);
                        };
                        let target = &mut item["targets"][target_index];
                        let before = serde_json::to_vec(target)
                            .map_err(|_| ReadServiceError::Unavailable)?
                            .len();
                        target["title"] = json!(title);
                        let after = serde_json::to_vec(target)
                            .map_err(|_| ReadServiceError::Unavailable)?
                            .len();
                        let Some(next) = remaining.checked_sub(after - before) else {
                            return Ok(false);
                        };
                        remaining = next;
                        Ok(true)
                    })),
                )
                .await
                .map_err(|_| MutationError::Unavailable)?
        };
        if retained {
            *bytes_remaining = remaining;
        }
        Ok(retained)
    }

    fn title_read(
        &self,
        entity: &str,
        id: &str,
        profile: &str,
        acting_for: Option<Uuid>,
        correlation: &RequestCorrelation,
    ) -> Option<(RecordReadRequest, &str)> {
        let route = self
            .service
            .registry
            .routes()
            .routes
            .iter()
            .find(|route| route.entity_id == entity && route.batch_get_path().is_some())?;
        let options =
            QueryOptions::for_admission(Some(&format!("accessProfile={profile}"))).ok()?;
        let mut surface =
            authorize_route_with_reason(self.service, route, self.claims, &options).ok()?;
        if let Some(party) = acting_for {
            // `acting_for_refusal` refuses the list before any title is read
            // through a grant that cannot be narrowed; never read one unnarrowed.
            if !crate::acting_for::grant_supports_acting_for(
                &self.service.registry,
                crate::acting_for::record_target(
                    surface.entity,
                    surface.context.selected_profile(),
                ),
            ) {
                return None;
            }
            surface.context = surface.context.with_acting_for(Some(party));
            super::super::acting_for::mark_acting_for_bound(party);
        }
        surface
            .context
            .bind_access_attribution(surface.response_entity, self.headers)
            .ok()?;
        let title_field = super::super::metadata::title_fields(self.service, &surface)
            .into_iter()
            .next()?;
        let api_name = compiled_api_name(surface.response_entity, &title_field)?;
        let request = super::super::record_batch_read::exact_request(
            &surface,
            id,
            BTreeSet::from([title_field]),
            correlation,
        );
        Some((request, api_name))
    }
}
