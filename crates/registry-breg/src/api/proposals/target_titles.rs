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
            self.add_targets(item, authorities, correlation).await?;
            let bytes = serde_json::to_vec(item)
                .map_err(|_| MutationError::Unavailable)?
                .len()
                + 1;
            let Some(remaining) = bytes_remaining.checked_sub(bytes) else {
                let Some(previous) = index.checked_sub(1) else {
                    return Err(MutationError::Unavailable);
                };
                let cursor = items[previous]["id"].clone();
                items.truncate(index);
                page["nextCursor"] = cursor;
                return Ok(());
            };
            bytes_remaining = remaining;
        }
        Ok(())
    }

    async fn add_targets(
        &self,
        item: &mut Value,
        authorities: &[ProposalAuthority],
        correlation: &RequestCorrelation,
    ) -> Result<(), MutationError> {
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
            if let Some((request, api_name)) =
                self.title_read(target, id, authority.common.access_profile(), correlation)
            {
                title_fields.push((targets.len(), api_name));
                reads.push(request);
            }
            targets.push(json!({"input":input.id,"recordType":target,"id":id}));
        }
        let maximum_ids = super::super::record_batch_read::MAXIMUM_BATCH_IDS;
        let mut fields = title_fields.into_iter();
        while !reads.is_empty() {
            let count = reads.len().min(maximum_ids);
            let records = self
                .service
                .records
                .get_many(reads.drain(..count).collect())
                .await
                .map_err(|_| MutationError::Unavailable)?;
            if records.len() != count {
                return Err(MutationError::Unavailable);
            }
            for (record, (index, field)) in records.into_iter().zip(fields.by_ref()) {
                let Some(record) = record else { continue };
                let value: Value = serde_json::from_slice(record.body())
                    .map_err(|_| MutationError::Unavailable)?;
                if let Some(title) = value["data"]["domainData"][field]
                    .as_str()
                    .filter(|title| !title.is_empty())
                {
                    targets[index]["title"] = json!(title);
                }
            }
        }
        item["targets"] = json!(targets);
        Ok(())
    }

    fn title_read(
        &self,
        entity: &str,
        id: &str,
        profile: &str,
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
