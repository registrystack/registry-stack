// SPDX-License-Identifier: Apache-2.0
//! Public claims are scoped to their origin. They never assert caller permissions.

use std::collections::BTreeMap;

use serde::Serialize;

use super::{
    any_exact, parse_filters, parse_service_filters, CatalogFilters, Directory, QueryError,
};
use crate::model::{DiscoveryIndex, PublicOperation, ServiceFilters};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ParticipantsResponse<'a> {
    pub catalog_revision: &'a str,
    pub built_at: &'a str,
    pub items: Vec<ParticipantRecord<'a>>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ParticipantRecord<'a> {
    pub origin_id: &'a str,
    pub origin_url: &'a str,
    pub origin_content_digest: &'a str,
    pub origin_fetched_at: &'a str,
    pub participant_id: &'a str,
    pub publisher: &'a str,
    pub service_count: usize,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OperationsResponse<'a> {
    pub catalog_revision: &'a str,
    pub built_at: &'a str,
    pub record_id: &'a str,
    pub service_id: &'a str,
    pub origin_content_digest: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub openapi_digest: Option<&'a str>,
    pub items: &'a [PublicOperation],
}

/// Index positions only. Preserve origin order and avoid copying publisher strings.
pub(super) struct Participant {
    origin: usize,
    first_service: Option<usize>,
    service_count: usize,
}

pub(super) fn group_participants(index: &DiscoveryIndex) -> Vec<Participant> {
    let mut groups = BTreeMap::new();
    for (pos, service) in index.data_services.iter().enumerate() {
        let (_, count) = groups.entry(&service.origin_id).or_insert((pos, 0));
        *count += 1;
    }
    index
        .origins
        .iter()
        .enumerate()
        .filter_map(|(origin, source)| {
            let group = groups.get(&source.origin_id);
            (source.manifest.is_some() || group.is_some()).then(|| Participant {
                origin,
                first_service: group.map(|g| g.0),
                service_count: group.map_or(0, |g| g.1),
            })
        })
        .collect()
}

impl Directory {
    pub fn participants(&self, raw_query: &str) -> Result<ParticipantsResponse<'_>, QueryError> {
        let mut filters = CatalogFilters::default();
        let common = parse_filters(raw_query, Some(&mut filters))?;
        if filters.evidence || filters.data_service || common != ServiceFilters::default() {
            return Err(QueryError::InvalidRequest);
        }
        let mut items = Vec::new();
        for group in self.participant_groups.iter() {
            let origin = &self.index.origins[group.origin];
            let (participant_id, publisher) = if let Some(claim) = &origin.manifest {
                (&claim.participant_id, &claim.publisher)
            } else {
                // Packages built before origin claims carry identity on each service.
                let pos = group.first_service.ok_or(QueryError::InvalidRequest)?;
                let service = &self.index.data_services[pos];
                (&service.participant_id, &service.publisher)
            };
            if any_exact(&filters.origin_id, &origin.origin_id)
                && any_exact(&filters.participant_id, participant_id)
            {
                if items.len() == self.maximum_result_records {
                    return Err(QueryError::ResultBoundExceeded);
                }
                items.push(ParticipantRecord {
                    origin_id: &origin.origin_id,
                    origin_url: &origin.catalog_url,
                    origin_content_digest: &origin.content_digest,
                    origin_fetched_at: &origin.fetched_at,
                    participant_id,
                    publisher,
                    service_count: group.service_count,
                });
            }
        }
        Ok(ParticipantsResponse {
            catalog_revision: &self.index.catalog_revision,
            built_at: &self.index.built_at,
            items,
        })
    }

    pub fn operations(
        &self,
        raw_query: &str,
    ) -> Result<Option<OperationsResponse<'_>>, QueryError> {
        let mut filters = parse_service_filters(raw_query)?;
        let id = filters.record_id.pop().ok_or(QueryError::InvalidRequest)?;
        if filters != ServiceFilters::default() {
            return Err(QueryError::InvalidRequest);
        }
        let index = &self.index;
        let (record_id, service_id, origin_content_digest) = if let Ok(pos) = index
            .data_services
            .binary_search_by(|s| s.record_id.cmp(&id))
        {
            let service = &index.data_services[pos];
            (
                &service.record_id,
                &service.service_id,
                &service.origin_content_digest,
            )
        } else if let Ok(pos) = index.services.binary_search_by(|s| s.record_id.cmp(&id)) {
            let service = &index.services[pos];
            (
                &service.record_id,
                &service.service_id,
                &service.origin_content_digest,
            )
        } else {
            return Ok(None);
        };
        let set = index
            .operation_sets
            .binary_search_by(|s| s.record_id.cmp(&id))
            .ok()
            .map(|pos| &index.operation_sets[pos]);
        let items = set.map_or(&[][..], |set| set.operations.as_slice());
        if items.len() > self.maximum_result_records {
            return Err(QueryError::ResultBoundExceeded);
        }
        Ok(Some(OperationsResponse {
            catalog_revision: &index.catalog_revision,
            built_at: &index.built_at,
            record_id,
            service_id,
            origin_content_digest,
            openapi_digest: set.map(|set| set.openapi_digest.as_str()),
            items,
        }))
    }
}
