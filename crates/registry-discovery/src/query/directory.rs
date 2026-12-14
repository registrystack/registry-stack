// SPDX-License-Identifier: Apache-2.0
//! Public claims are scoped to their origin. They never assert caller permissions.

use std::collections::BTreeMap;

use serde::Serialize;

use super::{
    any_exact, any_exact_opt, parse_filters, parse_service_filters, CatalogFilters, Directory,
    QueryError,
};
use crate::model::{DiscoveryIndex, OriginKind, PublicOperation, ServiceFilters};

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
    pub source_kind: OriginKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publisher: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publisher_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publisher_language: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub participant_id: Option<&'a str>,
    pub service_count: usize,
    pub dataset_count: usize,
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
    pub contract_url: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub openapi_digest: Option<&'a str>,
    pub items: &'a [PublicOperation],
}

/// Index positions only. Preserve origin order and avoid copying publisher strings.
pub(super) struct Participant {
    origin: usize,
    service_count: usize,
    dataset_count: usize,
}

pub(super) fn group_participants(index: &DiscoveryIndex) -> Vec<Participant> {
    let mut service_counts = BTreeMap::new();
    for service in &index.data_services {
        *service_counts
            .entry(service.origin_id.as_str())
            .or_insert(0) += 1;
    }
    let mut dataset_counts = BTreeMap::new();
    for dataset in &index.dsp_datasets {
        *dataset_counts
            .entry(dataset.origin_id.as_str())
            .or_insert(0) += 1;
    }
    index
        .origins
        .iter()
        .enumerate()
        .filter(|(_, source)| matches!(source.effective_kind(), OriginKind::Dcat | OriginKind::Dsp))
        .map(|(origin, source)| Participant {
            origin,
            service_count: service_counts
                .get(source.origin_id.as_str())
                .copied()
                .unwrap_or(0),
            dataset_count: dataset_counts
                .get(source.origin_id.as_str())
                .copied()
                .unwrap_or(0),
        })
        .collect()
}

impl Directory {
    pub fn participants(&self, raw_query: &str) -> Result<ParticipantsResponse<'_>, QueryError> {
        let mut filters = CatalogFilters::default();
        let common = parse_filters(raw_query, Some(&mut filters))?;
        if filters.evidence
            || filters.data_service
            || filters.dsp_connector
            || common != ServiceFilters::default()
        {
            return Err(QueryError::InvalidRequest);
        }
        let mut items = Vec::new();
        for group in self.participant_groups.iter() {
            let origin = &self.index.origins[group.origin];
            let participant_id = origin.participant_id.as_deref();
            if any_exact(&filters.origin_id, &origin.origin_id)
                && any_exact_opt(&filters.participant_id, participant_id)
            {
                if items.len() == self.maximum_result_records {
                    return Err(QueryError::ResultBoundExceeded);
                }
                let publisher = origin.publisher.as_ref();
                items.push(ParticipantRecord {
                    origin_id: &origin.origin_id,
                    origin_url: &origin.catalog_url,
                    origin_content_digest: &origin.content_digest,
                    origin_fetched_at: &origin.fetched_at,
                    source_kind: origin.effective_kind(),
                    publisher: publisher.and_then(|claim| claim.name.as_deref()),
                    publisher_id: publisher.and_then(|claim| claim.id.as_deref()),
                    publisher_language: publisher.and_then(|claim| claim.name_language.as_deref()),
                    participant_id,
                    service_count: group.service_count,
                    dataset_count: group.dataset_count,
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
            contract_url: set.map(|set| set.contract_url.as_str()),
            openapi_digest: set.map(|set| set.openapi_digest.as_str()),
            items,
        }))
    }
}
