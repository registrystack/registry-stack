// SPDX-License-Identifier: Apache-2.0
//! Match only the requested disabled REST registration. X-Road creates one
//! wildcard on registration. Neither the service nor any endpoint may have grants.
use super::{admin::Admin, refuse, Failure, Plan, Result};
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

#[cfg(test)]
mod tests;

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct State {
    pub description: Option<String>,
    wildcard: Option<String>,
    pub endpoints: BTreeMap<String, String>,
}

impl State {
    pub fn advanced_by(&self, change: &Value, next: &State) -> bool {
        match change.get("operationId").and_then(Value::as_str) {
            None => {
                self.description.is_none()
                    && next.description.is_some()
                    && next.endpoints.is_empty()
            }
            Some(id) => {
                self.description == next.description
                    && self.wildcard == next.wildcard
                    && !self.endpoints.contains_key(id)
                    && next.endpoints.contains_key(id)
                    && next.endpoints.len() == self.endpoints.len() + 1
                    && self
                        .endpoints
                        .iter()
                        .all(|(op, existing)| next.endpoints.get(op) == Some(existing))
            }
        }
    }
}

fn malformed() -> Failure {
    refuse("The Connector returned incomplete or inconsistent service details. Check the subsystem and admin API version.")
}
fn numeric_id(value: &Value) -> Result<&str> {
    value
        .as_str()
        .filter(|id| {
            id.parse::<u64>()
                .is_ok_and(|n| n > 0 && n.to_string() == *id)
        })
        .ok_or_else(malformed)
}

fn inspect(plan: &Plan, descriptions: &[Value]) -> Result<State> {
    let mut state = State::default();
    for desc in descriptions {
        if desc["client_id"] != plan.subsystem {
            return Err(malformed());
        }
        let services = desc["services"].as_array().ok_or_else(malformed)?;
        let mut collision = desc["url"]
            .as_str()
            .ok_or_else(malformed)?
            .trim_end_matches('/')
            == plan.backend.trim_end_matches('/');
        for service in services {
            let code = service["service_code"].as_str().ok_or_else(malformed)?;
            let full = service["full_service_code"].as_str().unwrap_or(code);
            collision |= [code, full]
                .iter()
                .any(|v| v.eq_ignore_ascii_case(&plan.service_code))
                || service["id"] == plan.asset();
        }
        if !collision {
            continue;
        }
        if state.description.is_some()
            || desc["type"] != "REST"
            || desc["url"] != plan.backend
            || services.len() != 1
        {
            return Err(refuse("A description or service code conflicts with the proposed REST registration. Review the subsystem manually."));
        }
        if desc["disabled"] != true {
            return Err(refuse(
                "The service must be disabled. Review activation and access separately in X-Road.",
            ));
        }
        let service = &services[0];
        let description = numeric_id(&desc["id"])?;
        if service["id"] != plan.asset()
            || service["client_id"] != plan.subsystem
            || service["service_description_id"] != description
            || service["service_code"] != plan.service_code
            || service["full_service_code"] != plan.service_code
            || service["url"] != plan.backend
            || service["ssl_auth"] != true
            || service["timeout"] != 60
        {
            return Err(refuse("The service identity, URL, TLS verification or timeout differs from REST registration defaults. Inspect the Connector manually."));
        }
        state.description = Some(description.to_owned());
        let mut ids = BTreeSet::new();
        for ep in service["endpoints"].as_array().ok_or_else(malformed)? {
            let id = numeric_id(&ep["id"])?;
            if !ids.insert(id)
                || ep["service_code"] != plan.service_code
                || ep["client_id"] != plan.subsystem
            {
                return Err(malformed());
            }
            if ep["method"] == "*" && ep["path"] == "**" && ep["generated"] == true {
                if state.wildcard.replace(id.to_owned()).is_some() {
                    return Err(malformed());
                }
                continue;
            }
            let route=plan.routes.iter().find(|r|ep["method"]==r.method && ep["path"]==r.path && ep["generated"]==false)
                .ok_or_else(|| {
                    refuse("An endpoint falls outside the selection. Review it in X-Road. No endpoints will be removed.")
                })?;
            if state
                .endpoints
                .insert(route.operation_id.clone(), id.to_owned())
                .is_some()
            {
                return Err(malformed());
            }
        }
        if state.wildcard.is_none() {
            return Err(malformed());
        }
    }
    Ok(state)
}

pub(super) fn read(admin: &Admin, plan: &Plan) -> Result<State> {
    let state = inspect(plan, &admin.list(&plan.descriptions())?)?;
    if state.description.is_some() {
        if !admin
            .list(&format!(
                "/api/v1/services/{}/service-clients",
                plan.asset()
            ))?
            .is_empty()
        {
            return Err(refuse(
                "Service-wide access exists. Review wildcard grants separately in X-Road.",
            ));
        }
        for id in state.wildcard.iter().chain(state.endpoints.values()) {
            if !admin
                .list(&format!("/api/v1/endpoints/{id}/service-clients"))?
                .is_empty()
            {
                return Err(refuse(
                    "An endpoint has access grants. Review its permissions separately in X-Road.",
                ));
            }
        }
    }
    Ok(state)
}
