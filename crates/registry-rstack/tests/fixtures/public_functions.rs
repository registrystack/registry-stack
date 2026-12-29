// SPDX-License-Identifier: Apache-2.0

use super::executable::write_executable;
use serde_json::{json, Value};
use std::fs;
use std::path::Path;

pub(super) fn breg_access(client: &str) -> Value {
    json!({
        "apiVersion": "id.registrystack.org/formats/breg/access-explanation/v2",
        "kind": "BRegAccessExplanation",
        "claimContractError": null,
        "claimContract": {},
        "routes": {"entries": [{"recordType": "contact", "routeId": "records.contact.list",
                              "operation": "list", "profileIds": ["read"], "defaultProfileId": "read"}]},
        "recordTypes": [{"recordType": "contact", "profiles": [{
            "id": "read", "operations": ["list"], "principalClaim": "sub", "actorKind": "service",
            "requesterClients": [client], "requiredScopes": ["permits:read"], "requiredPurposes": [],
            "rowBoundaries": "unrestricted",
            "requiredFilters": [
                {"fields": ["code"], "minimumLength": 4},
                {"fields": ["registration-number"]}
            ],
            "allowCount": false, "allowDataExport": false,
            "revisionAccess": false, "writableFields": []
        }]}],
        "actions": {"access": [], "routes": [], "actions": []},
        "statisticalDatasets": [],
        "externalViews": [],
        "refreshExternalProjections": [],
        "mandateChecks": []
    })
}

pub(super) fn write_breg_tool(root: &Path, access: &Value) {
    let path = root.join("bregctl");
    write_executable(
        &path,
        r#"#!/usr/bin/env bash
set -euo pipefail
[[ $1 == --format && $2 == json ]]
if [[ $# == 4 && $3 == check ]]; then
  printf '%s\n' '{"apiVersion":"id.registrystack.org/formats/breg/ctl-report/v1alpha1","kind":"BRegCtlReport","version":"0.56.0","command":"check","status":"complete","ok":true}'
  exit
fi
[[ $# == 5 && $3 == explain ]]
case $4 in
  access) cat "${0%/*}/breg-report.json" ;;
  actions) cat "$5/owner-explain.json" ;;
  *) exit 2 ;;
esac
"#,
        0o700,
    );
    fs::write(
        root.join("breg-report.json"),
        json!({
            "apiVersion": "id.registrystack.org/formats/breg/ctl-report/v1alpha1",
            "kind": "BRegCtlReport", "version": "0.56.0", "command": "explain",
            "status": "complete", "ok": true, "explanation": access
        })
        .to_string(),
    )
    .unwrap();
}
