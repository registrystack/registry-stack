// SPDX-License-Identifier: Apache-2.0

use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::PermissionsExt;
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
    fs::write(
        &path,
        "#!/usr/bin/env bash\nset -euo pipefail\n[[ $# == 5 && $1 == --format && $2 == json && $3 == explain && $4 == access ]]\ncat \"${0%/*}/breg-report.json\"\n",
    )
    .unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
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
