// SPDX-License-Identifier: Apache-2.0

use std::ffi::OsStr;
use std::io::Write;

use serde_json::Value;

#[test]
fn invalid_runtime_configuration_reports_idempotency_retention_recovery_without_values() {
    const PATH_CANARY: &str = "idempotency-retention-path-canary";
    const CONFIG_CANARY: &str = "idempotency-retention-config-canary";
    let mut config = tempfile::Builder::new()
        .prefix(PATH_CANARY)
        .tempfile()
        .unwrap();
    writeln!(config, "invalid: [{CONFIG_CANARY}").unwrap();
    for apply in [false, true] {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut args = vec![
            OsStr::new("bregctl"),
            OsStr::new("--format"),
            OsStr::new("json"),
            OsStr::new("idempotency-retention"),
            OsStr::new("erase-expired"),
            OsStr::new("--runtime-config"),
            config.path().as_os_str(),
            OsStr::new("--before"),
            OsStr::new("2020-01-01T00:00:00Z"),
        ];
        if apply {
            args.push(OsStr::new("--apply"));
        }
        let status = registry_bregctl::run_from(args, &mut stdout, &mut stderr);
        assert_ne!(status, std::process::ExitCode::SUCCESS);
        assert!(stderr.is_empty());
        let output = String::from_utf8(stdout).unwrap();
        for value in [PATH_CANARY, CONFIG_CANARY, "evidence-retention"] {
            assert!(!output.contains(value));
        }
        let report: Value = serde_json::from_str(&output).unwrap();
        assert_eq!(report["ok"], false);
        assert_eq!(report["command"], "idempotency-retention erase-expired");
        assert_eq!(report["diagnostics"].as_array().unwrap().len(), 1);
        let diagnostic = &report["diagnostics"][0];
        assert_eq!(diagnostic["code"], "idempotency-retention.unavailable");
        assert_eq!(diagnostic["path"], "idempotencyRetention");
        assert_eq!(diagnostic["artifact"], "idempotency-retention-operation");
        assert_eq!(
            diagnostic["suggestedAction"],
            "verify-idempotency-retention-operation"
        );
    }
}
