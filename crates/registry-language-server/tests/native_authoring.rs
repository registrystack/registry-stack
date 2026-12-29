// SPDX-License-Identifier: Apache-2.0
use serde_json::{json, Value};
use std::{
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
};

const API: &str = "id.registrystack.org/formats/platform/native-authoring/v1alpha1";
const SERVICE: &str = "services/catalogue/service.yaml";
fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/collection")
}
fn query() -> Value {
    json!({"apiVersion":API,"operation":"functionAccess","functionId":"find-item"})
}
fn request(cmd: &mut Command, body: Value, success: bool) -> Value {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(&body).unwrap())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.success(), success, "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}
fn command() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_registry-language-server"));
    cmd.arg("--native-authoring")
        .env_remove("RSTACK_BREGCTL_BIN");
    cmd
}
fn disk() -> Command {
    let mut cmd = command();
    cmd.arg("--workspace-root")
        .arg(fixture())
        .args(["--service", SERVICE]);
    cmd
}
#[test]
fn discover_and_inspect_without_an_owner_checker() {
    let info = request(
        &mut command(),
        json!({"apiVersion":API,"operation":"capabilities"}),
        true,
    );
    assert_eq!(info["apiVersion"], API);
    assert!(info["operations"]
        .as_array()
        .unwrap()
        .contains(&json!("functionAccess")));
    let result = request(&mut disk(), query(), true);
    assert_eq!(result["basis"], "saved");
    assert_eq!(result["caller"], "public");
    assert_eq!(result["role"], "catalogue-reader");
    assert_eq!(result["product"], "holdings");
    assert_eq!(result["handler"]["state"], "empty");
    assert_eq!(result["coverage"], "partial");
    assert!(result["grants"].is_null());
    assert_eq!(result["gaps"], json!(["checker-unavailable"]));
}

const ENTRY: &str = "services/catalogue/functions/find-item/index.ts";
const REGISTER: &str = "registers/holdings/registry.yaml";

fn file(path: &str, content: &[u8]) -> Value {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use registry_platform_config::service_compiler::declaration_digest;
    json!({"path":path,"sha256":declaration_digest(content),"bytesBase64":STANDARD.encode(content)})
}
fn captured() -> Value {
    let mut request = query();
    request["basis"] = json!("saved");
    request["files"] = Value::Array(
        [SERVICE, REGISTER, ENTRY]
            .iter()
            .map(|p| file(p, &std::fs::read(fixture().join(p)).unwrap()))
            .collect(),
    );
    request
}
fn capture() -> Command {
    let mut cmd = command();
    cmd.args(["--capture", "--service", SERVICE]);
    cmd
}

#[test]
fn capture_is_closed_and_bound_to_all_input_bytes() {
    let full = request(&mut capture(), captured(), true);
    let from_disk = request(&mut disk(), query(), true);
    assert_eq!(full, from_disk);
    let mut absent = captured();
    absent["files"].as_array_mut().unwrap().pop();
    let unavailable = request(&mut capture(), absent, true);
    assert_eq!(unavailable["handler"], json!({"state":"unavailable"}));
    assert_ne!(unavailable["revision"], full["revision"]);
    let mut changed = captured();
    changed["files"][2] = file(ENTRY, b"export const x = 1");
    changed["basis"] = json!("editing");
    let updated = request(&mut capture(), changed.clone(), true);
    assert_eq!(updated["basis"], "editing");
    assert_eq!(updated["handler"]["state"], "unexamined");
    changed["expectedRevision"] = full["revision"].clone();
    let stale = request(&mut capture(), changed, false);
    assert_eq!(stale["error"]["code"], "stale-input");
    assert!(stale.get("role").is_none());
}

#[test]
fn invalid_ambiguous_and_unadmitted_inputs_never_supply_facts() {
    let mut forged = captured();
    forged["grants"] = json!([{"readableFields":["extra"]}]);
    let denied = request(&mut capture(), forged, false);
    assert_eq!(denied["error"]["code"], "invalid-request");
    let mut duplicate = captured();
    let other = duplicate["files"][1].clone();
    duplicate["files"].as_array_mut().unwrap().push(other);
    assert_eq!(
        request(&mut capture(), duplicate, false)["error"]["code"],
        "invalid-inventory"
    );
    let mut stale = captured();
    stale["files"][1]["sha256"] = json!("x");
    assert_eq!(
        request(&mut capture(), stale, false)["error"]["code"],
        "content-hash-mismatch"
    );
    let mut outside = captured();
    outside["files"][0]["path"] = json!("../outside/service.yaml");
    assert_eq!(
        request(&mut capture(), outside, false)["error"]["code"],
        "invalid-inventory"
    );
    let mut missing = captured();
    missing["files"].as_array_mut().unwrap().remove(0);
    assert_eq!(
        request(&mut capture(), missing, false)["error"]["code"],
        "service-unavailable"
    );
    assert_eq!(
        request(&mut disk(), captured(), false)["error"]["code"],
        "invalid-selection"
    );
    let mut wrong = query();
    wrong["apiVersion"] = json!("future");
    assert_eq!(
        request(&mut disk(), wrong, false)["error"]["code"],
        "unsupported-version"
    );
}

#[test]
fn disk_rejects_an_unrelated_object_and_denies_an_escaping_product() {
    let mut unknown = query();
    unknown["functionId"] = json!("another");
    assert_eq!(
        request(&mut disk(), unknown, false)["error"]["code"],
        "function-unavailable"
    );
    let mut escapes = captured();
    let service = std::fs::read_to_string(fixture().join(SERVICE)).unwrap();
    escapes["files"][0] = file(
        SERVICE,
        service
            .replace("../../registers", "../../../registers")
            .as_bytes(),
    );
    assert_eq!(
        request(&mut capture(), escapes, false)["error"]["code"],
        "outside-selection"
    );
}

#[test]
fn missing_or_untrusted_checker_cannot_change_a_declaration_into_a_checked_grant() {
    let mut cmd = disk();
    cmd.env("RSTACK_BREGCTL_BIN", "./local-tool");
    let refused = request(&mut cmd, query(), true);
    assert_eq!(refused["gaps"], json!(["checker-unavailable"]));
    assert_eq!(refused["grants"], Value::Null);
    assert_eq!(refused["provider"], Value::Null);
    let mut input = captured();
    input["files"].as_array_mut().unwrap().remove(1);
    let unavailable = request(&mut capture(), input, true);
    assert_eq!(unavailable["gaps"], json!(["register-unavailable"]));
    assert_eq!(unavailable["grants"], Value::Null);
}

#[test]
fn private_and_duplicate_target_material_cannot_supply_a_grant() {
    let mut body = captured();
    body["files"][1]["path"] = json!("other/registry.yaml");
    let answer = request(&mut capture(), body, true);
    assert_eq!(answer["gaps"], json!(["register-unavailable"]));
    let mut body = captured();
    let source = std::fs::read_to_string(fixture().join(SERVICE)).unwrap();
    body["files"][0] = file(
        SERVICE,
        source
            .replace("role: catalogue-reader", "role: other-reader")
            .as_bytes(),
    );
    let refused = request(&mut capture(), body, false);
    assert_eq!(refused["error"]["code"], "service-invalid");
    assert!(!refused.to_string().contains("other-reader"));
    let mut body = captured();
    let marker = "Do not leak this free text";
    body["files"][2] = file(
        ENTRY,
        format!("// {marker}\nexport default function read() {{}}").as_bytes(),
    );
    let answer = request(&mut capture(), body, true);
    assert_eq!(answer["handler"]["state"], "unexamined");
    assert!(!answer.to_string().contains(marker));
    assert_eq!(answer["runtime"], "not-evaluated");
}

#[cfg(unix)]
#[test]
fn missing_and_inadmissible_files_never_become_empty_modules() {
    use std::fs;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    for path in [SERVICE, REGISTER] {
        fs::create_dir_all(root.join(path).parent().unwrap()).unwrap();
        fs::copy(fixture().join(path), root.join(path)).unwrap();
    }
    let mut cmd = command();
    cmd.arg("--workspace-root")
        .arg(&root)
        .args(["--service", SERVICE]);
    let missing = request(&mut cmd, query(), true);
    assert_eq!(missing["handler"]["state"], "missing");
    let entry = root.join(ENTRY);
    fs::create_dir_all(entry.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(fixture().join(ENTRY), &entry).unwrap();
    let denied = request(&mut cmd, query(), true);
    assert_eq!(denied["handler"], json!({"state":"unavailable"}));
    fs::remove_file(&entry).unwrap();
    fs::hard_link(root.join(SERVICE), &entry).unwrap();
    assert_eq!(
        request(&mut cmd, query(), false)["error"]["code"],
        "service-unavailable"
    );
}

/// Exercise the installed owner binary. CI without the optional tool can run the
/// selection and protocol tests independently. Run explicitly as documented.
#[test]
#[ignore = "requires RSTACK_BREGCTL_BIN pointing to a verified BReg checker"]
fn verified_owner_compares_disk_and_capture() {
    let tool = std::env::var_os("RSTACK_BREGCTL_BIN").expect("Set the absolute bregctl path");
    let mut cli = disk();
    cli.env("RSTACK_BREGCTL_BIN", &tool);
    let mut host = capture();
    host.env("RSTACK_BREGCTL_BIN", &tool);
    let disk = request(&mut cli, query(), true);
    let captured_result = request(&mut host, captured(), true);
    assert_eq!(disk, captured_result);
    assert_eq!(disk["coverage"], "complete", "{disk}");
    assert_eq!(disk["gaps"], json!([]));
    assert_eq!(disk["handler"]["state"], "empty");
    assert_eq!(disk["runtime"], "not-evaluated");
    assert_eq!(disk["provider"]["name"], "bregctl");
    let grant = &disk["grants"][0];
    assert_eq!(
        grant["readableFields"],
        json!(["accession", "caption", "exhibited"])
    );
    assert_eq!(grant["filterableFields"], json!(["accession"]));
    assert_eq!(
        grant["requiredFilters"],
        json!([{"fields":["accession"],"minimumLength":5}])
    );
    assert_eq!(
        grant["rowBoundaries"],
        json!([{"field":"exhibited","operator":"equals","value":true}])
    );
    assert_eq!(
        disk["locations"]["register"][0]["filters"][0]["definition"]["start"]["line"],
        25
    );
    let mut input = captured();
    input["files"].as_array_mut().unwrap().pop();
    let unavailable = request(&mut host, input, true);
    assert_eq!(unavailable["handler"]["state"], "unavailable");
    assert_eq!(unavailable["grants"], disk["grants"]);
    let mut unrelated = captured();
    let data = std::fs::read_to_string(fixture().join(REGISTER)).unwrap();
    unrelated["files"].as_array_mut().unwrap().push(file(
        "other/registry.yaml",
        data.replace("minimumLength: 5", "minimumLength: 10")
            .as_bytes(),
    ));
    assert_eq!(request(&mut host, unrelated, true), disk);
    let mut changed = captured();
    changed["files"][1] = file(
        REGISTER,
        data.replace("minimumLength: 5", "minimumLength: 6")
            .as_bytes(),
    );
    changed["basis"] = json!("review");
    let review = request(&mut host, changed.clone(), true);
    assert_eq!(
        review["grants"][0]["requiredFilters"][0]["minimumLength"],
        6
    );
    assert_ne!(review["revision"], disk["revision"]);
    changed["expectedRevision"] = disk["revision"].clone();
    assert_eq!(
        request(&mut host, changed, false)["error"]["code"],
        "stale-input"
    );
    let mut invalid = captured();
    invalid["files"][1] = file(
        REGISTER,
        data.replace(
            "filterableFields: [accession]",
            "filterableFields: [unknown]",
        )
        .as_bytes(),
    );
    let refused = request(&mut host, invalid, true);
    assert_eq!(refused["coverage"], "partial");
    assert!(refused["grants"].is_null());
    assert!(refused["provider"].is_null());
}

#[test]
fn untrusted_requests_cannot_choose_selection_checker_or_runtime() {
    for key in [
        "workspaceRoot",
        "service",
        "provider",
        "operationId",
        "runtime",
        "tool",
    ] {
        let mut body = query();
        body[key] = json!("ignored");
        let rejected = request(&mut disk(), body, false);
        assert_eq!(rejected["error"]["code"], "invalid-request");
        assert!(rejected.get("grants").is_none());
    }
    let mut invalid = captured();
    invalid["basis"] = json!("draft");
    assert_eq!(
        request(&mut capture(), invalid, false)["error"]["code"],
        "invalid-basis"
    );
    for path in [
        "secrets/key",
        ".git/config",
        "a/../b",
        "/service.yaml",
        "b\\a",
    ] {
        let mut body = captured();
        body["files"]
            .as_array_mut()
            .unwrap()
            .push(file(path, b"private"));
        let rejected = request(&mut capture(), body, false);
        assert_eq!(rejected["error"]["code"], "invalid-inventory");
        assert!(!rejected.to_string().contains("private"));
    }
}

#[test]
#[ignore = "requires RSTACK_BREGCTL_BIN pointing to a verified BReg checker"]
fn public_browse_requires_both_a_checked_list_and_an_explicit_service_decision() {
    let tool = std::env::var_os("RSTACK_BREGCTL_BIN").expect("Set the absolute bregctl path");
    let mut host = capture();
    host.env("RSTACK_BREGCTL_BIN", tool);
    let mut input = captured();
    let data = std::fs::read_to_string(fixture().join(REGISTER)).unwrap();
    let register = data
        .lines()
        .filter(|line| !line.contains("requiredFilters:"))
        .collect::<Vec<_>>()
        .join("\n");
    input["files"][1] = file(REGISTER, register.as_bytes());
    let denied = request(&mut host, input.clone(), true);
    assert_eq!(denied["gaps"], json!(["authority-unconfirmed"]));
    assert_eq!(denied["grants"], Value::Null);
    let declaration = std::fs::read_to_string(fixture().join(SERVICE)).unwrap();
    let approved = declaration.replace("public: {}", "public: {browse: owner-approved}");
    input["files"][0] = file(SERVICE, approved.as_bytes());
    let granted = request(&mut host, input.clone(), true);
    assert_eq!(granted["coverage"], "complete", "{granted}");
    assert_eq!(granted["grants"][0]["mode"], "browse");
    assert_eq!(granted["grants"][0]["requiredFilters"], json!([]));
    assert_eq!(granted["locations"]["register"][0]["filters"], json!([]));
    input["files"][1] = file(
        REGISTER,
        format!("{register}\nmodules: {{external: {{}}}}\n").as_bytes(),
    );
    let unsupported = request(&mut host, input, true);
    assert_eq!(unsupported["gaps"], json!(["unsupported-register"]));
    assert_eq!(unsupported["grants"], Value::Null);
}
