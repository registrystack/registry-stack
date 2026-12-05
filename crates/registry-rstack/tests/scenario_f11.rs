// SPDX-License-Identifier: Apache-2.0

use std::{fs, os::unix::fs::symlink, path::Path, process::Command};

#[test]
fn f11_dev_start_refuses_as_service_without_callers() {
    let scratch = tempfile::tempdir().unwrap();
    let project = scratch.path().join("project");
    let state = scratch.path().join("state");
    let docker_state = scratch.path().join("docker-state");
    let bin = scratch.path().join("bin");
    fs::create_dir(&project).unwrap();
    fs::create_dir(&bin).unwrap();
    symlink(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../registry-rstack-dev/tests/fake-docker.sh"),
        bin.join("docker"),
    )
    .unwrap();
    let path = std::env::join_paths(std::iter::once(bin).chain(std::env::split_paths(
        &std::env::var_os("PATH").unwrap_or_default(),
    )))
    .unwrap();

    fs::write(
        project.join("registry.yaml"),
        include_str!(
            "../../../products/platform/conformance/projects/breg-project-dev/registry/registry.yaml"
        ),
    )
    .unwrap();
    fs::write(
        project.join("dev-journeys.yaml"),
        include_str!(
            "../../../products/platform/conformance/projects/breg-project-dev/dev-journeys.yaml"
        ),
    )
    .unwrap();
    fs::write(
        project.join("dev.yaml"),
        "apiVersion: id.registrystack.org/formats/rstack/dev/v1alpha1
kind: RStackDev
issuer: run
audiences: {breg: 'urn:example:registry'}
people:
  operator: {subject: operator, client: operator-client, roles: [operator]}
journeyFile: dev-journeys.yaml
preview:
  actor: operator
  page: /
  breg: {get: [/v1/records/records]}
",
    )
    .unwrap();
    fs::write(
        project.join("service.yaml"),
        "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
service: {manifest: manifest.yaml, publicService: registry}
products: {breg: {projects: {breg: {path: .}}}}
roles:
  operator: {actorKind: service, accessProfiles: {breg: [operator]}}
ui: {project: web, output: dist}
functions:
  renew:
    asService: {role: operator, products: [breg]}
",
    )
    .unwrap();
    fs::write(project.join("manifest.yaml"), "").unwrap();
    fs::create_dir_all(project.join("functions/renew")).unwrap();
    fs::write(
        project.join("functions/renew/index.ts"),
        "import { defineFunction } from '@registrystack/client/functions';\n\
         export default defineFunction('renew', () => new Response(null));",
    )
    .unwrap();
    fs::create_dir_all(project.join("web/src")).unwrap();
    fs::write(project.join("web/src/page.ts"), "export {};").unwrap();
    fs::create_dir_all(project.join("web/public")).unwrap();
    fs::write(project.join("web/public/index.html"), "<p>Registry</p>").unwrap();

    // The developer-tools CI shard builds the real dev host beside rstack.
    let rstack = Path::new(env!("CARGO_BIN_EXE_rstack"));
    let bregctl = rstack.with_file_name("bregctl");
    assert!(bregctl.is_file(), "Build bregctl before running this test");
    let output = Command::new(rstack)
        .arg("--install-root")
        .arg(scratch.path().join("no-installation"))
        .arg("--bin-dir")
        .arg(scratch.path().join("no-installed-bin"))
        .args(["--format", "json", "dev", "start"])
        .arg(&project)
        .env("RSTACK_BREGCTL_BIN", bregctl)
        .env("RSTACK_BREG_BIN", "/usr/bin/false")
        .env("RSTACK_DEV_STATE_DIR", &state)
        .env("FAKE_DOCKER_STATE", &docker_state)
        .env("PATH", path)
        .env_remove("REGISTRY_STACK_POSTURE")
        .env_remove("RSTACK_DEV_DATABASE_URL")
        .env_remove("RSTACK_DEV_DATABASE_CA")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["error"]["class"], "domain", "{report}");
    let message = report["error"]["message"].as_str().unwrap();
    let finding = message.lines().next().unwrap();
    assert!(
        finding.starts_with("error[rstack.service.function-callers-required]")
            && finding.contains("service.yaml:")
            && finding.ends_with(" /functions/renew"),
        "{message}"
    );
    assert!(
        message.contains("A function that acts as a service must name its callers."),
        "{message}"
    );
    assert!(!state.exists(), "The refusal allocated run state");
    assert!(!docker_state.exists(), "The refusal invoked Docker");
    assert!(
        !project.join("web/dist").exists(),
        "The refusal built the preview"
    );
}
