use std::{collections::BTreeMap, path::Path};

use anyhow::{Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::Serialize;
use serde_json::Value;

use crate::{plan, products, Issuer, RunInput};

#[derive(Debug, PartialEq, Eq, Serialize)]
struct Shape {
    scopes: Vec<String>,
    purpose: Option<String>,
    actor_kind: Option<String>,
    claims: BTreeMap<String, &'static str>,
}

fn shape(token: &str) -> Result<Shape> {
    let payload = token.split('.').nth(1).context("no JWT payload")?;
    let payload = URL_SAFE_NO_PAD.decode(payload)?;
    let document: Value = serde_json::from_slice(&payload)?;
    let claims = document.as_object().context("no JWT claims")?;
    let text = |name| claims.get(name).and_then(Value::as_str);
    let mut scopes: Vec<_> = text("scope")
        .unwrap_or_default()
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    scopes.sort_unstable();
    Ok(Shape {
        scopes,
        purpose: text("registry_purpose").map(str::to_owned),
        actor_kind: text("registry_actor_kind").map(str::to_owned),
        claims: claims
            .iter()
            .map(|(name, value)| {
                (
                    name.clone(),
                    match value {
                        Value::Null => "null",
                        Value::Bool(_) => "bool",
                        Value::Number(_) => "number",
                        Value::String(_) => "string",
                        Value::Array(_) => "array",
                        Value::Object(_) => "object",
                    },
                )
            })
            .collect(),
    })
}

fn capture(
    project: &Path,
    plan: plan::Plan,
    authored_digests: Option<plan::AuthoredDigests>,
) -> Result<BTreeMap<(String, String), Shape>> {
    let terminate = crate::signals()?;
    let inspected = products::inspect(project, &plan, &terminate)?;
    let state = tempfile::tempdir()?;
    let issuer = Issuer::create(state.path())?;
    let input = RunInput {
        authored_digests,
        run_id: "fixture".into(),
        project: project.to_path_buf(),
        application_root: None,
        application_node: None,
        preview: None,
        plan,
        scenarios: Vec::new(),
        scenario_digest: String::new(),
        ttl_seconds: 120,
        schema_people: Vec::new(),
        breg_authority: inspected.breg_authority,
        casework_principals: inspected.casework_principals,
        binaries: BTreeMap::new(),
        managed_database: false,
        project_key: None,
        clean: false,
        issuer_only: true,
    };
    let expires = crate::clock()? + 120;
    let mut rows = BTreeMap::new();
    for (actor, person) in &input.plan.people {
        for &product in person.grants.keys() {
            let bearer = issuer.token(&input, person, product, expires)?;
            rows.insert((actor.clone(), product.name().to_owned()), shape(&bearer)?);
        }
    }
    Ok(rows)
}

fn comparison_project(root: &Path, relative: &Path, scratch: &Path) -> Result<std::path::PathBuf> {
    let source = root.join(relative);
    let product = match relative.to_str() {
        Some("products/adapter/examples/dev-starter") => Some(plan::Product::Adapter),
        Some("products/render/examples/starter") => Some(plan::Product::Render),
        _ => None,
    };
    let Some(product) = product else {
        return Ok(source);
    };
    let project = scratch.join(product.name());
    let tool = crate::product_tool(product)?;
    let status = products::child_command(&tool)
        .arg("init")
        .arg(&project)
        .stdout(std::process::Stdio::null())
        .status()?;
    anyhow::ensure!(status.success(), "fixture scaffold failed");
    for name in ["dev.yaml", "dev-journeys.yaml", "service.yaml"] {
        let path = source.join(name);
        if path.is_file() {
            std::fs::copy(path, project.join(name))?;
        }
    }
    Ok(project)
}

/// Compare JWT claim shapes from the same signer path for every tracked fixture.
/// No token is written or included in assertion output.
#[test]
#[ignore = "requires a baseline fixture tree and the native product authoring tools"]
fn compare_dev_fixture_token_shapes() -> Result<()> {
    use registry_platform_yaml::{Expect, Reader};
    let baseline = std::env::var("RSTACK_ROLE_BASELINE_ROOT")
        .context("set RSTACK_ROLE_BASELINE_ROOT to the checked-out baseline")?;
    let baseline = Path::new(&baseline).canonicalize()?;
    let current = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()?;
    let before_scratch = tempfile::tempdir()?;
    let after_scratch = tempfile::tempdir()?;
    let list = std::process::Command::new("git")
        .arg("-C")
        .arg(&current)
        .args(["ls-files", "products/**/dev.yaml"])
        .output()?;
    anyhow::ensure!(
        list.status.success(),
        "cannot list tracked development fixtures"
    );
    let mut compared = 0;
    let mut report = BTreeMap::new();
    for file in String::from_utf8(list.stdout)?.lines() {
        let relative = Path::new(file).parent().context("no fixture directory")?;
        let before = comparison_project(&baseline, relative, before_scratch.path())?;
        let after = comparison_project(&current, relative, after_scratch.path())?;
        let mut legacy_format = plan::FORMAT;
        legacy_format.removed_keys = &[];
        let legacy = Reader::new("dev.yaml")
            .decode::<plan::Plan>(
                &std::fs::read(before.join("dev.yaml"))?,
                &Expect::one(&legacy_format),
            )?
            .value;
        let mut old = capture(&before, legacy, None).with_context(|| format!("baseline {file}"))?;
        let loaded = plan::load(&after).with_context(|| format!("authored {file}"))?;
        let new = capture(&after, loaded.plan, Some(loaded.authored_digests))
            .with_context(|| format!("migrated {file}"))?;
        let safe_rows = |rows: &BTreeMap<(String, String), Shape>| {
            rows.iter().map(|((person, product), shape)| {
                serde_json::json!({"person": person, "product": product, "shape": shape})
            }).collect::<Vec<_>>()
        };
        report.insert(
            file.to_owned(),
            serde_json::json!({"before": safe_rows(&old), "after": safe_rows(&new)}),
        );
        if file == "products/platform/conformance/projects/breg-project-dev/dev.yaml" {
            let conformance = old
                .get_mut(&("operator".to_owned(), "breg".to_owned()))
                .unwrap();
            assert_eq!(conformance.scopes, ["registry:read"]);
            conformance.scopes.clear();
        }
        assert_eq!(old, new, "minimized bearer shapes for {file}");
        compared += new.len();
    }
    assert_eq!(compared, 72);
    if let Some(output) = std::env::var_os("RSTACK_ROLE_SHAPE_REPORT") {
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(output)?;
        serde_json::to_writer_pretty(file, &report)?;
    }
    Ok(())
}
