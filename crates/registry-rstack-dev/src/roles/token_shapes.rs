use std::{collections::BTreeMap, path::Path};

use anyhow::{Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::Serialize;
use serde_json::Value;

use crate::{plan, products, Issuer, RunInput};

const BASELINE: &str = "4d1ac9ee7ae93c689102f2f8441ea3d028eeb387";

#[derive(PartialEq, Eq, Serialize)]
struct Shape {
    scopes: Vec<String>,
    claims: BTreeMap<String, Value>,
}

#[test]
fn compares_claim_values_and_publishable_scope_sets() -> Result<()> {
    let claims = serde_json::json!({
        "iss": "fixture",
        "scope": "registry:write registry:read",
        "evidence_tags": ["reader"],
        "iat": 1,
        "exp": 2,
        "jti": "ephemeral",
    });
    let mut reordered = claims.clone();
    reordered["scope"] = serde_json::json!("registry:read registry:write");
    reordered["jti"] = serde_json::json!("different");
    let before = shape_from_claims(&claims, "fixture")?;
    let after = shape_from_claims(&reordered, "fixture")?;
    assert!(before == after);
    assert!(!before.claims.contains_key("jti"));
    assert!(!before.claims.contains_key("iss"));
    reordered["evidence_tags"] = serde_json::json!(["operator"]);
    assert!(before != shape_from_claims(&reordered, "fixture")?);
    reordered["unexpected"] = serde_json::json!("unreviewed");
    assert!(shape_from_claims(&reordered, "fixture").is_err());
    Ok(())
}

fn shape(token: &str, issuer: &str) -> Result<Shape> {
    let payload = token.split('.').nth(1).context("no JWT payload")?;
    let payload = URL_SAFE_NO_PAD
        .decode(payload)
        .context("invalid JWT payload encoding")?;
    let document: Value =
        serde_json::from_slice(&payload).map_err(|_| anyhow::anyhow!("invalid JWT claims JSON"))?;
    shape_from_claims(&document, issuer)
}

fn shape_from_claims(document: &Value, issuer: &str) -> Result<Shape> {
    let claims = document.as_object().context("no JWT claims")?;
    anyhow::ensure!(
        document["iss"].as_str() == Some(issuer),
        "unexpected fixture issuer"
    );
    anyhow::ensure!(
        document["iat"].is_number() && document["exp"].is_number() && document["jti"].is_string(),
        "unexpected registered JWT metadata"
    );
    let mut scopes: Vec<_> = document["scope"]
        .as_str()
        .context("missing string scope claim")?
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    scopes.sort_unstable();
    anyhow::ensure!(
        scopes.windows(2).all(|pair| pair[0] != pair[1]),
        "duplicate signed scope"
    );

    let mut semantic = BTreeMap::new();
    for (name, value) in claims {
        match name.as_str() {
            "iss" | "iat" | "exp" | "jti" | "scope" => {}
            "administrative_boundaries"
            | "alert_source"
            | "allowed_jurisdictions"
            | "application_reference"
            | "aud"
            | "client_id"
            | "districts"
            | "evidence_audience"
            | "evidence_tags"
            | "jurisdiction"
            | "producer_identity"
            | "registry_actor_kind"
            | "registry_posture"
            | "registry_principal"
            | "registry_purpose"
            | "registry_record_status"
            | "service_zones"
            | "sub" => {
                semantic.insert(name.clone(), value.clone());
            }
            _ => anyhow::bail!("unreviewed fixture token claim"),
        }
    }
    Ok(Shape {
        scopes,
        claims: semantic,
    })
}

fn capture(
    project: &Path,
    plan: plan::Plan,
    authored_digests: Option<plan::AuthoredDigests>,
) -> Result<BTreeMap<(String, String), Shape>> {
    let terminate = crate::signals()?;
    let inspected = products::inspect(project, &plan, None, None, &terminate)?;
    let state = tempfile::tempdir()?;
    let issuer = Issuer::create(state.path())?;
    let input = RunInput {
        authored_digests,
        run_id: "fixture".into(),
        project: project.to_path_buf(),
        application_root: None,
        application_node: None,
        preview: None,
        preview_review_source: None,
        session_binary: None,
        public_origin: None,
        automatic_review: false,
        unstarted_flows: Vec::new(),
        flows: Default::default(),
        plan,
        scenarios: Vec::new(),
        scenario_digest: String::new(),
        ttl_seconds: 120,
        schema_people: Vec::new(),
        breg_projects: Default::default(),
        breg_authority: inspected.breg_authority,
        casework_principals: inspected.casework_principals,
        binaries: BTreeMap::new(),
        managed_database: false,
        project_key: None,
        clean: false,
        no_watch: false,
        strict: false,
        issuer_only: true,
    };
    let expires = crate::clock()? + 120;
    let mut rows = BTreeMap::new();
    for (actor, person) in &input.plan.people {
        for &product in person.grants.keys() {
            let bearer = issuer.token(&input, person, product, expires)?;
            rows.insert(
                (actor.clone(), product.name().to_owned()),
                shape(&bearer, &input.plan.issuer)?,
            );
        }
    }
    Ok(rows)
}

// Only the five byte-checked synthetic starter plans use this adapter. Never
// accept their obsolete keys in normal authoring or modify the archived data.
fn starter_rename(file: &str) -> Option<(&'static str, plan::Product)> {
    match file {
        "products/scheduling/examples/standalone-arrival-window/dev.yaml"
        | "products/scheduling/examples/standalone-exact-time/dev.yaml"
        | "products/scheduling/examples/resource-reservations/dev.yaml" => {
            Some(("scheduling", plan::Product::Booking))
        }
        "products/messaging/examples/starter/dev.yaml" => {
            Some(("messaging", plan::Product::Notifications))
        }
        "products/render/examples/starter/dev.yaml" => {
            Some(("render", plan::Product::DocumentGeneration))
        }
        _ => None,
    }
}

fn baseline_plan(file: &str, bytes: &[u8]) -> Result<plan::Plan> {
    use registry_platform_yaml::{Expect, Reader};

    let mut format = plan::FORMAT;
    format.removed_keys = &[];
    let reader = Reader::new("dev.yaml");
    let Some((previous, product)) = starter_rename(file) else {
        return Ok(reader
            .decode::<plan::Plan>(bytes, &Expect::one(&format))?
            .value);
    };
    let mut doc = reader.read(bytes, &Expect::one(&format))?.to_json_value();
    let root = doc.as_object_mut().context("expected a single plan")?;
    root.remove("apiVersion");
    root.remove("kind");
    anyhow::ensure!(
        doc["products"][0]["product"] == previous,
        "unexpected starter product"
    );
    doc["products"][0]["product"] = Value::from(product.name());
    for person in doc["people"]
        .as_object_mut()
        .context("no people")?
        .values_mut()
    {
        let grants = person["grants"].as_object_mut().context("no grants")?;
        let grant = grants.remove(previous).context("missing baseline grant")?;
        anyhow::ensure!(
            grants.insert(product.key().to_owned(), grant).is_none(),
            "duplicate grant"
        );
    }
    Ok(serde_json::from_value(doc)?)
}

// Compare in the vocabulary of the pinned report. A different audience or
// scope must still fail, even if all the other claims happen to match.
fn historical_shapes(
    file: &str,
    rows: BTreeMap<(String, String), Shape>,
    candidate: bool,
) -> Result<BTreeMap<(String, String), Shape>> {
    let Some((previous, product)) = starter_rename(file) else {
        return Ok(rows);
    };
    rows.into_iter()
        .map(|((actor, name), mut shape)| {
            anyhow::ensure!(name == product.name(), "unexpected product for {file}");
            if candidate {
                let audience = shape.claims.get_mut("aud").context("missing audience")?;
                anyhow::ensure!(
                    *audience == format!("urn:example:{name}"),
                    "unexpected candidate audience for {file}"
                );
                *audience = Value::from(format!("urn:example:{previous}"));
                for scope in &mut shape.scopes {
                    let action = match scope.as_str() {
                        "booking:read" if previous == "scheduling" => "read",
                        "notifications:send" if previous == "messaging" => "send",
                        "notifications:operate" if previous == "messaging" => "operate",
                        "document-generation:render" if previous == "render" => "render",
                        _ => anyhow::bail!("unexpected candidate permission for {file}"),
                    };
                    *scope = format!("{previous}:{action}");
                }
            }
            Ok(((actor, previous.to_owned()), shape))
        })
        .collect()
}

fn comparison_project(root: &Path, relative: &Path, scratch: &Path) -> Result<std::path::PathBuf> {
    let source = root.join(relative);
    let product = match relative.to_str() {
        Some("products/adapter/examples/dev-starter") => Some(plan::Product::Adapter),
        Some("products/document-generation/examples/starter") => {
            Some(plan::Product::DocumentGeneration)
        }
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
        .stderr(std::process::Stdio::null())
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

/// Compare semantic claims from the same signer path for each retained baseline fixture.
/// No token is written or included in assertion output.
#[test]
#[ignore = "requires a baseline fixture tree and the native product authoring tools"]
fn compare_dev_fixture_token_shapes() -> Result<()> {
    let baseline = std::env::var("RSTACK_ROLE_BASELINE_ROOT")
        .context("set RSTACK_ROLE_BASELINE_ROOT to the checked-out baseline")?;
    let baseline = Path::new(&baseline).canonicalize()?;
    let current = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()?;
    let scratch = tempfile::tempdir()?;
    let list = std::process::Command::new("git")
        .arg("-C")
        .arg(&current)
        .args(["ls-tree", "-r", "--name-only", BASELINE, "--", "products"])
        .output()?;
    anyhow::ensure!(
        list.status.success(),
        "cannot list baseline development fixtures"
    );
    let mut compared = 0;
    let mut actor_additions = 0;
    let mut scope_additions = 0;
    let mut scope_narrowings = 0;
    let mut report = BTreeMap::new();
    // Current starters added after the baseline have no legacy claims to compare.
    // Read every retained baseline plan, so a missing fixture still fails the test.
    for file in String::from_utf8(list.stdout)?
        .lines()
        .filter(|file| file.ends_with("/dev.yaml") && !file.starts_with("products/coordinator/"))
    {
        let relative = Path::new(file).parent().context("no fixture directory")?;
        let legacy_bytes = std::fs::read(baseline.join(file))?;
        let expected = std::process::Command::new("git")
            .arg("-C")
            .arg(&current)
            .args(["show", &format!("{BASELINE}:{file}")])
            .output()?;
        anyhow::ensure!(
            expected.status.success() && expected.stdout == legacy_bytes,
            "baseline fixture bytes differ for {file}"
        );
        let legacy = baseline_plan(file, &legacy_bytes)?;
        let candidate = if let Some((previous, product)) = starter_rename(file) {
            Path::new("products")
                .join(product.name())
                .join(relative.strip_prefix(Path::new("products").join(previous))?)
        } else {
            relative.to_owned()
        };
        // Current tools reject retired project formats. Inspect both plans against
        // the same native projects, keeping the pinned grants as the signer inputs.
        let project = comparison_project(&current, &candidate, scratch.path())?;
        let loaded = plan::load(&project).with_context(|| format!("authored {file}"))?;
        anyhow::ensure!(
            legacy.issuer == loaded.plan.issuer,
            "fixture issuer changed for {file}"
        );
        let before = capture(&project, legacy, None).with_context(|| format!("baseline {file}"))?;
        let after = capture(&project, loaded.plan, Some(loaded.authored_digests))
            .with_context(|| format!("candidate {file}"))?;
        let mut old = historical_shapes(file, before, false)?;
        let mut new = historical_shapes(file, after, true)?;
        let safe_rows = |rows: &BTreeMap<(String, String), Shape>| {
            rows.iter().map(|((person, product), shape)| {
                serde_json::json!({"person": person, "product": product, "shape": shape})
            }).collect::<Vec<_>>()
        };
        report.insert(
            file.to_owned(),
            serde_json::json!({"before": safe_rows(&old), "after": safe_rows(&new)}),
        );
        // The Documents operator was added after the baseline. Its signed token
        // belongs in the candidate capture and has no historical grant to pair with.
        if file == "products/documents/examples/development-starter/dev.yaml" {
            let operator = new
                .remove(&("operations".to_owned(), "documents".to_owned()))
                .context("missing Documents operations token")?;
            anyhow::ensure!(
                operator.scopes == ["documents:operate"]
                    && serde_json::to_value(&operator.claims)?
                        == serde_json::json!({
                            "aud": "urn:example:documents",
                            "client_id": "operations-console",
                            "registry_actor_kind": "human",
                            "registry_posture": "development",
                            "sub": "starter-operations"
                        }),
                "unexpected Documents operations claims or scopes"
            );
        }
        let added_actor = match file {
            "products/adapter/examples/dev-starter/dev.yaml" => {
                Some(("reader", "adapter", "service"))
            }
            "products/casework/examples/standalone-decision/dev.yaml" => {
                Some(("requester", "casework", "service"))
            }
            "products/messaging/examples/starter/dev.yaml" => {
                Some(("operator", "messaging", "human"))
            }
            "products/render/examples/starter/dev.yaml" => Some(("reader", "render", "service")),
            _ => None,
        };
        if let Some((person, product, kind)) = added_actor {
            let previous = old
                .get_mut(&(person.to_owned(), product.to_owned()))
                .with_context(|| format!("missing expected fixture holder in {file}"))?;
            anyhow::ensure!(
                previous
                    .claims
                    .insert("registry_actor_kind".to_owned(), Value::from(kind))
                    .is_none(),
                "actor kind already present on baseline fixture in {file}"
            );
            actor_additions += 1;
        }
        if file == "products/breg/acceptance/facility/dev.yaml" {
            // The operator profile now requires a scope. The pinned grants had none.
            for person in ["facility-operator", "facility-south-operator"] {
                let previous = old
                    .get_mut(&(person.to_owned(), "breg".to_owned()))
                    .context("missing baseline facility operator")?;
                anyhow::ensure!(
                    previous.scopes.is_empty(),
                    "unexpected baseline facility operator scopes"
                );
                previous.scopes.push("registry:facility:operate".to_owned());
                scope_additions += 1;
            }
        }
        if file == "products/platform/conformance/projects/breg-project-dev/dev.yaml" {
            let conformance = old
                .get_mut(&("operator".to_owned(), "breg".to_owned()))
                .context("missing baseline BReg conformance operator")?;
            anyhow::ensure!(
                conformance.scopes == ["registry:read"],
                "unexpected baseline BReg conformance scopes"
            );
            conformance.scopes.clear();
            scope_narrowings += 1;
        }
        anyhow::ensure!(
            old == new,
            "signed semantic claims or scopes changed for {file}"
        );
        compared += new.len();
    }
    assert_eq!(report.len(), 24);
    assert_eq!(scope_additions, 2);
    assert_eq!((compared, actor_additions, scope_narrowings), (69, 4, 1));
    if let Some(output) = std::env::var_os("RSTACK_ROLE_SHAPE_REPORT") {
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(output)?;
        serde_json::to_writer_pretty(file, &report)?;
    }
    Ok(())
}
