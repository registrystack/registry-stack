use super::*;

const DEV_HEADER: &str = "apiVersion: id.registrystack.org/formats/rstack/dev/v1alpha1
kind: RStackDev
issuer: https://issuer.example.test
journeyFile: dev-journeys.yaml
";

const SERVICE_HEADER: &str =
    "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1\nkind: RStackService\n";

const DEV_INVENTORY: &str = "products:
  breg:
    projects:
      breg: {path: registry}
  casework: {path: casework}
audiences:
  breg: urn:example:registry
  casework: urn:example:casework
";

const SERVICE_REVIEW_INVENTORY: &str = "products:
  breg:
    projects:
      breg: {path: registry}
  casework: {path: casework}
";

struct Directory {
    _directory: tempfile::TempDir,
    root: PathBuf,
}

impl Directory {
    fn new(dev: &str) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        for (project, manifest) in [("registry", "registry.yaml"), ("casework", "casework.yaml")] {
            fs::create_dir(root.join(project)).unwrap();
            fs::write(root.join(project).join(manifest), "").unwrap();
        }
        fs::write(root.join("dev.yaml"), format!("{DEV_HEADER}{dev}")).unwrap();
        Self {
            _directory: directory,
            root,
        }
    }

    fn service(self, body: &str) -> Self {
        fs::write(
            self.root.join("service.yaml"),
            format!("{SERVICE_HEADER}{body}"),
        )
        .unwrap();
        self
    }

    fn settings(&self) -> Document {
        let file = self.root.join("dev.yaml");
        Reader::new(file.display().to_string())
            .read(&fs::read(&file).unwrap(), &Expect::one(&DEV_FORMAT))
            .unwrap()
    }

    fn plan(&self) -> Result<DevelopmentPlan, Report> {
        development_plan(&self.root, &self.settings())
    }
}

fn refusal(report: Report) -> Diagnostic {
    let [diagnostic] = report.diagnostics() else {
        panic!("expected exactly one diagnostic: {report}");
    };
    diagnostic.clone()
}

fn source_file(diagnostic: &Diagnostic) -> String {
    let file = &diagnostic
        .source
        .as_ref()
        .expect("a located diagnostic")
        .file;
    Path::new(file)
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned()
}

#[test]
fn a_dev_owned_inventory_projects_native_products_without_a_service_file() {
    let directory = Directory::new(DEV_INVENTORY);
    let plan = directory.plan().expect("the dev inventory projects");
    assert_eq!(
        plan.native["products"],
        json!([
            {"product": "breg", "project": "registry", "audience": "urn:example:registry"},
            {"product": "casework", "project": "casework", "audience": "urn:example:casework"},
        ])
    );
    assert!(plan.native.get("audiences").is_none());
    assert_eq!(
        development_product_kinds(&directory.root).unwrap(),
        ["breg", "casework"]
    );
}

#[test]
fn a_roles_only_service_file_leaves_the_inventory_with_dev() {
    let directory = Directory::new(DEV_INVENTORY)
        .service("roles:\n  clerk:\n    actorKind: service\n    accessProfiles: {breg: [clerk]}\n");
    let plan = directory.plan().expect("the dev inventory projects");
    assert_eq!(plan.native["products"][0]["product"], "breg");
}

#[test]
fn a_sibling_service_inventory_still_supplies_the_products() {
    let directory = Directory::new("audiences: {records: urn:example:registry}\n")
        .service("products:\n  breg:\n    projects:\n      records: {path: registry}\n");
    let plan = directory.plan().expect("the service inventory projects");
    assert_eq!(
        plan.native["products"],
        json!([{"product": "breg", "project": "registry", "audience": "urn:example:registry"}])
    );
    assert_eq!(
        development_product_kinds(&directory.root).unwrap(),
        ["breg"]
    );
}

#[test]
fn two_inventories_in_one_directory_are_refused_at_the_dev_products() {
    let directory = Directory::new(DEV_INVENTORY)
        .service("products:\n  breg:\n    projects:\n      breg: {path: registry}\n");
    let diagnostic = refusal(directory.plan().err().expect("two inventories"));
    assert_eq!(diagnostic.code, "rstack.service.dev-products");
    assert_eq!(diagnostic.path, "/products");
    assert_eq!(source_file(&diagnostic), "dev.yaml");
    let [related] = diagnostic.related.as_slice() else {
        panic!("expected the service inventory as the related location");
    };
    assert!(related.file.ends_with("service.yaml"), "{}", related.file);
    assert_eq!(related.path, "/products");
    assert_eq!(related.line, Some(4));
    assert!(development_product_kinds(&directory.root).is_err());
}

#[test]
fn the_retired_product_list_is_refused_with_the_mapping_named() {
    let directory = Directory::new(
        "products:\n  - {product: breg, project: registry, audience: urn:example:registry}\naudiences: {breg: urn:example:registry}\n",
    );
    let diagnostic = refusal(directory.plan().err().expect("the list is retired"));
    assert_eq!(diagnostic.code, "rstack.dev.products-list");
    assert_eq!(diagnostic.path, "/products");
    assert_eq!(
        diagnostic.suggested_action,
        "Write each product as products.<kind>.projects.<member>.path for breg, coordinator and evidence, or products.<kind>.path for every other kind, and move its audience to audiences.<member>."
    );
    let source = diagnostic.source.as_ref().expect("a located diagnostic");
    assert_eq!((source.line, source.column), (Some(6), Some(3)));
    assert_eq!(source_file(&diagnostic), "dev.yaml");
}

#[test]
fn a_directory_without_an_inventory_names_dev_yaml() {
    let directory = Directory::new("audiences: {breg: urn:example:registry}\n");
    let diagnostic = refusal(directory.plan().err().expect("no inventory"));
    assert_eq!(diagnostic.code, "rstack.service.projects");
    assert_eq!(source_file(&diagnostic), "dev.yaml");
}

#[test]
fn dev_inventory_refusals_point_into_dev_yaml() {
    let directory = Directory::new(&DEV_INVENTORY.replace("{path: registry}", "{path: missing}"));
    let diagnostic = refusal(directory.plan().err().expect("missing project"));
    assert_eq!(diagnostic.path, "/products/breg/projects/breg/path");
    assert_eq!(source_file(&diagnostic), "dev.yaml");

    let directory =
        Directory::new(&DEV_INVENTORY.replace("  casework: urn:example:casework\n", ""));
    let diagnostic = refusal(directory.plan().err().expect("missing audience"));
    assert_eq!(diagnostic.code, "rstack.service.dev-audience");
    assert_eq!(diagnostic.path, "/audiences");
    assert_eq!(source_file(&diagnostic), "dev.yaml");
}

#[test]
fn an_explicit_dev_config_uses_its_own_inventory_beside_a_roles_only_service() {
    let directory = Directory::new(DEV_INVENTORY)
        .service("roles:\n  clerk:\n    actorKind: service\n    accessProfiles: {breg: [clerk]}\n");
    let dev = directory.root.join("dev.yaml");
    let plan = plan(
        &directory.root.join("service.yaml"),
        Options {
            dev_config: Some(&dev),
            ..Default::default()
        },
    )
    .expect("the roles-only service plans with the dev inventory");
    assert_eq!(
        plan.dev_plan.expect("a dev projection")["products"][1],
        json!({"product": "casework", "project": "casework", "audience": "urn:example:casework"})
    );
}

#[test]
fn explicit_review_bindings_do_not_inspect_the_service_review_pair() {
    let directory = Directory::new(
        "audiences: {breg: urn:example:registry, casework: urn:example:casework}
bindings:
  bregReviewAuthority: {id: review, producer: requester, identity: producer}
  caseworkContextProvider: {id: source, action: approve, identity: reader}
",
    )
    .service(SERVICE_REVIEW_INVENTORY);
    let service = directory.root.join("service.yaml");
    let dev = directory.root.join("dev.yaml");
    let inspect = |document: &Document, _: &[Product]| {
        Err(problem(
            document,
            "rstack.service.review-inspection",
            "/products",
            "The projects could not be inspected.",
            "Check the owning tools.",
        ))
    };

    let explicit = plan(
        &service,
        Options {
            dev_config: Some(&dev),
            inspect_review: Some(&inspect),
            ..Default::default()
        },
    )
    .expect("an explicit plan does not need automatic review inspection");
    assert!(explicit.review_wiring.is_none());
    assert_eq!(
        explicit.dev_plan.unwrap()["bindings"],
        directory.settings().to_json_value()["bindings"]
    );
    let projection =
        development_plan_with_review(&directory.root, &directory.settings(), Some(&inspect))
            .expect("the runner does not inspect explicit review bindings");
    assert!(!projection.automatic_review);

    let standalone = plan(
        &service,
        Options {
            inspect_review: Some(&inspect),
            ..Default::default()
        },
    )
    .err()
    .expect("standalone service planning still inspects the review pair");
    assert_eq!(refusal(standalone).code, "rstack.service.review-inspection");
}

#[test]
fn shorthand_review_bindings_mark_the_projection_without_adding_a_plan_field() {
    let directory = Directory::new(
        "audiences: {breg: urn:example:registry, casework: urn:example:casework}
bindings:
  bregReviewAuthority: {producer: requester, identity: producer}
  caseworkContextProvider: {identity: reader}
",
    )
    .service(SERVICE_REVIEW_INVENTORY);
    let inspect = |_: &Document, _: &[Product]| {
        let digest = Digest::new(format!("sha256:{}", "a".repeat(64))).unwrap();
        Ok(Some(ReviewWiring {
            breg_project: LocalId::new("breg").unwrap(),
            casework_project: LocalId::new("casework").unwrap(),
            authority: LocalId::new("review").unwrap(),
            action: LocalId::new("approve").unwrap(),
            policy: LocalId::new("approval").unwrap(),
            context_provider: LocalId::new("source").unwrap(),
            source_namespace: ExternalId::new("urn:example:source").unwrap(),
            context_contract: ReviewContextContract {
                id: ExternalId::new("urn:example:contract").unwrap(),
                revision: digest.clone(),
                schema_digest: digest,
            },
            deployment_ref: ExternalId::new("source").unwrap(),
            admitted_producer_issuers: BTreeMap::from([(
                LocalId::new("requester").unwrap(),
                Url::new("https://issuer.example.test").unwrap(),
            )]),
            strict_policy_producers: BTreeSet::new(),
        }))
    };
    let projected =
        development_plan_with_review(&directory.root, &directory.settings(), Some(&inspect))
            .expect("the service review pair supplies the missing fields");
    assert!(projected.automatic_review);
    assert_eq!(
        projected.native["bindings"],
        json!({
            "bregReviewAuthority": {"id": "review", "producer": "requester", "identity": "producer"},
            "caseworkContextProvider": {"id": "source", "action": "approve", "identity": "reader"},
        })
    );
    assert!(projected.native.get("automaticReview").is_none());
}

#[test]
fn single_project_runner_products_take_a_path() {
    let directory = Directory::new(
        "products:\n  scheduling: {path: scheduling}\naudiences: {scheduling: urn:example:scheduling}\n",
    );
    fs::create_dir(directory.root.join("scheduling")).unwrap();
    fs::write(directory.root.join("scheduling/scheduling.yaml"), "").unwrap();
    let plan = directory.plan().expect("a scheduling project");
    assert_eq!(
        plan.native["products"],
        json!([{"product": "scheduling", "project": "scheduling", "audience": "urn:example:scheduling"}])
    );
}

const FUNCTION_SERVICE: &str = "products:
  breg:
    projects:
      permits: {path: registry}
  casework: {path: casework}
roles:
  officer:
    actorKind: human
    accessProfiles: {breg: [permit-reader]}
  intake:
    actorKind: service
    accessProfiles: {breg: [permit-intake]}
";

/// Plan a service with BReg, Casework, two roles and the given functions
/// section. Every function a test names has an entry file.
fn function_plan(functions: &str) -> Result<ServicePlan, Report> {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    for (project, manifest) in [("registry", "registry.yaml"), ("casework", "casework.yaml")] {
        fs::create_dir(root.join(project)).unwrap();
        fs::write(root.join(project).join(manifest), "").unwrap();
    }
    for id in [
        "review-inbox",
        "apply-for-permit",
        "fee-paid",
        "nightly-reminders",
    ] {
        fs::create_dir_all(root.join("functions").join(id)).unwrap();
        fs::write(root.join("functions").join(id).join("index.ts"), "").unwrap();
    }
    fs::write(
        root.join("service.yaml"),
        format!("{SERVICE_HEADER}{FUNCTION_SERVICE}{functions}"),
    )
    .unwrap();
    plan(&root.join("service.yaml"), Options::default())
}

fn codes_and_paths(report: &Report) -> BTreeSet<(String, String)> {
    report
        .diagnostics()
        .iter()
        .map(|diagnostic| (diagnostic.code.clone(), diagnostic.path.clone()))
        .collect()
}

fn found(items: &[(&str, &str)]) -> BTreeSet<(String, String)> {
    items
        .iter()
        .map(|(code, path)| ((*code).to_owned(), (*path).to_owned()))
        .collect()
}

fn id(value: &str) -> LocalId {
    LocalId::new(value).unwrap()
}

#[test]
fn a_function_list_is_refused_with_the_mapping_named() {
    let diagnostic = refusal(
        function_plan("functions: [review-inbox]\n")
            .err()
            .expect("the list form is retired"),
    );
    assert_eq!(diagnostic.code, "rstack.service.functions-list");
    assert_eq!(diagnostic.path, "/functions");
    assert_eq!(
        diagnostic.message,
        "Functions are a mapping of function IDs to their declarations, not a list."
    );
    assert!(
        diagnostic
            .suggested_action
            .contains("functions: {renew: {products: [licences]}}"),
        "{}",
        diagnostic.suggested_action
    );
    let source = diagnostic.source.as_ref().expect("a located diagnostic");
    assert_eq!((source.line, source.column), (Some(15), Some(12)));
    assert_eq!(source_file(&diagnostic), "service.yaml");
}

#[test]
fn a_function_map_resolves_products_callers_principal_secrets_and_limits() {
    let plan = function_plan(
        "functions:
  review-inbox:
    products: [permits, casework]
    callers:
      page: {roles: [officer]}
  apply-for-permit:
    products: [permits]
    principal: {role: intake, products: [permits]}
    callers:
      page: {}
    secrets: [sms-api-key]
  fee-paid:
    principal: {role: intake, products: [permits]}
    callers:
      webhook: {scheme: standard-webhooks}
    limits: {timeoutSeconds: 20}
  nightly-reminders:
    callers:
      machine: {roles: [intake]}
    limits: {timeoutSeconds: 900}
",
    )
    .expect("the declarations resolve");
    assert_eq!(
        plan.functions
            .keys()
            .map(LocalId::as_str)
            .collect::<Vec<_>>(),
        [
            "apply-for-permit",
            "fee-paid",
            "nightly-reminders",
            "review-inbox"
        ]
    );
    assert!(plan.functions[&id("fee-paid")].ends_with("functions/fee-paid/index.ts"));
    let declared = &plan.function_declarations;
    assert_eq!(
        declared[&id("review-inbox")],
        ServiceFunction {
            products: vec![id("permits"), id("casework")],
            page: Some(PageAccess::Roles(vec![id("officer")])),
            machine_roles: Vec::new(),
            webhook: None,
            principal: None,
            secrets: Vec::new(),
            timeout_seconds: 10,
        }
    );
    assert_eq!(
        declared[&id("apply-for-permit")],
        ServiceFunction {
            products: vec![id("permits")],
            page: Some(PageAccess::AnyRole),
            machine_roles: Vec::new(),
            webhook: None,
            principal: Some(FunctionPrincipal {
                role: id("intake"),
                products: vec![id("permits")],
            }),
            secrets: vec![id("sms-api-key")],
            timeout_seconds: 10,
        }
    );
    assert_eq!(
        declared[&id("fee-paid")],
        ServiceFunction {
            products: Vec::new(),
            page: None,
            machine_roles: Vec::new(),
            webhook: Some(WebhookScheme::StandardWebhooks),
            principal: Some(FunctionPrincipal {
                role: id("intake"),
                products: vec![id("permits")],
            }),
            secrets: Vec::new(),
            timeout_seconds: 20,
        }
    );
    assert_eq!(
        declared[&id("nightly-reminders")],
        ServiceFunction {
            products: Vec::new(),
            page: None,
            machine_roles: vec![id("intake")],
            webhook: None,
            principal: None,
            secrets: Vec::new(),
            timeout_seconds: 900,
        }
    );
    // The service plan report keeps one entry path per function.
    let report = serde_json::to_value(&plan).unwrap();
    assert!(report["functions"]["review-inbox"]
        .as_str()
        .unwrap()
        .ends_with("functions/review-inbox/index.ts"));
}

#[test]
fn an_empty_declaration_is_a_page_function_of_any_role_that_reaches_no_product() {
    let plan = function_plan("functions:\n  review-inbox: {}\n").expect("an empty declaration");
    assert_eq!(
        plan.function_declarations[&id("review-inbox")],
        ServiceFunction {
            products: Vec::new(),
            page: Some(PageAccess::AnyRole),
            machine_roles: Vec::new(),
            webhook: None,
            principal: None,
            secrets: Vec::new(),
            timeout_seconds: DEFAULT_FUNCTION_TIMEOUT_SECONDS,
        }
    );
}

#[test]
fn every_dangling_or_mistyped_function_reference_is_reported_in_one_run() {
    let report = function_plan(
        "functions:
  review-inbox:
    products: [permits, ledger]
    callers:
      page: {roles: [intake, clerk]}
      machine: {roles: [officer]}
  apply-for-permit:
    callers: {page: {}}
    principal: {role: intake, products: [casework, ledger]}
  fee-paid:
    callers: {machine: {roles: [intake]}}
    principal: {role: officer, products: [permits]}
",
    )
    .err()
    .expect("the references are refused");
    assert_eq!(
        codes_and_paths(&report),
        found(&[
            (
                "rstack.service.function-product",
                "/functions/review-inbox/products/1"
            ),
            (
                "rstack.service.function-role",
                "/functions/review-inbox/callers/page/roles/0"
            ),
            (
                "rstack.service.function-role",
                "/functions/review-inbox/callers/page/roles/1"
            ),
            (
                "rstack.service.function-role",
                "/functions/review-inbox/callers/machine/roles/0"
            ),
            (
                "rstack.service.function-principal",
                "/functions/apply-for-permit/principal/products/0"
            ),
            (
                "rstack.service.function-product",
                "/functions/apply-for-permit/principal/products/1"
            ),
            (
                "rstack.service.function-role",
                "/functions/fee-paid/principal/role"
            ),
        ])
    );
    let message = |path: &str| {
        report
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.path == path)
            .map(|diagnostic| diagnostic.message.clone())
            .unwrap()
    };
    assert_eq!(
        message("/functions/review-inbox/callers/page/roles/0"),
        "A page caller's role must be a human role."
    );
    assert_eq!(
        message("/functions/review-inbox/callers/page/roles/1"),
        "The function names a role this service does not declare."
    );
    assert_eq!(
        message("/functions/review-inbox/callers/machine/roles/0"),
        "A machine caller's role must be a service role."
    );
    assert_eq!(
        message("/functions/fee-paid/principal/role"),
        "A function principal's role must be a service role."
    );
    assert_eq!(
        message("/functions/apply-for-permit/principal/products/0"),
        "The principal's role has no access profile for this product."
    );
    for diagnostic in report.diagnostics() {
        assert_eq!(source_file(diagnostic), "service.yaml");
        let source = diagnostic.source.as_ref().unwrap();
        assert!(
            source.line.is_some() && source.column.is_some(),
            "{diagnostic:?}"
        );
    }
}

#[test]
fn a_function_that_acts_as_its_principal_must_declare_its_callers() {
    let diagnostic = refusal(
        function_plan(
            "functions:\n  apply-for-permit:\n    principal: {role: intake, products: [permits]}\n",
        )
        .err()
        .expect("a defaulted caller is refused beside a principal"),
    );
    assert_eq!(diagnostic.code, "rstack.service.function-principal");
    assert_eq!(diagnostic.path, "/functions/apply-for-permit/principal");
    assert_eq!(
        diagnostic.message,
        "A function that acts as its own service principal must declare who may call it."
    );
    assert!(diagnostic.suggested_action.contains("callers"));
}

#[test]
fn empty_function_lists_and_an_empty_callers_mapping_are_refused() {
    let report = function_plan(
        "functions:
  review-inbox:
    products: []
    callers: {}
    secrets: []
  apply-for-permit:
    callers:
      page: {roles: []}
      machine: {roles: []}
  fee-paid:
    callers: {page: {}}
    principal: {role: intake, products: []}
",
    )
    .err()
    .expect("empty members are refused");
    assert_eq!(
        codes_and_paths(&report),
        found(&[
            (
                "rstack.service.function-empty-list",
                "/functions/review-inbox/products"
            ),
            (
                "rstack.service.function-callers",
                "/functions/review-inbox/callers"
            ),
            (
                "rstack.service.function-empty-list",
                "/functions/review-inbox/secrets"
            ),
            (
                "rstack.service.function-empty-list",
                "/functions/apply-for-permit/callers/page/roles"
            ),
            (
                "rstack.service.function-empty-list",
                "/functions/apply-for-permit/callers/machine/roles"
            ),
            (
                "rstack.service.function-empty-list",
                "/functions/fee-paid/principal/products"
            ),
        ])
    );
}

#[test]
fn a_page_callable_function_runs_at_most_sixty_seconds() {
    let diagnostic = refusal(
        function_plan(
            "functions:
  review-inbox:
    limits: {timeoutSeconds: 61}
  nightly-reminders:
    callers: {machine: {roles: [intake]}}
    limits: {timeoutSeconds: 900}
",
        )
        .err()
        .expect("a page caller bounds the timeout"),
    );
    assert_eq!(diagnostic.code, "rstack.service.function-timeout");
    assert_eq!(
        diagnostic.path,
        "/functions/review-inbox/limits/timeoutSeconds"
    );
    assert_eq!(
        diagnostic.message,
        "A function with a page caller may run at most 60 seconds."
    );

    let plan = function_plan(
        "functions:\n  review-inbox:\n    callers: {page: {}, machine: {roles: [intake]}}\n    limits: {timeoutSeconds: 60}\n",
    )
    .expect("60 seconds is the page maximum");
    assert_eq!(
        plan.function_declarations[&id("review-inbox")].timeout_seconds,
        MAXIMUM_PAGE_FUNCTION_TIMEOUT_SECONDS
    );

    let diagnostic = refusal(
        function_plan(
            "functions:\n  nightly-reminders:\n    callers: {machine: {roles: [intake]}}\n    limits: {timeoutSeconds: 901}\n",
        )
        .err()
        .expect("the reader bounds every timeout"),
    );
    assert_eq!(diagnostic.code, "config.out-of-range");
    assert_eq!(
        diagnostic.path,
        "/functions/nightly-reminders/limits/timeoutSeconds"
    );
}
