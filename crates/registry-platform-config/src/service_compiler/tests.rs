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

/// The one error of a refusal. Warnings beside it are asserted on their own.
fn refusal(report: Report) -> Diagnostic {
    let errors = report
        .diagnostics()
        .iter()
        .filter(|diagnostic| diagnostic.severity == Severity::Error)
        .collect::<Vec<_>>();
    let [diagnostic] = errors.as_slice() else {
        panic!("expected exactly one error: {report}");
    };
    (*diagnostic).clone()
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

const FUNCTION_SERVICE: &str = "service:
  manifest: manifest.yaml
  publicService: permits
products:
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

/// The function service with a Coordinator project beside BReg and Casework.
fn coordinator_service() -> String {
    FUNCTION_SERVICE.replace(
        "  casework: {path: casework}\n",
        "  casework: {path: casework}\n  coordinator:\n    projects:\n      permit-flow: {path: coordinator}\n",
    )
}

/// Plan a service with BReg, Casework, two roles and the given functions
/// section. Every function a test names has an entry file.
fn function_plan(functions: &str) -> Result<ServicePlan, Report> {
    function_plan_with(FUNCTION_SERVICE, functions)
}

/// Plan `service` with the given functions section.
fn function_plan_with(service: &str, functions: &str) -> Result<ServicePlan, Report> {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    for (project, manifest) in [
        ("registry", "registry.yaml"),
        ("casework", "casework.yaml"),
        ("coordinator", "workflow.yaml"),
        ("evidence", "evidence.yaml"),
    ] {
        fs::create_dir(root.join(project)).unwrap();
        fs::write(root.join(project).join(manifest), "").unwrap();
    }
    fs::write(root.join("manifest.yaml"), "").unwrap();
    for id in [
        "review-inbox",
        "apply-for-permit",
        "assess-permit",
        "fee-paid",
        "nightly-reminders",
    ] {
        fs::create_dir_all(root.join("functions").join(id)).unwrap();
        fs::write(root.join("functions").join(id).join("index.ts"), "").unwrap();
    }
    fs::write(
        root.join("service.yaml"),
        format!("{SERVICE_HEADER}{service}{functions}"),
    )
    .unwrap();
    plan(&root.join("service.yaml"), Options::default())
}

/// The errors of a report, as codes and pointers.
fn codes_and_paths(report: &Report) -> BTreeSet<(String, String)> {
    report
        .diagnostics()
        .iter()
        .filter(|diagnostic| diagnostic.severity == Severity::Error)
        .map(|diagnostic| (diagnostic.code.clone(), diagnostic.path.clone()))
        .collect()
}

/// A plan's warnings, as codes and pointers.
fn warnings(plan: &ServicePlan) -> BTreeSet<(String, String)> {
    plan.warnings
        .iter()
        .map(|diagnostic| {
            assert_eq!(diagnostic.severity, Severity::Warning, "{diagnostic:?}");
            (diagnostic.code.clone(), diagnostic.path.clone())
        })
        .collect()
}

/// The limits of a function that declares only its timeout.
fn limits(timeout_seconds: u32) -> CompiledLimits {
    CompiledLimits {
        timeout_seconds,
        body_bytes: DEFAULT_FUNCTION_BODY_BYTES,
        per_caller: DEFAULT_FUNCTION_CONCURRENCY_PER_CALLER,
        total: DEFAULT_FUNCTION_CONCURRENCY_TOTAL,
    }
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
fn a_function_list_is_refused_with_the_same_ids_as_a_map() {
    let diagnostic = refusal(
        function_plan("functions: [review-inbox, fee-paid]\n")
            .err()
            .expect("the list form is retired"),
    );
    assert_eq!(diagnostic.code, "rstack.service.function-list-form");
    assert_eq!(diagnostic.path, "/functions");
    assert_eq!(diagnostic.message, "functions is a map since v0.53.0.");
    assert!(
        diagnostic
            .suggested_action
            .contains("functions: {review-inbox: {}, fee-paid: {}}"),
        "{}",
        diagnostic.suggested_action
    );
    let source = diagnostic.source.as_ref().expect("a located diagnostic");
    assert_eq!((source.line, source.column), (Some(18), Some(12)));
    assert_eq!(source_file(&diagnostic), "service.yaml");

    // An item that is not a function ID is never repeated.
    let diagnostic = refusal(
        function_plan("functions: [review-inbox, Not An Id]\n")
            .err()
            .expect("the list form is retired"),
    );
    assert_eq!(diagnostic.code, "rstack.service.function-list-form");
    assert!(
        !diagnostic.suggested_action.contains("Not An Id")
            && !diagnostic.suggested_action.contains("review-inbox"),
        "{}",
        diagnostic.suggested_action
    );
}

/// A product reference as the compiler resolves it.
fn product(name: &str, kind: ProductKind, project: bool, member: &str) -> ProductRef {
    ProductRef {
        name: id(name),
        kind,
        project: project.then(|| id(name)),
        member: member.to_owned(),
    }
}

/// The function a plan compiled under `name`.
fn compiled<'a>(plan: &'a ServicePlan, name: &str) -> &'a CompiledFunction {
    plan.compiled_functions
        .iter()
        .find(|function| function.id.as_str() == name)
        .unwrap_or_else(|| panic!("no function {name}"))
}

#[test]
fn a_connection_name_is_a_dns_label_of_at_most_thirty_characters() {
    for ending in ['a', '9'] {
        let name = format!("a{}{ending}", "-".repeat(28));
        assert!(
            function_plan(&format!("connections: {{{name}: {{kind: tcp}}}}\n")).is_ok(),
            "{name}"
        );
    }

    let report = function_plan("connections: {ledger-: {kind: postgres}}\n")
        .err()
        .expect("a DNS label cannot end in a hyphen");
    let finding = report
        .diagnostics()
        .iter()
        .find(|finding| finding.code == "rstack.service.connection-name")
        .unwrap();
    assert_eq!(finding.path, "/connections/ledger-");
    assert!(finding.message.contains("DNS label"), "{finding:?}");
    assert!(
        finding
            .suggested_action
            .contains("ending with a letter or digit"),
        "{finding:?}"
    );
}

#[test]
fn fd11_connections_validate_names_and_kinds() {
    for name in ["ledger_db".to_owned(), "a".repeat(31)] {
        let report = function_plan(&format!("connections:\n  {name}: {{kind: postgres}}\n"))
            .err()
            .expect("invalid connection name");
        assert!(codes_and_paths(&report).contains(&(
            "rstack.service.connection-name".to_owned(),
            format!("/connections/{name}"),
        )));
    }
    for name in ["A-ledger", "1-ledger"] {
        assert!(function_plan(&format!("connections:\n  {name}: {{kind: postgres}}\n")).is_err());
    }
    let report = function_plan("connections: {ledger: {kind: redis}}\n")
        .err()
        .expect("unknown connection kind");
    let finding = report
        .diagnostics()
        .iter()
        .find(|finding| finding.path == "/connections/ledger/kind")
        .unwrap();
    let guidance = format!("{} {}", finding.message, finding.suggested_action);
    assert!(
        guidance.contains("postgres") && guidance.contains("tcp"),
        "{guidance}"
    );
}

#[test]
fn fd11_connections_are_resolved_and_reserved_fields_refused() {
    for (input, code, path) in [
        (
            "functions: {review-inbox: {connections: [missing]}}\n",
            "rstack.service.function-unknown-connection",
            "/functions/review-inbox/connections/0",
        ),
        (
            "store: {}\n",
            "rstack.service.function-not-available",
            "/store",
        ),
        (
            "functions: {review-inbox: {store: {}}}\n",
            "rstack.service.function-not-available",
            "/functions/review-inbox/store",
        ),
        (
            "connections: {ledger: {kind: postgres, migrations: {}}}\n",
            "rstack.service.function-not-available",
            "/connections/ledger/migrations",
        ),
    ] {
        let report = function_plan(input).err().expect("refused");
        assert!(
            codes_and_paths(&report).contains(&(code.to_owned(), path.to_owned())),
            "{report:?}"
        );
    }
}

#[test]
fn fd11_connections_are_projected_and_unused_names_warn() {
    let maximum = "a".repeat(30);
    let plan = function_plan(&format!("connections:\n  {maximum}: {{kind: postgres}}\n  mainframe: {{kind: tcp}}\nfunctions:\n  review-inbox:\n    asCaller: [permits]\n    secrets: [sms-api-key]\n    connections: [{maximum}]\n"))
        .expect("service with connections compiles");
    let serialized = serde_json::to_value(&plan).unwrap();
    assert_eq!(
        serialized["connections"],
        serde_json::json!({(maximum.clone()): {"kind": "postgres"}, "mainframe": {"kind": "tcp"}})
    );
    assert_eq!(
        serialized["functionAccess"]["review-inbox"]["connections"],
        serde_json::json!([maximum])
    );
    assert_eq!(
        serialized["functionAccess"]["review-inbox"]["asCaller"],
        serde_json::json!(["permits"])
    );
    assert_eq!(
        serialized["functionAccess"]["review-inbox"]["secrets"],
        serde_json::json!(["sms-api-key"])
    );
    let function = compiled(&plan, "review-inbox");
    assert_eq!(function.connections, [id(&maximum)]);
    let manifest = serde_json::json!({
        "connections": plan.connections,
        "functions": [{"connections": plan.manifest_connections(function)}],
    });
    assert_eq!(manifest["connections"], serialized["connections"]);
    assert_eq!(
        manifest["functions"][0]["connections"],
        serde_json::json!([{"name": maximum, "kind": "postgres"}]),
    );
    assert!(warnings(&plan).contains(&(
        "rstack.service.connection-unused".to_owned(),
        "/connections/mainframe".to_owned()
    )));
}

#[test]
fn a_function_map_compiles_its_products_callers_identity_secrets_and_limits() {
    let plan = function_plan(
        "functions:
  review-inbox:
    asCaller: [permits, casework]
    callers:
      page: {roles: [officer]}
  apply-for-permit:
    asCaller: [permits]
    asService: {role: intake, products: [permits]}
    callers:
      page: {}
    secrets: [sms-api-key]
  fee-paid:
    asService: {role: intake, products: [permits]}
    callers:
      machine: {roles: [intake]}
    limits: {timeoutSeconds: 20}
  nightly-reminders:
    callers:
      machine: {}
    limits: {timeoutSeconds: 900}
",
    )
    .expect("the declarations compile");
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
    // Compiled functions are sorted by ID.
    assert_eq!(
        plan.compiled_functions
            .iter()
            .map(|function| function.id.as_str())
            .collect::<Vec<_>>(),
        [
            "apply-for-permit",
            "fee-paid",
            "nightly-reminders",
            "review-inbox"
        ]
    );
    let permits = product("permits", ProductKind::Breg, true, "permits");
    assert_eq!(
        *compiled(&plan, "review-inbox"),
        CompiledFunction {
            id: id("review-inbox"),
            entry: PathBuf::from("functions/review-inbox/index.ts"),
            as_caller: vec![
                permits.clone(),
                product("casework", ProductKind::Casework, false, "casework"),
            ],
            as_service: None,
            secrets: Vec::new(),
            connections: Vec::new(),
            outbound: Vec::new(),
            callers: CompiledCallers {
                page: Some(PageCallers {
                    roles: vec![id("officer")]
                }),
                machine: None,
                coordinator: false,
                public: false,
                public_browse: false,
            },
            limits: limits(10),
        }
    );
    assert_eq!(
        *compiled(&plan, "apply-for-permit"),
        CompiledFunction {
            id: id("apply-for-permit"),
            entry: PathBuf::from("functions/apply-for-permit/index.ts"),
            as_caller: vec![permits.clone()],
            as_service: Some(CompiledServiceIdentity {
                role: id("intake"),
                products: vec![permits.clone()],
            }),
            secrets: vec![id("sms-api-key")],
            connections: Vec::new(),
            outbound: Vec::new(),
            callers: CompiledCallers {
                page: Some(PageCallers { roles: Vec::new() }),
                machine: None,
                coordinator: false,
                public: false,
                public_browse: false,
            },
            limits: limits(10),
        }
    );
    assert_eq!(
        *compiled(&plan, "fee-paid"),
        CompiledFunction {
            id: id("fee-paid"),
            entry: PathBuf::from("functions/fee-paid/index.ts"),
            as_caller: Vec::new(),
            as_service: Some(CompiledServiceIdentity {
                role: id("intake"),
                products: vec![permits],
            }),
            secrets: Vec::new(),
            connections: Vec::new(),
            outbound: Vec::new(),
            callers: CompiledCallers {
                page: None,
                machine: Some(MachineCallers {
                    roles: vec![id("intake")]
                }),
                coordinator: false,
                public: false,
                public_browse: false,
            },
            limits: limits(20),
        }
    );
    // A machine caller without roles admits only the default caller client.
    assert_eq!(
        *compiled(&plan, "nightly-reminders"),
        CompiledFunction {
            id: id("nightly-reminders"),
            entry: PathBuf::from("functions/nightly-reminders/index.ts"),
            as_caller: Vec::new(),
            as_service: None,
            secrets: Vec::new(),
            connections: Vec::new(),
            outbound: Vec::new(),
            callers: CompiledCallers {
                page: None,
                machine: Some(MachineCallers { roles: Vec::new() }),
                coordinator: false,
                public: false,
                public_browse: false,
            },
            limits: limits(900),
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
fn an_empty_declaration_is_a_page_function_of_any_person_that_reaches_no_product() {
    let plan = function_plan("functions:\n  review-inbox: {}\n").expect("an empty declaration");
    assert_eq!(
        *compiled(&plan, "review-inbox"),
        CompiledFunction {
            id: id("review-inbox"),
            entry: PathBuf::from("functions/review-inbox/index.ts"),
            as_caller: Vec::new(),
            as_service: None,
            secrets: Vec::new(),
            connections: Vec::new(),
            outbound: Vec::new(),
            callers: CompiledCallers {
                page: Some(PageCallers { roles: Vec::new() }),
                machine: None,
                coordinator: false,
                public: false,
                public_browse: false,
            },
            limits: limits(DEFAULT_FUNCTION_TIMEOUT_SECONDS),
        }
    );
}

#[test]
fn a_product_reference_names_the_client_member_that_reaches_it() {
    let service = coordinator_service().replace(
        "      permit-flow: {path: coordinator}\n",
        "      permit-flow: {path: coordinator}\n      intake-flow: {path: coordinator}\n",
    );
    let plan = function_plan_with(
        &service,
        "functions:\n  review-inbox:\n    asCaller: [permit-flow]\n",
    )
    .expect("a named Coordinator project");
    assert_eq!(
        compiled(&plan, "review-inbox").as_caller,
        [product(
            "permit-flow",
            ProductKind::Coordinator,
            true,
            "permitFlow"
        )]
    );
    // A function names one Coordinator project by its kind, which is the
    // client's coordinator member.
    let plan = function_plan_with(
        &coordinator_service(),
        "functions:\n  review-inbox:\n    asCaller: [coordinator]\n",
    )
    .expect("one Coordinator project");
    assert_eq!(
        compiled(&plan, "review-inbox").as_caller,
        [ProductRef {
            name: id("coordinator"),
            kind: ProductKind::Coordinator,
            project: Some(id("permit-flow")),
            member: "coordinator".to_owned(),
        }]
    );
}

#[test]
fn coordinator_and_evidence_projects_cannot_use_reserved_client_members() {
    for (kind, label, fixture) in [
        ("coordinator", "Coordinator", coordinator_service()),
        (
            "evidence",
            "Evidence",
            FUNCTION_SERVICE.replace(
                "  casework: {path: casework}\n",
                "  casework: {path: casework}\n  evidence:\n    projects:\n      permit-flow: {path: evidence}\n",
            ),
        ),
    ] {
        for name in ["to-string", "then", "casework", "adapter", "render"] {
            let service = fixture.replace("permit-flow", name);
            let diagnostic = refusal(
                function_plan_with(&service, "")
                    .err()
                    .unwrap_or_else(|| panic!("reserved {kind} project name {name} was accepted")),
            );
            assert_eq!(diagnostic.code, "rstack.service.client-member");
            assert_eq!(diagnostic.path, format!("/products/{kind}/projects/{name}"));
            assert!(diagnostic.message.contains(label), "{diagnostic:?}");
        }
    }
}

#[test]
fn a_coordinator_project_can_use_its_own_kind_as_its_client_member() {
    let service = coordinator_service().replace(
        "      permit-flow: {path: coordinator}\n",
        "      permit-flow: {path: coordinator}\n      coordinator: {path: coordinator}\n",
    );
    let plan = function_plan_with(
        &service,
        "functions:\n  review-inbox:\n    asCaller: [coordinator, permit-flow]\n",
    )
    .expect("two Coordinator projects, including one named coordinator");
    assert_eq!(
        compiled(&plan, "review-inbox").as_caller,
        [
            product("coordinator", ProductKind::Coordinator, true, "coordinator"),
            product("permit-flow", ProductKind::Coordinator, true, "permitFlow"),
        ]
    );
    assert!(plan
        .products
        .iter()
        .filter(|product| product.product == "coordinator")
        .all(|product| product.member.is_none()));
}

#[test]
fn projects_of_different_kinds_cannot_share_a_camel_case_client_member() {
    let service = coordinator_service().replace(
        "      permit-flow: {path: coordinator}\n",
        "      permit-1: {path: coordinator}\n  evidence:\n    projects:\n      permit1: {path: evidence}\n",
    );
    let report = function_plan_with(&service, "")
        .err()
        .expect("permit-1 and permit1 both produce the member permit1");
    assert_eq!(
        codes_and_paths(&report),
        found(&[(
            "rstack.service.client-member",
            "/products/evidence/projects/permit1",
        )])
    );
}

#[test]
fn a_product_kind_is_refused_where_the_service_names_its_projects() {
    let two_flows = coordinator_service().replace(
        "      permit-flow: {path: coordinator}\n",
        "      permit-flow: {path: coordinator}\n      intake-flow: {path: coordinator}\n",
    );
    let report = function_plan_with(
        &two_flows,
        "functions:\n  review-inbox:\n    asCaller: [breg, coordinator, casework]\n",
    )
    .err()
    .expect("breg and coordinator are kinds here");
    assert_eq!(
        codes_and_paths(&report),
        found(&[
            (
                "rstack.service.function-product-spelling",
                "/functions/review-inbox/asCaller/0"
            ),
            (
                "rstack.service.function-product-spelling",
                "/functions/review-inbox/asCaller/1"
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
        message("/functions/review-inbox/asCaller/0"),
        "breg is a product kind. This service calls it permits."
    );
    assert_eq!(
        message("/functions/review-inbox/asCaller/1"),
        "coordinator is a product kind. This service calls them intake-flow and permit-flow."
    );

    // One Coordinator project is written as coordinator, not as its project
    // ID, and the next step names every spelling the service accepts.
    let diagnostic = refusal(
        function_plan_with(
            &coordinator_service(),
            "functions:\n  review-inbox:\n    asCaller: [permit-flow]\n",
        )
        .err()
        .expect("one Coordinator project is written by its kind"),
    );
    assert_eq!(diagnostic.code, "rstack.service.function-unknown-product");
    assert_eq!(
        diagnostic.message,
        "permit-flow is not a product of this service."
    );
    assert_eq!(
        diagnostic.suggested_action,
        "Use one of: casework, coordinator, permits."
    );
}

#[test]
fn a_project_id_can_use_the_breg_kind_spelling() {
    // Functions name BReg projects by ID. With two Evidence projects, breg
    // can name one of them while permits still resolves to BReg.
    let service = coordinator_service().replace(
        "  casework: {path: casework}\n",
        "  casework: {path: casework}\n  evidence:\n    projects:\n      breg: {path: evidence}\n      checks: {path: evidence}\n",
    );
    let plan = function_plan_with(
        &service,
        "functions:\n  review-inbox:\n    asCaller: [breg, permits]\n",
    )
    .expect("each project ID names one product");
    assert_eq!(
        compiled(&plan, "review-inbox").as_caller,
        [
            product("breg", ProductKind::Evidence, true, "breg"),
            product("permits", ProductKind::Breg, true, "permits"),
        ]
    );
}

#[test]
fn a_function_no_person_calls_may_not_act_as_its_caller() {
    let report = function_plan_with(
        &coordinator_service(),
        "functions:
  assess-permit:
    asCaller: [permits]
    callers: {coordinator: {}}
  nightly-reminders:
    asCaller: [casework]
    callers: {machine: {}}
  review-inbox:
    asCaller: [permits]
    callers: {page: {roles: [officer]}, machine: {}}
",
    )
    .err()
    .expect("asCaller needs a person among the callers");
    assert_eq!(
        codes_and_paths(&report),
        found(&[
            (
                "rstack.service.function-as-caller-without-person",
                "/functions/assess-permit/asCaller"
            ),
            (
                "rstack.service.function-as-caller-without-person",
                "/functions/nightly-reminders/asCaller"
            ),
        ])
    );
    let diagnostic = &report.diagnostics()[0];
    assert_eq!(
        diagnostic.message,
        "No caller of this function is a person, so asCaller has nobody to act as."
    );
    assert!(
        diagnostic.suggested_action.contains("asService"),
        "{}",
        diagnostic.suggested_action
    );
}

#[test]
fn a_secret_name_is_lower_case_letters_digits_and_hyphens() {
    let long = format!("s{}", "a".repeat(63));
    let report = function_plan(&format!(
        "functions:\n  review-inbox:\n    secrets: [sms-api-key, SMS_KEY, sms_key, 9lives, {long}]\n"
    ))
    .err()
    .expect("four names are refused");
    assert_eq!(
        codes_and_paths(&report),
        found(&[
            (
                "rstack.service.function-secret-name",
                "/functions/review-inbox/secrets/1"
            ),
            (
                "rstack.service.function-secret-name",
                "/functions/review-inbox/secrets/2"
            ),
            (
                "rstack.service.function-secret-name",
                "/functions/review-inbox/secrets/3"
            ),
            (
                "rstack.service.function-secret-name",
                "/functions/review-inbox/secrets/4"
            ),
        ])
    );
    // A refused name may be a value pasted by mistake, so no message repeats
    // it (CFG-SEC-3).
    for diagnostic in report
        .diagnostics()
        .iter()
        .filter(|diagnostic| diagnostic.severity == Severity::Error)
    {
        assert_eq!(diagnostic.message, "This is not a valid secret name.");
        assert!(!diagnostic.suggested_action.contains("SMS_KEY"));
        assert!(diagnostic.source.as_ref().unwrap().line.is_some());
    }

    let longest = "s".repeat(63);
    let plan = function_plan(&format!(
        "functions:\n  review-inbox:\n    secrets: [sms-api-key, k9, {longest}]\n"
    ))
    .expect("valid secret names");
    assert_eq!(
        compiled(&plan, "review-inbox").secrets,
        [id("sms-api-key"), id("k9"), id(&longest)]
    );
}

#[test]
fn function_secret_names_cannot_use_the_connection_credential_prefix() {
    let report =
        function_plan("functions: {review-inbox: {secrets: [connection-ledger, connection-]}}\n")
            .err()
            .expect("connection credential names are reserved");
    assert_eq!(
        codes_and_paths(&report),
        found(&[
            (
                "rstack.service.function-secret-reserved",
                "/functions/review-inbox/secrets/0"
            ),
            (
                "rstack.service.function-secret-reserved",
                "/functions/review-inbox/secrets/1"
            ),
        ])
    );
    for diagnostic in report
        .diagnostics()
        .iter()
        .filter(|diagnostic| diagnostic.severity == Severity::Error)
    {
        assert_eq!(
            diagnostic.message,
            "The connection- prefix is reserved for connection credentials in the function secrets directory."
        );
        assert!(!diagnostic.suggested_action.contains("connection-ledger"));
    }

    let plan =
        function_plan("functions: {review-inbox: {secrets: [connection, db-connection-key]}}\n")
            .expect("only the connection- prefix is reserved");
    assert_eq!(
        compiled(&plan, "review-inbox").secrets,
        [id("connection"), id("db-connection-key")]
    );
}

#[test]
fn a_service_with_functions_names_its_public_service() {
    let service = FUNCTION_SERVICE.replace(
        "service:\n  manifest: manifest.yaml\n  publicService: permits\n",
        "",
    );
    let diagnostic = refusal(
        function_plan_with(
            &service,
            "functions:\n  review-inbox: {callers: {page: {roles: [officer]}}}\n",
        )
        .err()
        .expect("functions need the service ID"),
    );
    assert_eq!(diagnostic.code, "rstack.service.function-service-id");
    assert_eq!(diagnostic.path, "/service");
    assert_eq!(
        diagnostic.message,
        "A service with functions needs service.publicService. It names the service to Session and the identity provider."
    );
    // A service file without functions still needs no service block.
    assert!(function_plan_with(&service, "").is_ok());
}

#[test]
fn outbound_lists_host_names_only() {
    let plan = function_plan(
        "functions:\n  review-inbox:\n    callers: {page: {roles: [officer]}}\n    outbound: [api.example.org, sms-gateway]\n",
    )
    .expect("host names");
    assert_eq!(
        compiled(&plan, "review-inbox").outbound,
        ["api.example.org", "sms-gateway"]
    );

    let report = function_plan(
        "functions:
  review-inbox:
    outbound: ['https://api.example.org', 'api.example.org:443', api.example.org/v1, API.example.org, -bad.example.org, a..b]
  fee-paid:
    callers: {machine: {}}
    outbound: []
",
    )
    .err()
    .expect("only host names are accepted");
    let mut expected = (0..6)
        .map(|index| {
            (
                "rstack.service.function-outbound-host".to_owned(),
                format!("/functions/review-inbox/outbound/{index}"),
            )
        })
        .collect::<BTreeSet<_>>();
    expected.insert((
        "rstack.service.function-empty-list".to_owned(),
        "/functions/fee-paid/outbound".to_owned(),
    ));
    assert_eq!(codes_and_paths(&report), expected);
    let diagnostic = report
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.path == "/functions/review-inbox/outbound/0")
        .unwrap();
    assert_eq!(
        diagnostic.message,
        "An outbound entry must be a host name, without scheme, port or path."
    );
}

#[test]
fn a_page_caller_without_roles_warns_that_any_signed_in_person_may_call() {
    let plan = function_plan(
        "functions:
  review-inbox: {}
  apply-for-permit:
    callers: {page: {}}
  assess-permit:
    callers: {page: {roles: [officer]}}
  fee-paid:
    callers: {machine: {}}
",
    )
    .expect("warnings never refuse the service");
    assert_eq!(
        warnings(&plan),
        found(&[
            (
                "rstack.service.function-any-signed-in-person",
                "/functions/review-inbox"
            ),
            (
                "rstack.service.function-any-signed-in-person",
                "/functions/apply-for-permit/callers/page"
            ),
        ])
    );
    let warning = &plan.warnings[0];
    assert_eq!(
        warning.message,
        "Any signed-in person may call this function from a page."
    );
    assert!(warning.source.as_ref().unwrap().line.is_some());

    // A refused service reports its warnings beside the errors.
    let report = function_plan("functions:\n  review-inbox:\n    limits: {timeoutSeconds: 61}\n")
        .err()
        .expect("the timeout is refused");
    assert_eq!(report.warning_count(), 1);
}

#[test]
fn body_size_and_concurrency_are_bounded_and_per_caller_stays_within_total() {
    let plan = function_plan(
        "functions:
  review-inbox:
    callers: {page: {roles: [officer]}}
    limits: {bodyBytes: 2048, concurrency: {perCaller: 2, total: 4}}
",
    )
    .expect("declared limits");
    assert_eq!(
        compiled(&plan, "review-inbox").limits,
        CompiledLimits {
            timeout_seconds: DEFAULT_FUNCTION_TIMEOUT_SECONDS,
            body_bytes: 2048,
            per_caller: 2,
            total: 4,
        }
    );
    assert_eq!(
        (
            DEFAULT_FUNCTION_BODY_BYTES,
            DEFAULT_FUNCTION_CONCURRENCY_PER_CALLER,
            DEFAULT_FUNCTION_CONCURRENCY_TOTAL
        ),
        (1_048_576, 8, 32)
    );

    let report = function_plan(
        "functions:
  review-inbox:
    callers: {page: {roles: [officer]}}
    limits: {concurrency: {perCaller: 40}}
  fee-paid:
    callers: {machine: {}}
    limits: {concurrency: {total: 4}}
",
    )
    .err()
    .expect("perCaller above total is refused");
    assert_eq!(
        codes_and_paths(&report),
        found(&[
            (
                "rstack.service.function-limit-range",
                "/functions/review-inbox/limits/concurrency/perCaller"
            ),
            (
                "rstack.service.function-limit-range",
                "/functions/fee-paid/limits/concurrency/total"
            ),
        ])
    );
    assert_eq!(
        report.diagnostics()[0].message,
        "concurrency.perCaller must not be above concurrency.total."
    );

    for (limits, pointer) in [
        ("{bodyBytes: 0}", "/functions/review-inbox/limits/bodyBytes"),
        (
            "{bodyBytes: 8388609}",
            "/functions/review-inbox/limits/bodyBytes",
        ),
        (
            "{concurrency: {perCaller: 65, total: 256}}",
            "/functions/review-inbox/limits/concurrency/perCaller",
        ),
        (
            "{concurrency: {total: 257}}",
            "/functions/review-inbox/limits/concurrency/total",
        ),
    ] {
        let diagnostic = refusal(
            function_plan(&format!(
                "functions:\n  review-inbox:\n    callers: {{page: {{roles: [officer]}}}}\n    limits: {limits}\n"
            ))
            .err()
            .expect("the reader bounds every limit"),
        );
        assert_eq!(diagnostic.code, "config.out-of-range", "{limits}");
        assert_eq!(diagnostic.path, pointer);
    }
}

#[test]
fn every_dangling_or_mistyped_function_reference_is_reported_in_one_run() {
    let report = function_plan(
        "functions:
  review-inbox:
    asCaller: [permits, ledger]
    callers:
      page: {roles: [intake, clerk]}
      machine: {roles: [officer]}
  apply-for-permit:
    callers: {page: {}}
    asService: {role: intake, products: [casework, ledger]}
  fee-paid:
    callers: {machine: {roles: [intake]}}
    asService: {role: officer, products: [permits]}
",
    )
    .err()
    .expect("the references are refused");
    assert_eq!(
        codes_and_paths(&report),
        found(&[
            (
                "rstack.service.function-unknown-product",
                "/functions/review-inbox/asCaller/1"
            ),
            (
                "rstack.service.function-role-kind",
                "/functions/review-inbox/callers/page/roles/0"
            ),
            (
                "rstack.service.function-unknown-role",
                "/functions/review-inbox/callers/page/roles/1"
            ),
            (
                "rstack.service.function-role-kind",
                "/functions/review-inbox/callers/machine/roles/0"
            ),
            (
                "rstack.service.function-role-no-access-profile",
                "/functions/apply-for-permit/asService/products/0"
            ),
            (
                "rstack.service.function-unknown-product",
                "/functions/apply-for-permit/asService/products/1"
            ),
            (
                "rstack.service.function-role-kind",
                "/functions/fee-paid/asService/role"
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
        message("/functions/review-inbox/asCaller/1"),
        "ledger is not a product of this service."
    );
    assert_eq!(
        message("/functions/review-inbox/callers/page/roles/0"),
        "intake has actorKind service. This field needs actorKind human."
    );
    assert_eq!(
        message("/functions/review-inbox/callers/page/roles/1"),
        "clerk is not a role of this service."
    );
    assert_eq!(
        message("/functions/review-inbox/callers/machine/roles/0"),
        "officer has actorKind human. This field needs actorKind service."
    );
    assert_eq!(
        message("/functions/fee-paid/asService/role"),
        "officer has actorKind human. This field needs actorKind service."
    );
    assert_eq!(
        message("/functions/apply-for-permit/asService/products/0"),
        "The role intake has no access profile for casework."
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
fn public_mode_accepts_a_function_with_its_own_service_role() {
    let plan = function_plan(
        "functions:
  review-inbox:
    callers: {public: {}}
    asService: {role: intake, products: [permits]}
  apply-for-permit:
    callers: {page: {roles: [officer]}}
",
    )
    .expect("a public function can use a dedicated service identity");
    let function = compiled(&plan, "review-inbox");
    assert!(function.callers.public);
    assert!(!function.callers.public_browse);
    assert!(function.callers.page.is_none());
    assert!(function.callers.machine.is_none());
    assert!(!function.callers.coordinator);
    assert!(function.as_caller.is_empty());
    assert_eq!(
        function.as_service.as_ref().map(|service| &service.role),
        Some(&id("intake"))
    );

    let browse = function_plan(
        "functions:
  review-inbox:
    callers: {public: {browse: owner-approved}}
    asService: {role: intake, products: [permits]}
",
    )
    .expect("public browse approval is accepted by the compiler");
    let browse_function = compiled(&browse, "review-inbox");
    assert!(browse_function.callers.public);
    assert!(browse_function.callers.public_browse);

    for (invalid, code) in [
        ("browse: true", "config.unknown-variant"),
        ("browse: approved", "config.unknown-variant"),
        ("browse: operator-approved", "config.unknown-variant"),
        ("browse: null", "config.null-value"),
    ] {
        let report = function_plan(&format!(
            "functions:\n  review-inbox:\n    callers: {{public: {{{invalid}}}}}\n    asService: {{role: intake, products: [permits]}}\n"
        ))
        .err()
        .expect("invalid browse marker is refused");
        assert!(
            codes_and_paths(&report).contains(&(
                code.to_owned(),
                "/functions/review-inbox/callers/public/browse".to_owned(),
            )),
            "{invalid}: {:?}",
            report.diagnostics()
        );
    }
}

#[test]
fn public_mode_refuses_other_callers_and_requires_a_dedicated_service_role() {
    for (text, code, path) in [
        (
            "    callers: {public: {}, page: {}}\n    asService: {role: intake, products: [permits]}\n",
            "rstack.service.function-public-caller",
            "/functions/review-inbox/callers/public",
        ),
        (
            "    callers: {public: {}, machine: {}}\n    asService: {role: intake, products: [permits]}\n",
            "rstack.service.function-public-caller",
            "/functions/review-inbox/callers/public",
        ),
        (
            "    callers: {public: {}}\n",
            "rstack.service.function-public-service-required",
            "/functions/review-inbox/callers/public",
        ),
        (
            "    callers: {public: {}}\n    asCaller: [permits]\n    asService: {role: intake, products: [permits]}\n",
            "rstack.service.function-as-caller-without-person",
            "/functions/review-inbox/asCaller",
        ),
        (
            "    callers: {public: {}}\n    asService: {role: intake, products: [permits]}\n  apply-for-permit:\n    callers: {page: {roles: [officer]}}\n    asService: {role: intake, products: [permits]}\n",
            "rstack.service.function-public-role-shared",
            "/functions/review-inbox/asService/role",
        ),
        (
            "    callers: {public: {}}\n    asService: {role: intake, products: [permits]}\n  apply-for-permit:\n    callers: {machine: {roles: [intake]}}\n",
            "rstack.service.function-public-role-shared",
            "/functions/review-inbox/asService/role",
        ),
    ] {
        let report = function_plan(&format!("functions:\n  review-inbox:\n{text}"))
            .err()
            .expect("an invalid public declaration is refused");
        assert!(
            codes_and_paths(&report).contains(&(code.to_owned(), path.to_owned())),
            "{:?}",
            report.diagnostics()
        );
    }
}

#[test]
fn a_function_that_acts_as_a_service_must_name_its_callers() {
    let diagnostic = refusal(
        function_plan(
            "functions:\n  apply-for-permit:\n    asService: {role: intake, products: [permits]}\n",
        )
        .err()
        .expect("a defaulted caller is refused beside asService"),
    );
    assert_eq!(diagnostic.code, "rstack.service.function-callers-required");
    // The finding sits on the function that lacks callers, as a missing
    // key does.
    assert_eq!(diagnostic.path, "/functions/apply-for-permit");
    assert_eq!(
        diagnostic.message,
        "A function that acts as a service must name its callers."
    );
    assert!(diagnostic.suggested_action.contains("callers"));
    assert!(diagnostic.source.as_ref().unwrap().line.is_some());
}

#[test]
fn empty_function_lists_and_an_empty_callers_mapping_are_refused() {
    let report = function_plan(
        "functions:
  review-inbox:
    asCaller: []
    callers: {}
    secrets: []
  apply-for-permit:
    callers:
      page: {roles: []}
      machine: {roles: []}
  fee-paid:
    callers: {page: {}}
    asService: {role: intake, products: []}
",
    )
    .err()
    .expect("empty members are refused");
    assert_eq!(
        codes_and_paths(&report),
        found(&[
            (
                "rstack.service.function-empty-list",
                "/functions/review-inbox/asCaller"
            ),
            (
                "rstack.service.function-callers-required",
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
                "/functions/fee-paid/asService/products"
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
        message("/functions/review-inbox/asCaller"),
        "asCaller is empty."
    );
    assert_eq!(
        message("/functions/apply-for-permit/callers/page/roles"),
        "callers.page.roles is empty."
    );
    let machine_roles = report
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.path == "/functions/apply-for-permit/callers/machine/roles")
        .unwrap();
    assert_eq!(
        machine_roles.suggested_action,
        "Leave roles out to admit only the service's default caller client, or list service roles to admit only clients holding one of them. Listing roles excludes the default caller client."
    );
    assert_eq!(
        message("/functions/review-inbox/callers"),
        "callers names no caller."
    );
}

#[test]
fn keys_reserved_for_a_later_release_are_refused_by_name() {
    let report = function_plan(
        "functions:
  review-inbox:
    schedule: {cron: '0 * * * *'}
    store: {}
    limits: {stream: true, rounds: 3, serviceCallsPerMinute: 10}
  fee-paid:
    callers:
      webhook: {scheme: standard-webhooks}
",
    )
    .err()
    .expect("reserved keys are refused");
    assert_eq!(
        codes_and_paths(&report),
        found(&[
            (
                "rstack.service.function-not-available",
                "/functions/review-inbox/schedule"
            ),
            (
                "rstack.service.function-not-available",
                "/functions/review-inbox/store"
            ),
            (
                "rstack.service.function-not-available",
                "/functions/review-inbox/limits/stream"
            ),
            (
                "rstack.service.function-not-available",
                "/functions/review-inbox/limits/rounds"
            ),
            (
                "rstack.service.function-not-available",
                "/functions/review-inbox/limits/serviceCallsPerMinute"
            ),
            (
                "rstack.service.function-not-available",
                "/functions/fee-paid/callers/webhook"
            ),
        ])
    );
    let webhook = report
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.path == "/functions/fee-paid/callers/webhook")
        .unwrap();
    assert_eq!(
        webhook.message,
        "callers.webhook is not available in this release."
    );
    for diagnostic in report.diagnostics() {
        assert!(diagnostic.source.as_ref().unwrap().line.is_some());
    }
}

#[test]
fn coordinator_and_machine_callers_need_no_roles() {
    let plan = function_plan_with(
        &coordinator_service(),
        "functions:
  assess-permit:
    callers: {coordinator: {}}
  nightly-reminders:
    callers: {machine: {}}
    limits: {timeoutSeconds: 900}
",
    )
    .expect("Coordinator and the default machine client need no role");
    assert_eq!(
        compiled(&plan, "assess-permit").callers,
        CompiledCallers {
            page: None,
            machine: None,
            coordinator: true,
            public: false,
            public_browse: false,
        }
    );
    assert_eq!(
        compiled(&plan, "nightly-reminders").callers.machine,
        Some(MachineCallers { roles: Vec::new() })
    );
    // A function only Coordinator calls may run as long as a machine one.
    let plan = function_plan_with(
        &coordinator_service(),
        "functions:\n  assess-permit:\n    callers: {coordinator: {}}\n    limits: {timeoutSeconds: 900}\n",
    )
    .expect("900 seconds without a page caller");
    assert_eq!(compiled(&plan, "assess-permit").limits.timeout_seconds, 900);
}

#[test]
fn a_declared_function_needs_its_entry_file() {
    let diagnostic = refusal(
        function_plan("functions:\n  renew: {}\n")
            .err()
            .expect("renew has no entry file"),
    );
    assert_eq!(diagnostic.code, "rstack.service.function-file-missing");
    assert_eq!(diagnostic.path, "/functions/renew");
    assert_eq!(
        diagnostic.message,
        "functions/renew/index.ts does not exist inside the workspace."
    );
}

#[test]
fn a_function_may_not_call_discovery() {
    let service = FUNCTION_SERVICE.replace(
        "  casework: {path: casework}\n",
        "  casework: {path: casework}\n  discovery: {path: discovery}\n",
    );
    let report = {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        for (project, manifest) in [
            ("registry", "registry.yaml"),
            ("casework", "casework.yaml"),
            ("discovery", "origins.yaml"),
            ("functions/review-inbox", "index.ts"),
            (".", "manifest.yaml"),
        ] {
            fs::create_dir_all(root.join(project)).unwrap();
            fs::write(root.join(project).join(manifest), "").unwrap();
        }
        fs::write(
            root.join("service.yaml"),
            format!(
                "{SERVICE_HEADER}{service}functions:\n  review-inbox:\n    asCaller: [discovery]\n"
            ),
        )
        .unwrap();
        plan(&root.join("service.yaml"), Options::default())
            .err()
            .expect("discovery is not callable")
    };
    let diagnostic = refusal(report);
    assert_eq!(
        diagnostic.code,
        "rstack.service.function-product-not-callable"
    );
    assert_eq!(diagnostic.path, "/functions/review-inbox/asCaller/0");
}

#[test]
fn a_coordinator_caller_needs_a_coordinator_project() {
    let diagnostic = refusal(
        function_plan("functions:\n  assess-permit:\n    callers: {coordinator: {}}\n")
            .err()
            .expect("the service has no Coordinator"),
    );
    assert_eq!(diagnostic.code, "rstack.service.function-no-coordinator");
    assert_eq!(
        diagnostic.path,
        "/functions/assess-permit/callers/coordinator"
    );
    assert_eq!(diagnostic.message, "This service has no Coordinator.");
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
    assert_eq!(diagnostic.code, "rstack.service.function-limit-range");
    assert_eq!(
        diagnostic.path,
        "/functions/review-inbox/limits/timeoutSeconds"
    );
    assert_eq!(
        diagnostic.message,
        "timeoutSeconds must be between 1 and 60 when a page may call the function."
    );

    let plan = function_plan(
        "functions:\n  review-inbox:\n    callers: {page: {}, machine: {}}\n    limits: {timeoutSeconds: 60}\n",
    )
    .expect("60 seconds is the page maximum");
    assert_eq!(
        compiled(&plan, "review-inbox").limits.timeout_seconds,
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

#[test]
fn the_declaration_digest_is_the_lower_case_hex_sha256_of_the_service_file() {
    assert_eq!(
        declaration_digest(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        declaration_digest(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn deployment_declaration_preserves_the_authored_bytes_around_ui_dev() {
    let flow_dev = "{command: [node, 'é, } # local'], url: 'http://127.0.0.1:5173/',}";
    let block_dev = "  dev:\n    command:\n    - node\n    - local.cjs\n    url: >-\n      http://localhost:5173/\n";
    let ordinary = "ui:\n  project: web\n  output: dist\n";
    let commented = "ui:\n  project: 'wéb' # project\n\n  # Keep the output spelling.\n  output: \"dist\"\n# Keep the trailer.\n";
    let flow = "ui: {project: 'wéb', output: \"dist\"}\n";
    let cases = [
        ("ordinary", ordinary.to_owned(), ordinary),
        (
            "first block",
            format!("ui:\n{block_dev}  project: web\n  output: dist\n"),
            ordinary,
        ),
        ("last block", format!("{ordinary}{block_dev}"), ordinary),
        (
            "trivia",
            commented.replace(
                "  # Keep",
                &format!("  \"d\\u0065v\": {flow_dev}\n  # Keep"),
            ),
            commented,
        ),
        (
            "explicit block key",
            format!("{ordinary}  ?\n    >-\n      dev\n  : {flow_dev}"),
            ordinary,
        ),
        (
            "first flow",
            format!("ui: {{? dev : {flow_dev}, project: 'wéb', output: \"dist\"}}\n"),
            flow,
        ),
        (
            "middle flow",
            format!("ui: {{project: 'wéb', dev: {flow_dev}, output: \"dist\"}}\n"),
            flow,
        ),
        (
            "last flow",
            format!("ui: {{project: 'wéb', output: \"dist\", dev: {flow_dev}}}\n"),
            flow,
        ),
        (
            "flow trailing comma",
            format!("ui: {{\n  project: web,\n  output: dist,\n  dev: {flow_dev},\n}}\n"),
            "ui: {\n  project: web,\n  output: dist,\n}\n",
        ),
        (
            "flow comments",
            format!("ui: {{project: web,\n  dev: {flow_dev}, # keep , }}\n  output: dist}}\n"),
            "ui: {project: web,\n   # keep , }\n  output: dist}\n",
        ),
        (
            "other dev key",
            format!("store: {{dev: 'keep'}}\n{ordinary}{block_dev}"),
            "store: {dev: 'keep'}\nui:\n  project: web\n  output: dist\n",
        ),
    ];
    let compile = |source: &str| {
        Reader::new("service.yaml")
            .decode::<ServiceFile>(source.as_bytes(), &Expect::one(&SERVICE_FORMAT))
            .unwrap_or_else(|report| panic!("{}", report.render_human()))
    };
    for (name, authored, deployed) in cases {
        for line_break in ["\n", "\r\n", "\r"] {
            let source = |body: &str| {
                format!("\u{feff}---\n{SERVICE_HEADER}{body}").replace('\n', line_break)
            };
            let authored = source(&authored);
            let deployed = source(deployed);
            let actual = deployment::declaration(authored.as_bytes(), &compile(&authored).document)
                .unwrap_or_else(|report| panic!("{name}: {}", report.render_human()));
            assert_eq!(
                std::str::from_utf8(&actual).unwrap(),
                deployed,
                "{name} with {line_break:?}"
            );
            let mut expected = compile(&authored).document.to_json_value();
            expected["ui"].as_object_mut().unwrap().remove("dev");
            assert_eq!(
                compile(&deployed).document.to_json_value(),
                expected,
                "{name}"
            );
        }
    }

    let authored = format!(
        r#"{{"apiVersion":"{SERVICE_API_VERSION}","kind":"RStackService","ui":{{"project":"wéb","d\u0065v":{{"command":["node"],"url":"http://localhost:5173/"}},"output":"dist"}}}}"#
    );
    let deployed = format!(
        r#"{{"apiVersion":"{SERVICE_API_VERSION}","kind":"RStackService","ui":{{"project":"wéb","output":"dist"}}}}"#
    );
    assert_eq!(
        deployment::declaration(authored.as_bytes(), &compile(&authored).document)
            .unwrap()
            .as_ref(),
        deployed.as_bytes()
    );
}

#[cfg(feature = "schema")]
#[test]
fn service_schema_explains_who_may_call_from_a_machine_or_coordinator() {
    let schema = serde_json::to_value(service_schema()).unwrap();
    assert_eq!(
        schema.pointer("/$defs/CallersDeclaration/properties/machine/description"),
        Some(&serde_json::json!(
            "Machine clients of this service. With no roles, only the service's generated caller client may call. With roles, only clients holding one of those roles may call. Use callers.coordinator for Coordinator."
        ))
    );
    assert_eq!(
        schema.pointer("/$defs/MachineCallersDeclaration/properties/roles/description"),
        Some(&serde_json::json!(
            "Service roles allowed to call the function. When this list is present, only clients holding one of these roles may call. Omit roles to admit only the service's generated caller client."
        ))
    );
}

#[test]
fn development_ui_url_keeps_the_shared_syntax_and_loopback_http_policy() {
    for (url, accepted) in [
        ("http://localhost/staff/", true),
        ("http://127.0.0.2:5173/staff/", true),
        ("http://[::1]:5173/staff/", true),
        ("http://127.1:5173/staff/", false),
        ("https://localhost:5173/staff/", false),
        ("http://192.0.2.1:5173/staff/", false),
        ("http://localhost:0/staff/", false),
        ("http://localhost:65536/staff/", false),
        ("http://user@localhost:5173/staff/", false),
        ("http://localhost:5173/team@staff/", false),
        ("http://localhost:5173/staff/?", false),
        ("http://localhost:5173/staff/#", false),
        ("/staff/", false),
    ] {
        let fixture = Directory::new("").service(&format!(
            "ui:\n  project: registry\n  output: dist\n  dev:\n    command: [node, front.mjs]\n    url: '{url}'\n"
        ));
        let compiled = plan(&fixture.root.join("service.yaml"), Options::default());
        if accepted {
            let dev = compiled.unwrap().ui.unwrap().dev.unwrap();
            assert_eq!(serde_json::to_value(dev).unwrap()["url"], url);
        } else {
            let diagnostic = refusal(compiled.err().expect(url));
            assert_eq!(diagnostic.path, "/ui/dev/url", "{url}");
        }
    }
}

#[test]
fn application_ui_requires_a_dedicated_canonical_page_prefix() {
    for (path, accepted) in [
        ("/staff/", true),
        ("/staffing/", true),
        ("/", false),
        ("/api/", false),
        ("/api/front/", false),
        ("/session/", false),
        ("/callback/", false),
        ("/health/", false),
        ("/staff//pages", false),
        ("/staff/../other", false),
        ("/staff%2Fpages", false),
    ] {
        let fixture = Directory::new("").service(&format!(
            "ui:\n  project: registry\n  output: dist\n  dev:\n    command: [node, front.mjs]\n    url: http://127.0.0.1:5173{path}\n"
        ));
        assert_eq!(
            development_ui(&fixture.root, &["/callback", "/health"]).is_ok(),
            accepted,
            "{path}"
        );
    }
}
