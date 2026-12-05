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
    ] {
        fs::create_dir(root.join(project)).unwrap();
        fs::write(root.join(project).join(manifest), "").unwrap();
    }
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
    assert_eq!((source.line, source.column), (Some(15), Some(12)));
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
            callers: CompiledCallers {
                page: Some(PageCallers {
                    roles: vec![id("officer")]
                }),
                machine: None,
                coordinator: false,
            },
            limits: CompiledLimits {
                timeout_seconds: 10
            },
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
            callers: CompiledCallers {
                page: Some(PageCallers { roles: Vec::new() }),
                machine: None,
                coordinator: false,
            },
            limits: CompiledLimits {
                timeout_seconds: 10
            },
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
            callers: CompiledCallers {
                page: None,
                machine: Some(MachineCallers {
                    roles: vec![id("intake")]
                }),
                coordinator: false,
            },
            limits: CompiledLimits {
                timeout_seconds: 20
            },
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
            callers: CompiledCallers {
                page: None,
                machine: Some(MachineCallers { roles: Vec::new() }),
                coordinator: false,
            },
            limits: CompiledLimits {
                timeout_seconds: 900
            },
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
            callers: CompiledCallers {
                page: Some(PageCallers { roles: Vec::new() }),
                machine: None,
                coordinator: false,
            },
            limits: CompiledLimits {
                timeout_seconds: DEFAULT_FUNCTION_TIMEOUT_SECONDS
            },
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
    // One Coordinator project is the client's coordinator member.
    let plan = function_plan_with(
        &coordinator_service(),
        "functions:\n  review-inbox:\n    asCaller: [permit-flow]\n",
    )
    .expect("one Coordinator project");
    assert_eq!(
        compiled(&plan, "review-inbox").as_caller,
        [product(
            "permit-flow",
            ProductKind::Coordinator,
            true,
            "coordinator"
        )]
    );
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
