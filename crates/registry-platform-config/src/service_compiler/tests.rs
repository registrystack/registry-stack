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
fn flow_projects_are_named_native_references_without_implicit_service_access() {
    let directory = Directory::new("").service(
        "products:
  flow:
    projects:
      permits: {path: permits}
      notices: {path: notices}
",
    );
    for project in ["notices", "permits"] {
        fs::create_dir(directory.root.join(project)).unwrap();
        fs::write(directory.root.join(project).join("flow.yaml"), "").unwrap();
    }
    let service = plan(&directory.root.join("service.yaml"), Options::default()).unwrap();
    assert_eq!(service.products.len(), 2);
    for (product, id) in service.products.iter().zip(["notices", "permits"]) {
        assert_eq!(product.id.as_str(), id);
        assert_eq!(product.product, "flow");
        assert_eq!(product.project, directory.root.join(id));
        assert!(product.member.is_none());
    }
    assert!(service.client_arguments.is_none());
    assert!(service.compiled_functions.is_empty());
}

#[test]
fn flow_only_plans_preserve_the_inventory_without_native_products() {
    let directory = Directory::new("audiences: {}\n")
        .service("products:\n  flow:\n    projects:\n      permits: {path: permits}\n");
    fs::create_dir(directory.root.join("permits")).unwrap();
    fs::write(directory.root.join("permits/flow.yaml"), "").unwrap();
    let plan = directory.plan().unwrap();
    assert_eq!(plan.native["products"], serde_json::json!([]));
    assert_eq!(plan.flows.projects[0].id.as_str(), "permits");
    assert_eq!(
        development_product_kinds(&directory.root).unwrap(),
        ["flow"]
    );
}

#[test]
fn stale_flow_bindings_are_refused_at_the_declared_key() {
    let directory = Directory::new("audiences: {}\nbindings: {flow: {retired: {}}}\n")
        .service("products: {flow: {projects: {desk: {path: desk}}}}\n");
    fs::create_dir(directory.root.join("desk")).unwrap();
    fs::write(directory.root.join("desk/flow.yaml"), "").unwrap();
    let diagnostic = refusal(directory.plan().err().unwrap());
    assert_eq!(diagnostic.path, "/bindings/flow/retired");
}

#[test]
fn a_flow_beside_other_products_is_left_out_of_the_native_plan() {
    let service = "products:
  breg: {projects: {registry: {path: registry}}}
  flow: {projects: {permits: {path: permits}}}
";
    let directory =
        Directory::new("audiences: {registry: urn:example:registry}\n").service(service);
    fs::create_dir(directory.root.join("permits")).unwrap();
    fs::write(directory.root.join("permits/flow.yaml"), "").unwrap();
    let plan = directory.plan().unwrap();
    let started = plan.native["products"].as_array().unwrap();
    assert_eq!(started.len(), 1);
    assert_eq!(started[0]["product"], "breg");
    assert_eq!(plan.flows.projects.len(), 1);
    assert_eq!(plan.flows.projects[0].id.as_str(), "permits");
    assert!(plan.flows.names("permits") && plan.flows.names("flow"));
    assert!(!plan.flows.names("registry"));

    let directory = Directory::new(
        "audiences: {registry: urn:example:registry, permits: urn:example:permits}\n",
    )
    .service(service);
    fs::create_dir(directory.root.join("permits")).unwrap();
    fs::write(directory.root.join("permits/flow.yaml"), "").unwrap();
    let diagnostic = refusal(directory.plan().err().unwrap());
    assert_eq!(diagnostic.code, "rstack.service.dev-audience");
    assert_eq!(diagnostic.path, "/audiences/permits");
    assert!(
        diagnostic.message.contains("Flow project"),
        "{}",
        diagnostic.message
    );
}

#[test]
fn a_flow_project_requires_its_own_manifest() {
    let directory = Directory::new("")
        .service("products:\n  flow:\n    projects:\n      permits: {path: registry}\n");
    let report = plan(&directory.root.join("service.yaml"), Options::default())
        .err()
        .unwrap();
    assert_eq!(refusal(report).path, "/products/flow/projects/permits/path");
}

/// The function service with Flow projects in place of Casework, and a
/// service role that may start flows.
fn flow_service(projects: &str) -> String {
    FUNCTION_SERVICE
        .replace(
            "  casework: {path: casework}\n",
            &format!("  flow:\n    projects: {projects}\n"),
        )
        .replace(
            "accessProfiles: {breg: [permit-intake]}",
            "accessProfiles: {breg: [permit-intake], flow: [permit-start]}",
        )
}

#[test]
fn declaring_flow_in_the_inventory_gives_no_role_access_to_it() {
    let service = flow_service("{orders: {path: flow}}").replace(", flow: [permit-start]", "");
    let report = function_plan_with(
        &service,
        "functions:\n  review-inbox:\n    callers: {page: {roles: [officer]}}\n    asService: {role: intake, products: [flow]}\n",
    )
    .err()
    .expect("the role has no access profile for Flow");
    assert_eq!(
        codes_and_paths(&report),
        found(&[(
            "rstack.service.function-role-no-access-profile",
            "/functions/review-inbox/asService/products/0"
        )])
    );
}

#[test]
fn a_function_reaches_one_flow_by_its_kind_and_each_of_several_by_its_id() {
    let plan = function_plan_with(
        &flow_service("{import-permit: {path: flow}}"),
        "functions:\n  review-inbox:\n    callers: {page: {roles: [officer]}}\n    asService: {role: intake, products: [permits, flow]}\n",
    )
    .expect("one Flow project");
    let products = |plan: &ServicePlan| {
        compiled(plan, "review-inbox")
            .as_service
            .as_ref()
            .unwrap()
            .products
            .clone()
    };
    assert_eq!(
        products(&plan),
        [
            product("permits", ProductKind::Breg, true, "permits"),
            ProductRef {
                name: id("flow"),
                kind: ProductKind::Flow,
                project: Some(id("import-permit")),
                member: "flow".to_owned(),
                role_key: id("flow"),
            },
        ]
    );

    let several = flow_service("{import-permit: {path: flow}, renewal: {path: flow}}").replace(
        "flow: [permit-start]",
        "import-permit: [permit-start], renewal: [permit-renew]",
    );
    let plan = function_plan_with(
        &several,
        "functions:\n  review-inbox:\n    callers: {page: {roles: [officer]}}\n    asService: {role: intake, products: [import-permit, renewal]}\n",
    )
    .expect("two Flow projects");
    assert_eq!(
        products(&plan),
        [
            one_of_several("import-permit", ProductKind::Flow, "importPermit"),
            one_of_several("renewal", ProductKind::Flow, "renewal"),
        ]
    );
    let without_renewal = several.replace(", renewal: [permit-renew]", "");
    let report = function_plan_with(
        &without_renewal,
        "functions:\n  review-inbox:\n    callers: {page: {roles: [officer]}}\n    asService: {role: intake, products: [import-permit, renewal]}\n",
    )
    .err()
    .expect("an import-permit profile must not grant renewal access");
    assert_eq!(
        codes_and_paths(&report),
        found(&[(
            "rstack.service.function-role-no-access-profile",
            "/functions/review-inbox/asService/products/1"
        )])
    );
    let diagnostic = refusal(
        function_plan_with(
            &several,
            "functions:\n  review-inbox:\n    callers: {page: {roles: [officer]}}\n    asService: {role: intake, products: [flow]}\n",
        )
        .err()
        .expect("flow is a kind here"),
    );
    assert_eq!(diagnostic.code, "rstack.service.function-product-spelling");
    assert_eq!(
        diagnostic.message,
        "flow is a product kind. This service calls them import-permit and renewal."
    );
}

#[test]
fn a_public_function_cannot_reach_flow() {
    let report = function_plan_with(
        &flow_service("{orders: {path: flow}}"),
        "functions:\n  review-inbox:\n    callers: {public: {}}\n    asService: {role: intake, products: [permits, flow]}\n",
    )
    .err()
    .expect("no visitor can start a flow");
    assert_eq!(
        codes_and_paths(&report),
        found(&[(
            "rstack.service.function-public-product",
            "/functions/review-inbox/asService/products/1"
        )])
    );
}

#[test]
fn a_function_cannot_reach_flow_as_its_caller() {
    let report = function_plan_with(
        &flow_service("{orders: {path: flow}}"),
        "functions:\n  review-inbox:\n    callers: {page: {roles: [officer]}}\n    asCaller: [permits, flow]\n    asService: {role: intake, products: [flow]}\n",
    )
    .err()
    .expect("Flow takes no token of a person");
    assert_eq!(
        codes_and_paths(&report),
        found(&[(
            "rstack.service.function-as-caller-product",
            "/functions/review-inbox/asCaller/1"
        )])
    );
}

#[test]
fn flow_projects_cannot_use_reserved_client_members() {
    for name in ["booking", "to-string", "document-generation"] {
        let diagnostic = refusal(
            function_plan_with(&flow_service(&format!("{{{name}: {{path: flow}}}}")), "")
                .err()
                .unwrap_or_else(|| panic!("reserved Flow project name {name} was accepted")),
        );
        assert_eq!(diagnostic.code, "rstack.service.client-member");
        assert_eq!(diagnostic.path, format!("/products/flow/projects/{name}"));
        assert!(diagnostic.message.contains("Flow"), "{diagnostic:?}");
    }
}

#[test]
fn licensing_example_projects_the_same_service_inventory_for_plan_and_dev() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/platform/examples/licensing")
        .canonicalize()
        .unwrap();
    let settings = read_settings(&root).unwrap();
    assert!(settings.span_of("/products").is_none());
    assert_eq!(
        development_product_kinds(&root).unwrap(),
        ["breg", "casework"]
    );
    let development = development_plan(&root, &settings).unwrap();
    assert_eq!(
        development.native["products"],
        json!([
            {"product": "breg", "project": "registry", "audience": "urn:example:licensing:registry"},
            {"product": "casework", "project": "casework", "audience": "urn:example:licensing:review"},
        ])
    );
    let service = plan(
        &root.join("service.yaml"),
        Options {
            dev_config: Some(&root.join("dev.yaml")),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(service.products.len(), 2);
    assert_eq!(service.dev_plan.unwrap(), development.native);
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
        "Write each product as products.<kind>.projects.<member>.path for breg, evidence and flow, or products.<kind>.path for every other kind, and move its audience to audiences.<member>."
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
    assert!(diagnostic.suggested_action.contains("service.yaml"));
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

/// A resolved pair whose authority is admitted through one producer.
fn review_pair(authority: &str, action: &str, provider: &str, producer: &str) -> ReviewWiring {
    let digest = Digest::new(format!("sha256:{}", "a".repeat(64))).unwrap();
    ReviewWiring {
        breg_project: LocalId::new("breg").unwrap(),
        casework_project: LocalId::new("casework").unwrap(),
        authority: LocalId::new(authority).unwrap(),
        action: LocalId::new(action).unwrap(),
        policy: LocalId::new("approval").unwrap(),
        context_provider: LocalId::new(provider).unwrap(),
        source_namespace: ExternalId::new("urn:example:source").unwrap(),
        context_contract: ReviewContextContract {
            id: ExternalId::new("urn:example:contract").unwrap(),
            revision: digest.clone(),
            schema_digest: digest,
        },
        deployment_ref: ExternalId::new(provider).unwrap(),
        admitted_producer_issuers: BTreeMap::from([(
            LocalId::new(producer).unwrap(),
            Url::new("https://issuer.example.test").unwrap(),
        )]),
        strict_policy_producers: BTreeSet::new(),
    }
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
        Ok(vec![review_pair(
            "review",
            "approve",
            "source",
            "requester",
        )])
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
fn several_review_pairs_are_bound_by_name_and_only_all_together() {
    let project = |bindings: &str, trusted_for_both: bool| {
        let directory = Directory::new(&format!(
            "audiences: {{breg: urn:example:registry, casework: urn:example:casework}}\nbindings:\n{bindings}"
        ))
        .service(SERVICE_REVIEW_INVENTORY);
        let inspect = |_: &Document, _: &[Product]| {
            let mut second = review_pair("second", "close", "second-source", "closer");
            if trusted_for_both {
                second.admitted_producer_issuers.insert(
                    LocalId::new("requester").unwrap(),
                    Url::new("https://issuer.example.test").unwrap(),
                );
            }
            Ok(vec![
                review_pair("review", "approve", "source", "requester"),
                second,
            ])
        };
        development_plan_with_review(&directory.root, &directory.settings(), Some(&inspect))
    };
    const AUTHORITIES: &str = "  bregReviewAuthorities:
    review: {producer: requester, identity: producer}
    second: {producer: closer, identity: second-producer}
";
    const PROVIDERS: &str = "  caseworkContextProviders:
    source: {identity: reader}
    second-source: {identity: second-reader}
";
    let both = format!("{AUTHORITIES}{PROVIDERS}");
    let bound = project(&both, false).expect("every pair is named");
    assert!(bound.automatic_review);
    assert_eq!(
        bound.native["bindings"],
        json!({
            "bregReviewAuthorities": {
                "review": {"id": "review", "producer": "requester", "identity": "producer"},
                "second": {"id": "second", "producer": "closer", "identity": "second-producer"},
            },
            "caseworkContextProviders": {
                "source": {"id": "source", "action": "approve", "reviewAuthority": "review", "identity": "reader"},
                "second-source": {"id": "second-source", "action": "close", "reviewAuthority": "second", "identity": "second-reader"},
            },
        })
    );

    let one = "  bregReviewAuthority: {producer: requester, identity: producer}
  caseworkContextProvider: {identity: reader}
";
    for (case, bindings, trusted_for_both, path) in [
        ("one pair of two", one.to_owned(), false, "/bindings"),
        (
            "both forms",
            format!("{both}  caseworkContextProvider: {{identity: reader}}\n"),
            false,
            "/bindings/caseworkContextProvider",
        ),
        ("one direction", AUTHORITIES.to_owned(), false, "/bindings"),
        (
            "a missing authority",
            both.replace(
                "    second: {producer: closer, identity: second-producer}\n",
                "",
            ),
            false,
            "/bindings/bregReviewAuthorities",
        ),
        (
            "the producer of the other authority",
            both.replace("producer: closer", "producer: requester"),
            false,
            "/bindings/bregReviewAuthorities/second/producer",
        ),
        (
            "a producer trusted for both authorities",
            both.clone(),
            true,
            "/bindings/bregReviewAuthorities/review/producer",
        ),
        (
            "an authored review authority",
            both.replace(
                "{identity: reader}",
                "{identity: reader, reviewAuthority: second}",
            ),
            false,
            "/bindings/caseworkContextProviders/source/reviewAuthority",
        ),
    ] {
        let report = project(&bindings, trusted_for_both).err().expect(case);
        let diagnostic = refusal(report);
        assert_eq!(diagnostic.code, "rstack.service.review-binding", "{case}");
        assert_eq!(diagnostic.path, path, "{case}: {}", diagnostic.message);
    }
}

#[test]
fn single_project_runner_products_take_a_path() {
    let directory = Directory::new(
        "products:\n  booking: {path: booking}\naudiences: {booking: urn:example:booking}\n",
    );
    fs::create_dir(directory.root.join("booking")).unwrap();
    fs::write(directory.root.join("booking/booking.yaml"), "").unwrap();
    let plan = directory.plan().expect("a booking project");
    assert_eq!(
        plan.native["products"],
        json!([{"product": "booking", "project": "booking", "audience": "urn:example:booking"}])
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

#[test]
fn retired_coordinator_declarations_are_refused_at_their_source() {
    for (service, functions, path) in [
        (coordinator_service(), "", "/products/coordinator"),
        (
            FUNCTION_SERVICE.to_owned(),
            "functions: {review-inbox: {callers: {coordinator: {}}}}\n",
            "/functions/review-inbox/callers/coordinator",
        ),
    ] {
        let report = function_plan_with(&service, functions)
            .err()
            .expect("a retired declaration cannot authorize service calls");
        assert_eq!(
            codes_and_paths(&report),
            found(&[("config.removed-key", path)])
        );
        assert!(refusal(report)
            .suggested_action
            .contains("Coordinator is retired"));
    }
}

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
        ("letters", "document-generation.yaml"),
        ("appointments", "booking.yaml"),
        ("notices", "notifications.yaml"),
        ("evidence", "evidence.yaml"),
        ("flow", "flow.yaml"),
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
        stream: None,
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

/// The only product of its kind, as the compiler resolves a reference to it.
fn product(name: &str, kind: ProductKind, project: bool, member: &str) -> ProductRef {
    ProductRef {
        name: id(name),
        kind,
        project: project.then(|| id(name)),
        member: member.to_owned(),
        role_key: id(kind.as_str()),
    }
}

/// One of several projects of a kind. A role names it by its ID as well.
fn one_of_several(name: &str, kind: ProductKind, member: &str) -> ProductRef {
    ProductRef {
        role_key: id(name),
        ..product(name, kind, true, member)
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
            "connections: {ledger: {kind: postgres, migrations: {}}}\n",
            "config.expected-string",
            "/connections/ledger/migrations",
        ),
        (
            "connections: {ledger: {kind: postgres, migrations: []}}\n",
            "config.expected-string",
            "/connections/ledger/migrations",
        ),
        (
            "connections: {ledger: {kind: postgres, migrations: null}}\n",
            "config.null-value",
            "/connections/ledger/migrations",
        ),
        (
            "connections: {_store: {kind: postgres}}\n",
            "config.invalid-value",
            "/connections/_store",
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
fn store_collections_are_shared_by_the_functions_that_list_them() {
    let plan = function_plan(
        "store:\n  collections: [cursors, leases]\nfunctions:\n  review-inbox:\n    store: [cursors, leases]\n  fee-paid:\n    callers: {page: {roles: [officer]}}\n    store: [cursors]\n",
    )
    .expect("a store shared by two functions compiles");
    assert_eq!(plan.store, [id("cursors"), id("leases")]);
    assert_eq!(
        compiled(&plan, "review-inbox").store,
        [id("cursors"), id("leases")]
    );
    assert_eq!(compiled(&plan, "fee-paid").store, [id("cursors")]);
    assert!(
        !warnings(&plan)
            .iter()
            .any(|(code, _)| code == "rstack.service.collection-unused"),
        "{:?}",
        plan.warnings
    );
    let serialized = serde_json::to_value(&plan).unwrap();
    assert_eq!(serialized["store"], json!(["cursors", "leases"]));
    assert_eq!(
        serialized["functionAccess"]["review-inbox"]["store"],
        json!(["cursors", "leases"])
    );
    assert_eq!(
        serialized["functionAccess"]["fee-paid"]["store"],
        json!(["cursors"])
    );
}

#[test]
fn an_omitted_store_leaves_the_plan_unchanged() {
    let plan = function_plan("functions:\n  review-inbox: {}\n")
        .expect("a service without a store compiles");
    assert!(plan.store.is_empty());
    assert!(compiled(&plan, "review-inbox").store.is_empty());
    let serialized = serde_json::to_value(&plan).unwrap();
    assert!(serialized.get("store").is_none(), "{serialized}");
    assert_eq!(
        serialized["functionAccess"]["review-inbox"],
        json!({"asCaller": [], "secrets": [], "connections": []})
    );
}

#[test]
fn a_function_store_names_a_declared_collection() {
    let report = function_plan(
        "store:\n  collections: [cursors]\nfunctions:\n  review-inbox:\n    store: [cursors, leases]\n",
    )
    .err()
    .expect("an undeclared collection is refused");
    let diagnostic = refusal(report);
    assert_eq!(
        diagnostic.code,
        "rstack.service.function-unknown-collection"
    );
    assert_eq!(diagnostic.path, "/functions/review-inbox/store/1");
    assert_eq!(
        diagnostic.message,
        "leases is not a store collection of this service."
    );
    assert_eq!(
        diagnostic.suggested_action,
        "Use a name declared under store.collections in service.yaml."
    );
    assert!(diagnostic.source.as_ref().unwrap().line.is_some());

    // Without a store, every listed name is unknown.
    let report = function_plan("functions:\n  review-inbox:\n    store: [cursors]\n")
        .err()
        .expect("a function store needs the service store");
    assert_eq!(
        codes_and_paths(&report),
        found(&[(
            "rstack.service.function-unknown-collection",
            "/functions/review-inbox/store/0"
        )])
    );

    // The declaration-only access report refuses it too.
    let bytes = format!(
        "{SERVICE_HEADER}{FUNCTION_SERVICE}store:\n  collections: [cursors]\nfunctions:\n  review-inbox:\n    store: [leases]\n"
    );
    let diagnostic = refusal(
        access_report::AccessReport::from_declaration("service.yaml", bytes.as_bytes())
            .expect_err("the access report refuses an undeclared collection"),
    );
    assert_eq!(
        diagnostic.code,
        "rstack.service.function-unknown-collection"
    );
    assert_eq!(diagnostic.path, "/functions/review-inbox/store/0");
}

#[test]
fn a_store_collection_no_function_lists_warns() {
    let plan = function_plan(
        "store:\n  collections: [cursors, leases]\nfunctions:\n  review-inbox:\n    store: [cursors]\n",
    )
    .expect("an unused collection only warns");
    let unused = plan
        .warnings
        .iter()
        .filter(|diagnostic| diagnostic.code == "rstack.service.collection-unused")
        .collect::<Vec<_>>();
    let [unused] = unused.as_slice() else {
        panic!("expected one unused collection: {:?}", plan.warnings);
    };
    assert_eq!(unused.severity, Severity::Warning);
    assert_eq!(unused.path, "/store/collections/1");
    assert_eq!(unused.message, "No function lists the collection leases.");
    assert_eq!(
        unused.suggested_action,
        "Remove the unused collection or list it in a function that uses it."
    );
    assert_eq!(plan.store, [id("cursors"), id("leases")]);
}

#[test]
fn a_store_collection_name_follows_the_connection_name_rule() {
    let maximum = "a".repeat(30);
    let plan = function_plan(&format!(
        "store:\n  collections: [{maximum}]\nfunctions:\n  review-inbox:\n    store: [{maximum}]\n"
    ))
    .expect("a 30-character DNS label is a collection name");
    assert_eq!(plan.store, [id(&maximum)]);

    for name in ["seen_events".to_owned(), "a".repeat(31), "seen-".to_owned()] {
        let report = function_plan(&format!("store:\n  collections: [cursors, {name}]\n"))
            .err()
            .expect("an invalid collection name is refused");
        let diagnostic = refusal(report);
        assert_eq!(diagnostic.code, "rstack.service.collection-name", "{name}");
        assert_eq!(diagnostic.path, "/store/collections/1", "{name}");
        assert_eq!(diagnostic.message, "A collection name must be a DNS label.");
        assert_eq!(
            diagnostic.suggested_action,
            "Use 1 to 30 lower-case letters, digits and hyphens, starting with a letter and ending with a letter or digit."
        );
    }
    for name in ["_store", "Cursors", "1-cursors"] {
        let report = function_plan(&format!("store:\n  collections: [{name}]\n"))
            .err()
            .expect("a collection name is a local ID");
        assert_eq!(
            codes_and_paths(&report),
            found(&[("config.invalid-value", "/store/collections/0")]),
            "{name}"
        );
    }
}

#[test]
fn a_store_collection_is_declared_and_listed_once() {
    for (input, path) in [
        ("store:\n  collections: [cursors, cursors]\n", "/store/collections/1"),
        (
            "store:\n  collections: [cursors]\nfunctions:\n  review-inbox:\n    store: [cursors, cursors]\n",
            "/functions/review-inbox/store/1",
        ),
    ] {
        let report = function_plan(input).err().expect("a repeated name is refused");
        assert_eq!(
            codes_and_paths(&report),
            found(&[("config.duplicate-item", path)]),
            "{input}"
        );
    }
}

#[test]
fn a_malformed_store_is_refused_where_it_is_written() {
    for (input, code, path) in [
        ("store: {}\n", "config.missing-key", "/store"),
        ("store: []\n", "config.invalid-type", "/store"),
        ("store: [cursors]\n", "config.invalid-type", "/store"),
        (
            "store: {collections: cursors}\n",
            "config.invalid-type",
            "/store/collections",
        ),
        (
            "store: {collections: [cursors], expiry: 60}\n",
            "config.unknown-key",
            "/store/expiry",
        ),
        (
            "store: {collections: []}\n",
            "rstack.service.function-empty-list",
            "/store/collections",
        ),
        ("store: null\n", "config.null-value", "/store"),
        (
            "store: {collections: [cursors]}\nfunctions: {review-inbox: {store: []}}\n",
            "rstack.service.function-empty-list",
            "/functions/review-inbox/store",
        ),
        (
            "store: {collections: [cursors]}\nfunctions: {review-inbox: {store: {}}}\n",
            "config.invalid-type",
            "/functions/review-inbox/store",
        ),
        (
            "store: {collections: [cursors]}\nfunctions: {review-inbox: {store: cursors}}\n",
            "config.invalid-type",
            "/functions/review-inbox/store",
        ),
        (
            "store: {collections: [cursors]}\nfunctions: {review-inbox: {store: {collections: [cursors]}}}\n",
            "config.invalid-type",
            "/functions/review-inbox/store",
        ),
    ] {
        let report = function_plan(input).err().expect("refused");
        assert!(
            codes_and_paths(&report).contains(&(code.to_owned(), path.to_owned())),
            "{input}: {report:?}"
        );
    }
}

#[test]
fn postgres_connection_accepts_relative_migrations_folder_and_orders_sql_files() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    for (project, manifest) in [("registry", "registry.yaml"), ("casework", "casework.yaml")] {
        fs::create_dir(root.join(project)).unwrap();
        fs::write(root.join(project).join(manifest), "").unwrap();
    }
    fs::write(root.join("manifest.yaml"), "").unwrap();
    fs::create_dir_all(root.join("functions/review-inbox")).unwrap();
    fs::write(root.join("functions/review-inbox/index.ts"), "").unwrap();
    let migrations_dir = root.join("migrations/ledger");
    fs::create_dir_all(&migrations_dir).unwrap();
    for name in [
        "0010_add_index.sql",
        "0002_seed_roles.sql",
        "0000_bootstrap.sql",
        "0100_audit-view_1.sql",
    ] {
        fs::write(migrations_dir.join(name), "SELECT 1;\n").unwrap();
    }
    fs::write(
        root.join("service.yaml"),
        format!(
            "{SERVICE_HEADER}{FUNCTION_SERVICE}connections:\n  ledger:\n    kind: postgres\n    migrations: migrations/ledger\nfunctions:\n  review-inbox:\n    asCaller: [permits]\n    connections: [ledger]\n"
        ),
    )
    .unwrap();

    let compiled_plan = plan(&root.join("service.yaml"), Options::default())
        .expect("postgres connection with valid migrations folder compiles");
    let expected_files = vec![
        "0000_bootstrap.sql".to_owned(),
        "0002_seed_roles.sql".to_owned(),
        "0010_add_index.sql".to_owned(),
        "0100_audit-view_1.sql".to_owned(),
    ];
    assert_eq!(
        compiled_plan.connections[&id("ledger")],
        CompiledConnection {
            kind: ConnectionKind::Postgres,
            migrations: Some(CompiledMigrations {
                directory: migrations_dir.clone(),
                files: expected_files.clone(),
            }),
        }
    );
    let serialized = serde_json::to_value(&compiled_plan).unwrap();
    assert_eq!(
        serialized["connections"]["ledger"],
        json!({
            "kind": "postgres",
            "migrations": {
                "directory": migrations_dir,
                "files": expected_files,
            }
        })
    );
    let round_trip: CompiledConnection =
        serde_json::from_value(serialized["connections"]["ledger"].clone()).unwrap();
    assert_eq!(round_trip, compiled_plan.connections[&id("ledger")]);
    let function = compiled(&compiled_plan, "review-inbox");
    assert_eq!(
        serde_json::to_value(compiled_plan.manifest_connections(function)).unwrap(),
        json!([{"name": "ledger", "kind": "postgres"}])
    );

    // An empty migrations directory is valid and projects an empty ordered list.
    let empty_dir = root.join("migrations/empty");
    fs::create_dir_all(&empty_dir).unwrap();
    fs::write(
        root.join("service.yaml"),
        format!(
            "{SERVICE_HEADER}{FUNCTION_SERVICE}connections:\n  ledger:\n    kind: postgres\n    migrations: migrations/empty\n  plain:\n    kind: postgres\nfunctions:\n  review-inbox:\n    asCaller: [permits]\n    connections: [ledger, plain]\n"
        ),
    )
    .unwrap();
    let compiled_empty = plan(&root.join("service.yaml"), Options::default())
        .expect("empty migrations folder compiles");
    assert_eq!(
        compiled_empty.connections[&id("ledger")],
        CompiledConnection {
            kind: ConnectionKind::Postgres,
            migrations: Some(CompiledMigrations {
                directory: empty_dir,
                files: Vec::new(),
            }),
        }
    );
    // Absence stays byte-compatible with the prior connection representation.
    assert_eq!(
        serde_json::to_string(&compiled_empty.connections[&id("plain")]).unwrap(),
        r#"{"kind":"postgres"}"#
    );
    assert_eq!(
        serde_json::from_str::<CompiledConnection>(r#"{"kind":"postgres"}"#).unwrap(),
        CompiledConnection {
            kind: ConnectionKind::Postgres,
            migrations: None,
        }
    );
}

#[test]
fn postgres_migrations_respect_workspace_root_and_refuse_invalid_paths() {
    let outside = tempfile::tempdir().unwrap();
    let outside_root = outside.path().canonicalize().unwrap();
    let outside_dir = outside_root.join("outside-migrations");
    fs::create_dir_all(&outside_dir).unwrap();
    fs::write(outside_dir.join("0001_init.sql"), "SELECT 1;\n").unwrap();

    let workspace = tempfile::tempdir().unwrap();
    let workspace_root = workspace.path().canonicalize().unwrap();
    let shared_migrations = workspace_root.join("shared/migrations");
    fs::create_dir_all(&shared_migrations).unwrap();
    fs::write(shared_migrations.join("0001_init.sql"), "SELECT 1;\n").unwrap();

    let service_dir = workspace_root.join("service");
    fs::create_dir_all(&service_dir).unwrap();
    for (project, manifest) in [("registry", "registry.yaml"), ("casework", "casework.yaml")] {
        fs::create_dir(service_dir.join(project)).unwrap();
        fs::write(service_dir.join(project).join(manifest), "").unwrap();
    }
    fs::write(service_dir.join("manifest.yaml"), "").unwrap();
    fs::write(service_dir.join("not-a-dir.sql"), "SELECT 1;\n").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside_dir, service_dir.join("escape-link")).unwrap();

    let write_service = |migrations: &str| {
        fs::write(
            service_dir.join("service.yaml"),
            format!(
                "{SERVICE_HEADER}{FUNCTION_SERVICE}connections:\n  ledger:\n    kind: postgres\n    migrations: {migrations}\n"
            ),
        )
        .unwrap();
    };

    // Parent traversal stays valid when an explicit workspace_root contains it.
    write_service("../shared/migrations");
    let shared = plan(
        &service_dir.join("service.yaml"),
        Options {
            workspace_root: Some(&workspace_root),
            ..Default::default()
        },
    )
    .expect("relative path inside explicit workspace_root succeeds");
    assert_eq!(
        shared.connections[&id("ledger")].migrations,
        Some(CompiledMigrations {
            directory: shared_migrations,
            files: vec!["0001_init.sql".to_owned()],
        })
    );

    // Without an enclosing workspace_root, the same parent traversal escapes.
    let escaped = refusal(
        plan(&service_dir.join("service.yaml"), Options::default())
            .err()
            .expect("parent traversal outside default workspace fails"),
    );
    assert_eq!(escaped.code, "rstack.service.path");
    assert_eq!(escaped.path, "/connections/ledger/migrations");
    assert!(escaped.source.as_ref().and_then(|s| s.line).is_some());

    let mut invalid_paths = vec![
        "\"\"".to_owned(),
        format!("\"{}\"", outside_dir.display()),
        "migrations/missing".to_owned(),
        "not-a-dir.sql".to_owned(),
        "../../outside-migrations".to_owned(),
    ];
    #[cfg(unix)]
    invalid_paths.push("escape-link".to_owned());

    for authored in invalid_paths {
        write_service(&authored);
        let diagnostic = refusal(
            plan(
                &service_dir.join("service.yaml"),
                Options {
                    workspace_root: Some(&workspace_root),
                    ..Default::default()
                },
            )
            .err()
            .unwrap_or_else(|| panic!("invalid migrations path {authored} was accepted")),
        );
        assert_eq!(diagnostic.code, "rstack.service.path", "{authored}");
        assert_eq!(
            diagnostic.path, "/connections/ledger/migrations",
            "{authored}"
        );
        assert!(
            diagnostic
                .message
                .contains("directory inside the workspace"),
            "{diagnostic:?}"
        );
        assert!(
            !diagnostic.message.contains("outside-migrations"),
            "diagnostic must not echo authored path values: {diagnostic:?}"
        );
        let source = diagnostic.source.as_ref().expect("a located diagnostic");
        assert_eq!(source_file(&diagnostic), "service.yaml");
        assert!(source.line.is_some() && source.column.is_some());
    }
}

#[test]
fn tcp_connection_refuses_migrations_even_when_folder_exists() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    for (project, manifest) in [("registry", "registry.yaml"), ("casework", "casework.yaml")] {
        fs::create_dir(root.join(project)).unwrap();
        fs::write(root.join(project).join(manifest), "").unwrap();
    }
    fs::write(root.join("manifest.yaml"), "").unwrap();
    fs::create_dir_all(root.join("migrations/mainframe")).unwrap();
    fs::write(
        root.join("migrations/mainframe/0001_init.sql"),
        "SELECT 1;\n",
    )
    .unwrap();
    fs::write(
        root.join("service.yaml"),
        format!(
            "{SERVICE_HEADER}{FUNCTION_SERVICE}connections:\n  mainframe:\n    kind: tcp\n    migrations: migrations/mainframe\n"
        ),
    )
    .unwrap();

    let diagnostic = refusal(
        plan(&root.join("service.yaml"), Options::default())
            .err()
            .expect("tcp connections refuse migrations"),
    );
    assert_eq!(diagnostic.code, "rstack.service.connection-migrations-kind");
    assert_eq!(diagnostic.path, "/connections/mainframe/migrations");
    assert!(diagnostic.message.contains("postgres"), "{diagnostic:?}");
    assert!(
        diagnostic.suggested_action.contains("Remove migrations")
            && diagnostic.suggested_action.contains("postgres"),
        "{diagnostic:?}"
    );
    let source = diagnostic.source.as_ref().expect("a located diagnostic");
    assert_eq!(source_file(&diagnostic), "service.yaml");
    assert!(source.line.is_some() && source.column.is_some());
}

#[test]
fn postgres_migrations_reject_invalid_entries_and_repeated_numbers_with_locations() {
    let build = |populate: &dyn Fn(&Path)| {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        for (project, manifest) in [("registry", "registry.yaml"), ("casework", "casework.yaml")] {
            fs::create_dir(root.join(project)).unwrap();
            fs::write(root.join(project).join(manifest), "").unwrap();
        }
        fs::write(root.join("manifest.yaml"), "").unwrap();
        let migrations_dir = root.join("migrations/ledger");
        fs::create_dir_all(&migrations_dir).unwrap();
        populate(&migrations_dir);
        fs::write(
            root.join("service.yaml"),
            format!(
                "{SERVICE_HEADER}{FUNCTION_SERVICE}connections:\n  ledger:\n    kind: postgres\n    migrations: migrations/ledger\n"
            ),
        )
        .unwrap();
        (
            directory,
            plan(&root.join("service.yaml"), Options::default()),
        )
    };

    for invalid_name in [
        "README.md",
        ".gitkeep",
        "001_short.sql",
        "00001_long.sql",
        "0001_Upper.sql",
        "0001_.sql",
        "0001-dash.sql",
        "0001_init.down.sql",
        "0001_init.SQL",
        "0001_init.sql.bak",
    ] {
        let (_guard, result) = build(&|dir| {
            fs::write(dir.join("0001_valid.sql"), "SELECT 1;\n").unwrap();
            fs::write(dir.join(invalid_name), "SELECT 1;\n").unwrap();
        });
        let diagnostic = refusal(
            result
                .err()
                .unwrap_or_else(|| panic!("invalid migration file {invalid_name} was accepted")),
        );
        assert_eq!(
            diagnostic.code, "rstack.service.connection-migration-file",
            "{invalid_name}"
        );
        assert_eq!(diagnostic.path, "/connections/ledger/migrations");
        assert!(
            diagnostic
                .suggested_action
                .contains("^[0-9]{4}_[a-z0-9_-]+\\.sql$"),
            "{diagnostic:?}"
        );
        let source = diagnostic.source.as_ref().expect("a located diagnostic");
        assert!(source.line.is_some() && source.column.is_some());
        assert_eq!(diagnostic.related.len(), 1, "{diagnostic:?}");
        assert!(
            diagnostic.related[0].file.ends_with(invalid_name),
            "{:?}",
            diagnostic.related
        );
    }

    // Subdirectories (even with a migration-shaped name) and symlinks are refused.
    let (_guard, result) = build(&|dir| {
        fs::create_dir(dir.join("0001_nested.sql")).unwrap();
    });
    let subdir_diag = refusal(result.err().expect("subdirectory in migrations refused"));
    assert_eq!(subdir_diag.code, "rstack.service.connection-migration-file");
    assert_eq!(subdir_diag.path, "/connections/ledger/migrations");
    assert!(subdir_diag.message.contains("regular SQL files"));
    assert!(subdir_diag.related[0].file.ends_with("0001_nested.sql"));

    #[cfg(unix)]
    {
        let (_guard, result) = build(&|dir| {
            let target = dir.parent().unwrap().join("outside.sql");
            fs::write(&target, "SELECT 1;\n").unwrap();
            std::os::unix::fs::symlink(&target, dir.join("0001_link.sql")).unwrap();
        });
        let link_diag = refusal(result.err().expect("symlink in migrations refused"));
        assert_eq!(link_diag.code, "rstack.service.connection-migration-file");
        assert_eq!(link_diag.path, "/connections/ledger/migrations");
        assert!(link_diag.message.contains("regular SQL files"));
        assert!(link_diag.related[0].file.ends_with("0001_link.sql"));
    }

    // Repeated 4-digit numbers are refused, naming both files and locations.
    let (_guard, result) = build(&|dir| {
        fs::write(dir.join("0001_alpha.sql"), "SELECT 1;\n").unwrap();
        fs::write(dir.join("0001_beta.sql"), "SELECT 2;\n").unwrap();
    });
    let dup_diag = refusal(result.err().expect("repeated migration number refused"));
    assert_eq!(
        dup_diag.code,
        "rstack.service.connection-migration-duplicate"
    );
    assert_eq!(dup_diag.path, "/connections/ledger/migrations");
    assert!(
        dup_diag.message.contains("0001")
            && dup_diag.message.contains("0001_alpha.sql")
            && dup_diag.message.contains("0001_beta.sql"),
        "{dup_diag:?}"
    );
    assert!(
        dup_diag
            .suggested_action
            .contains("distinct four-digit prefix"),
        "{dup_diag:?}"
    );
    assert_eq!(dup_diag.related.len(), 2, "{dup_diag:?}");
    assert!(dup_diag.related[0].file.ends_with("0001_alpha.sql"));
    assert!(dup_diag.related[1].file.ends_with("0001_beta.sql"));
}

#[test]
fn access_report_from_declaration_keeps_connection_migrations_consistent() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    for (project, manifest) in [("registry", "registry.yaml"), ("casework", "casework.yaml")] {
        fs::create_dir(root.join(project)).unwrap();
        fs::write(root.join(project).join(manifest), "").unwrap();
    }
    fs::write(root.join("manifest.yaml"), "").unwrap();
    fs::create_dir_all(root.join("functions/review-inbox")).unwrap();
    fs::write(root.join("functions/review-inbox/index.ts"), "").unwrap();
    let migrations_dir = root.join("migrations/ledger");
    fs::create_dir_all(&migrations_dir).unwrap();
    fs::write(migrations_dir.join("0001_init.sql"), "SELECT 1;\n").unwrap();

    let service_bytes = format!(
        "{SERVICE_HEADER}{FUNCTION_SERVICE}connections:\n  ledger:\n    kind: postgres\n    migrations: migrations/ledger\nfunctions:\n  review-inbox:\n    asCaller: [permits]\n    connections: [ledger]\n"
    );
    fs::write(root.join("service.yaml"), &service_bytes).unwrap();

    let compiled_plan = plan(&root.join("service.yaml"), Options::default()).unwrap();
    let from_plan = access_report::AccessReport::from(&compiled_plan);
    let from_bytes =
        access_report::AccessReport::from_declaration("service.yaml", service_bytes.as_bytes())
            .expect("declaration-only access report accepts postgres migrations without disk scan");
    assert_eq!(from_plan, from_bytes);
    assert_eq!(from_plan.to_string(), from_bytes.to_string());

    // Declaration-only path still refuses tcp migrations and absolute/empty paths.
    let tcp_bytes = format!(
        "{SERVICE_HEADER}{FUNCTION_SERVICE}connections:\n  mainframe:\n    kind: tcp\n    migrations: migrations/mainframe\n"
    );
    let tcp_diag = refusal(
        access_report::AccessReport::from_declaration("service.yaml", tcp_bytes.as_bytes())
            .expect_err("declaration-only path refuses tcp migrations"),
    );
    assert_eq!(tcp_diag.code, "rstack.service.connection-migrations-kind");
    assert_eq!(tcp_diag.path, "/connections/mainframe/migrations");

    let abs_bytes = format!(
        "{SERVICE_HEADER}{FUNCTION_SERVICE}connections:\n  ledger:\n    kind: postgres\n    migrations: /abs/migrations\n"
    );
    let abs_diag = refusal(
        access_report::AccessReport::from_declaration("service.yaml", abs_bytes.as_bytes())
            .expect_err("declaration-only path refuses absolute migration paths"),
    );
    assert_eq!(abs_diag.code, "rstack.service.path");
    assert_eq!(abs_diag.path, "/connections/ledger/migrations");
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
            store: Vec::new(),
            outbound: Vec::new(),
            callers: CompiledCallers {
                page: Some(PageCallers {
                    roles: vec![id("officer")]
                }),
                machine: None,
                public: false,
                public_browse: false,
                webhook: None,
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
            store: Vec::new(),
            outbound: Vec::new(),
            callers: CompiledCallers {
                page: Some(PageCallers { roles: Vec::new() }),
                machine: None,
                public: false,
                public_browse: false,
                webhook: None,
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
            store: Vec::new(),
            outbound: Vec::new(),
            callers: CompiledCallers {
                page: None,
                machine: Some(MachineCallers {
                    roles: vec![id("intake")]
                }),
                public: false,
                public_browse: false,
                webhook: None,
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
            store: Vec::new(),
            outbound: Vec::new(),
            callers: CompiledCallers {
                page: None,
                machine: Some(MachineCallers { roles: Vec::new() }),
                public: false,
                public_browse: false,
                webhook: None,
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
            store: Vec::new(),
            outbound: Vec::new(),
            callers: CompiledCallers {
                page: Some(PageCallers { roles: Vec::new() }),
                machine: None,
                public: false,
                public_browse: false,
                webhook: None,
            },
            limits: limits(DEFAULT_FUNCTION_TIMEOUT_SECONDS),
        }
    );
}

fn evidence_service() -> String {
    FUNCTION_SERVICE.replace(
        "  casework: {path: casework}\n",
        "  casework: {path: casework}\n  evidence:\n    projects:\n      permit-flow: {path: evidence}\n",
    )
}

#[test]
fn a_product_reference_names_the_client_member_that_reaches_it() {
    let service = evidence_service().replace(
        "      permit-flow: {path: evidence}\n",
        "      permit-flow: {path: evidence}\n      intake-flow: {path: evidence}\n",
    );
    let plan = function_plan_with(
        &service,
        "functions:\n  review-inbox:\n    asCaller: [permit-flow]\n",
    )
    .expect("a named Evidence project");
    assert_eq!(
        compiled(&plan, "review-inbox").as_caller,
        [one_of_several(
            "permit-flow",
            ProductKind::Evidence,
            "permitFlow"
        )]
    );
    // A function names one Evidence project by its kind, which is the
    // client's evidence member.
    let plan = function_plan_with(
        &evidence_service(),
        "functions:\n  review-inbox:\n    asCaller: [evidence]\n",
    )
    .expect("one Evidence project");
    assert_eq!(
        compiled(&plan, "review-inbox").as_caller,
        [ProductRef {
            name: id("evidence"),
            kind: ProductKind::Evidence,
            project: Some(id("permit-flow")),
            member: "evidence".to_owned(),
            role_key: id("evidence"),
        }]
    );
}

#[test]
fn product_names_keep_service_keys_distinct_from_ids_and_client_members() {
    let service = FUNCTION_SERVICE.replace(
        "  casework: {path: casework}\n",
        "  casework: {path: casework}\n  documentGeneration: {path: letters}\n  booking: {path: appointments}\n  notifications: {path: notices}\n",
    );
    let plan = function_plan_with(
        &service,
        "functions:\n  review-inbox:\n    asCaller: [document-generation, booking, notifications]\n",
    ).expect("the product IDs resolve to their service keys");
    let references = &compiled(&plan, "review-inbox").as_caller;
    let actual = references
        .iter()
        .map(|p| (p.name.as_str(), p.kind.as_str(), p.member.as_str()))
        .collect::<Vec<_>>();
    assert_eq!(
        actual,
        [
            (
                "document-generation",
                "document-generation",
                "documentGeneration"
            ),
            ("booking", "booking", "booking"),
            ("notifications", "notifications", "notifications"),
        ]
    );
    for key in ["document-generation", "documentgeneration", "render"] {
        assert!(function_plan_with(
            &service.replace("documentGeneration:", &format!("{key}:")),
            ""
        )
        .is_err());
    }
}

#[test]
fn product_names_reserve_register_client_members() {
    for (name, member) in [
        ("booking", "booking"),
        ("notifications", "notifications"),
        ("document-generation", "documentGeneration"),
        ("flow", "flow"),
    ] {
        let service = FUNCTION_SERVICE.replace(
            "permits: {path: registry}",
            &format!("{name}: {{path: registry}}"),
        );
        let report = function_plan_with(&service, "")
            .err()
            .expect("reserved project name");
        let diagnostic = refusal(report);
        assert_eq!(diagnostic.code, "rstack.service.client-member");
        assert!(diagnostic.message.contains(member), "{diagnostic:?}");
        assert_eq!(diagnostic.path, format!("/products/breg/projects/{name}"));
    }
}

#[test]
fn evidence_projects_cannot_use_reserved_client_members() {
    let (kind, label, fixture) = ("evidence", "Evidence", evidence_service());
    for name in [
        "to-string",
        "then",
        "casework",
        "adapter",
        "document-generation",
        "booking",
        "notifications",
        "flow",
    ] {
        let service = fixture.replace("permit-flow", name);
        let diagnostic = refusal(
            function_plan_with(&service, "")
                .err()
                .unwrap_or_else(|| panic!("reserved {kind} project name {name} was accepted")),
        );
        assert_eq!(diagnostic.code, "rstack.service.client-member");
        assert_eq!(diagnostic.path, format!("/products/{kind}/projects/{name}"));
        assert!(diagnostic.message.contains(label), "{diagnostic:?}");
        assert!(
            diagnostic.message.contains(&camel_case(name)),
            "{diagnostic:?}"
        );
    }
}

#[test]
fn an_evidence_project_can_use_its_own_kind_as_its_client_member() {
    let service = evidence_service().replace(
        "      permit-flow: {path: evidence}\n",
        "      permit-flow: {path: evidence}\n      evidence: {path: evidence}\n",
    );
    let plan = function_plan_with(
        &service,
        "functions:\n  review-inbox:\n    asCaller: [evidence, permit-flow]\n",
    )
    .expect("two Evidence projects, including one named evidence");
    assert_eq!(
        compiled(&plan, "review-inbox").as_caller,
        [
            one_of_several("evidence", ProductKind::Evidence, "evidence"),
            one_of_several("permit-flow", ProductKind::Evidence, "permitFlow"),
        ]
    );
    assert!(plan
        .products
        .iter()
        .filter(|product| product.product == "evidence")
        .all(|product| product.member.is_none()));
}

#[test]
fn projects_of_different_kinds_cannot_share_a_camel_case_client_member() {
    let service = FUNCTION_SERVICE.replace(
        "      permits: {path: registry}\n",
        "      permit-1: {path: registry}\n  evidence:\n    projects:\n      permit1: {path: evidence}\n",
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
    let two_projects = evidence_service().replace(
        "      permit-flow: {path: evidence}\n",
        "      permit-flow: {path: evidence}\n      intake-flow: {path: evidence}\n",
    );
    let report = function_plan_with(
        &two_projects,
        "functions:\n  review-inbox:\n    asCaller: [breg, evidence, casework]\n",
    )
    .err()
    .expect("breg and evidence are kinds here");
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
        "evidence is a product kind. This service calls them intake-flow and permit-flow."
    );

    // One Evidence project is written as evidence, not as its project
    // ID, and the next step names every spelling the service accepts.
    let diagnostic = refusal(
        function_plan_with(
            &evidence_service(),
            "functions:\n  review-inbox:\n    asCaller: [permit-flow]\n",
        )
        .err()
        .expect("one Evidence project is written by its kind"),
    );
    assert_eq!(diagnostic.code, "rstack.service.function-unknown-product");
    assert_eq!(
        diagnostic.message,
        "permit-flow is not a product of this service."
    );
    assert_eq!(
        diagnostic.suggested_action,
        "Use one of: casework, evidence, permits."
    );
}

#[test]
fn a_project_id_cannot_be_the_name_of_another_product() {
    // Roles name the one register `breg`, so an Evidence project of that
    // name would share its key.
    for (kind, name, path) in [
        ("evidence", "breg", "evidence"),
        ("breg", "mcp", "registry"),
        ("flow", "breg", "flow"),
        ("flow", "discovery", "flow"),
    ] {
        let projects = format!("{kind}:\n    projects:\n      {name}: {{path: {path}}}\n");
        let service = if kind == "breg" {
            FUNCTION_SERVICE.replace(
                "breg:\n    projects:\n      permits: {path: registry}\n",
                &projects,
            )
        } else {
            FUNCTION_SERVICE.replace(
                "  casework: {path: casework}\n",
                &format!("  casework: {{path: casework}}\n  {projects}"),
            )
        };
        let diagnostic = refusal(
            function_plan_with(&service, "")
                .err()
                .expect("the name of another product"),
        );
        assert_eq!(diagnostic.code, "rstack.service.product-id", "{name}");
        assert_eq!(
            diagnostic.path,
            format!("/products/{kind}/projects/{name}/path")
        );
        assert!(diagnostic.message.contains(name), "{diagnostic:?}");
    }
    // A project can have the name of its own product.
    let service = FUNCTION_SERVICE
        .replace("permits: {path: registry}", "breg: {path: registry}")
        .replace("publicService: permits", "publicService: breg");
    assert!(function_plan_with(&service, "").is_ok());
}

#[test]
fn a_function_no_person_calls_may_not_act_as_its_caller() {
    let report = function_plan_with(
        FUNCTION_SERVICE,
        "functions:
  assess-permit:
    asCaller: [permits]
    callers: {machine: {roles: [intake]}}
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
fn a_declared_store_reserves_the_service_store_secret_name_for_every_function() {
    let report = function_plan(
        "store:\n  collections: [cursors]\nfunctions:\n  review-inbox:\n    store: [cursors]\n    secrets: [service-store]\n  fee-paid:\n    callers: {page: {roles: [officer]}}\n    secrets: [sms-api-key, service-store]\n",
    )
    .err()
    .expect("the store credential name is reserved");
    assert_eq!(
        codes_and_paths(&report),
        found(&[
            (
                "rstack.service.function-secret-reserved",
                "/functions/fee-paid/secrets/1"
            ),
            (
                "rstack.service.function-secret-reserved",
                "/functions/review-inbox/secrets/0"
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
            "The name service-store is reserved for the service store's credential in the function secrets directory."
        );
        assert_eq!(diagnostic.suggested_action, "Use another secret name.");
    }

    let plan = function_plan(
        "connections:\n  service-store: {kind: postgres}\nstore:\n  collections: [cursors]\nfunctions:\n  review-inbox:\n    store: [cursors]\n    connections: [service-store]\n    secrets: [service-stores, store]\n",
    )
    .expect("a connection named service-store and unrelated secret names stay valid");
    let function = compiled(&plan, "review-inbox");
    assert_eq!(function.connections, [id("service-store")]);
    assert_eq!(function.secrets, [id("service-stores"), id("store")]);

    let plan = function_plan("functions:\n  review-inbox:\n    secrets: [service-store]\n")
        .expect("without a store the name is an ordinary secret");
    assert_eq!(
        compiled(&plan, "review-inbox").secrets,
        [id("service-store")]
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
            stream: None,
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
    let callers = report
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.path == "/functions/review-inbox/callers")
        .unwrap();
    assert_eq!(
        callers.suggested_action,
        "Declare public, page, machine or webhook under callers, or remove callers to let any signed-in person call it from a page."
    );
}

#[test]
fn keys_reserved_for_a_later_release_are_refused_by_name() {
    let report = function_plan(
        "functions:
  review-inbox:
    schedule: {cron: '0 * * * *'}
    limits: {rounds: 3, serviceCallsPerMinute: 10}
  fee-paid:
    callers:
      webhook: {scheme: standard-webhooks, secret: fee-webhook, delivery: queued}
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
                "/functions/review-inbox/limits/rounds"
            ),
            (
                "rstack.service.function-not-available",
                "/functions/review-inbox/limits/serviceCallsPerMinute"
            ),
            (
                "rstack.service.function-not-available",
                "/functions/fee-paid/callers/webhook/delivery"
            ),
        ])
    );
    let webhook = report
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.path == "/functions/fee-paid/callers/webhook/delivery")
        .unwrap();
    assert_eq!(
        webhook.message,
        "delivery: queued is not available in this release."
    );
    assert_eq!(webhook.suggested_action, "Write delivery: inline.");
    for diagnostic in report.diagnostics() {
        assert!(diagnostic.source.as_ref().unwrap().line.is_some());
    }
}

#[test]
fn an_inline_webhook_caller_compiles_without_handing_its_secret_to_the_function() {
    let plan = function_plan(
        "functions:
  fee-paid:
    callers:
      webhook: {scheme: standard-webhooks, secret: payment-webhook, delivery: inline}
    secrets: [sms-api-key]
    limits: {bodyBytes: 1048576}
  nightly-reminders:
    callers:
      webhook: {scheme: path-token, secret: ledger-token, delivery: inline}
",
    )
    .expect("an inline webhook caller is accepted");
    let fee_paid = compiled(&plan, "fee-paid");
    assert_eq!(
        fee_paid.callers,
        CompiledCallers {
            page: None,
            machine: None,
            public: false,
            public_browse: false,
            webhook: Some(WebhookCaller {
                scheme: WebhookScheme::StandardWebhooks,
                secret: id("payment-webhook"),
            }),
        }
    );
    assert_eq!(fee_paid.secrets, [id("sms-api-key")]);
    assert_eq!(fee_paid.limits.body_bytes, 1_048_576);
    assert_eq!(
        compiled(&plan, "nightly-reminders").callers.webhook,
        Some(WebhookCaller {
            scheme: WebhookScheme::PathToken,
            secret: id("ledger-token"),
        })
    );
    // The function host receives only the secrets the function lists.
    assert_eq!(
        plan.function_access[&id("fee-paid")]["secrets"],
        json!(["sms-api-key"])
    );
    let serialized = serde_json::to_string(&plan).unwrap();
    assert!(
        !serialized.contains("payment-webhook") && !serialized.contains("ledger-token"),
        "{serialized}"
    );
}

#[test]
fn a_webhook_caller_must_write_its_delivery() {
    let diagnostic = refusal(
        function_plan(
            "functions:
  fee-paid:
    callers:
      webhook: {scheme: standard-webhooks, secret: payment-webhook}
",
        )
        .err()
        .expect("delivery has no default in this release"),
    );
    assert_eq!(diagnostic.code, "config.missing-key");
    assert_eq!(diagnostic.path, "/functions/fee-paid/callers/webhook");
    assert_eq!(diagnostic.message, "callers.webhook.delivery is missing.");
    assert_eq!(diagnostic.suggested_action, "Write delivery: inline.");
    assert!(diagnostic.source.as_ref().unwrap().line.is_some());
}

#[test]
fn a_webhook_secret_uses_the_secret_grammar_and_reaches_no_function() {
    let report = function_plan(
        "functions:
  fee-paid:
    callers:
      webhook: {scheme: standard-webhooks, secret: Payment_Hook, delivery: inline}
  apply-for-permit:
    callers:
      webhook: {scheme: standard-webhooks, secret: permit-webhook, delivery: inline}
    secrets: [permit-webhook]
  review-inbox:
    secrets: [sms-api-key, permit-webhook]
",
    )
    .err()
    .expect("invalid webhook secrets are refused");
    assert_eq!(
        codes_and_paths(&report),
        found(&[
            (
                "rstack.service.function-secret-name",
                "/functions/fee-paid/callers/webhook/secret"
            ),
            (
                "rstack.service.function-secret-reserved",
                "/functions/apply-for-permit/secrets/0"
            ),
            (
                "rstack.service.function-secret-reserved",
                "/functions/review-inbox/secrets/1"
            ),
        ])
    );
    let message = |path: &str| {
        report
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.path == path)
            .map(|diagnostic| {
                (
                    diagnostic.message.clone(),
                    diagnostic.suggested_action.clone(),
                )
            })
            .unwrap()
    };
    // A refused name may be a value pasted by mistake, so no message repeats it.
    assert_eq!(
        message("/functions/fee-paid/callers/webhook/secret").0,
        "This is not a valid secret name."
    );
    for path in [
        "/functions/apply-for-permit/secrets/0",
        "/functions/review-inbox/secrets/1",
    ] {
        assert_eq!(
            message(path),
            (
                "This name is a webhook secret, which only Session receives.".to_owned(),
                "Use another secret name.".to_owned()
            )
        );
    }
}

#[test]
fn a_webhook_caller_keeps_the_person_public_and_stream_rules() {
    for (text, code, path, message, fix) in [
        (
            "    asCaller: [permits]\n    callers:\n      webhook: {scheme: standard-webhooks, secret: payment-webhook, delivery: inline}\n",
            "rstack.service.function-as-caller-without-person",
            "/functions/fee-paid/asCaller",
            "No caller of this function is a person, so asCaller has nobody to act as.",
            "Remove asCaller, or reach those products as the service with asService.",
        ),
        (
            "    asService: {role: intake, products: [permits]}\n    callers:\n      public: {}\n      webhook: {scheme: standard-webhooks, secret: payment-webhook, delivery: inline}\n",
            "rstack.service.function-public-caller",
            "/functions/fee-paid/callers/public",
            "A public function cannot declare another caller kind.",
            "Keep only public under callers.",
        ),
        (
            "    callers:\n      webhook: {scheme: standard-webhooks, secret: payment-webhook, delivery: inline}\n    limits: {stream: {}}\n",
            "rstack.service.function-stream-caller",
            "/functions/fee-paid/limits/stream",
            "A streaming function cannot have a webhook caller.",
            "Remove callers.webhook, or remove limits.stream. A webhook sender reads one whole answer.",
        ),
        (
            "    callers:\n      webhook: {scheme: path-token, secret: payment-webhook, delivery: inline}\n    limits: {bodyBytes: 1048577}\n",
            "rstack.service.function-limit-range",
            "/functions/fee-paid/limits/bodyBytes",
            "bodyBytes must be between 1 and 1048576 for a webhook caller.",
            "Lower bodyBytes to 1048576 or less. Session holds the whole webhook body to check its signature.",
        ),
    ] {
        let diagnostic = refusal(
            function_plan(&format!("functions:\n  fee-paid:\n{text}"))
                .err()
                .expect("the webhook declaration is refused"),
        );
        assert_eq!(
            (
                diagnostic.code.as_str(),
                diagnostic.path.as_str(),
                diagnostic.message.as_str(),
                diagnostic.suggested_action.as_str()
            ),
            (code, path, message, fix)
        );
    }
    let plan = function_plan(
        "functions:
  fee-paid:
    asCaller: [permits]
    callers:
      page: {roles: [officer]}
      webhook: {scheme: standard-webhooks, secret: payment-webhook, delivery: inline}
",
    )
    .expect("a page caller beside the webhook is a person to act as");
    assert!(compiled(&plan, "fee-paid").callers.webhook.is_some());
}

#[test]
fn a_webhook_caller_is_refused_where_its_members_are_mistyped() {
    let webhook_refusal = |webhook: &str| {
        refusal(
            function_plan(&format!(
                "functions:\n  fee-paid:\n    callers:\n      webhook: {webhook}\n"
            ))
            .err()
            .expect("the webhook declaration is refused"),
        )
    };
    for (webhook, member, code) in [
        (
            "{scheme: hmac, secret: payment-webhook, delivery: inline}",
            "/scheme",
            "config.unknown-variant",
        ),
        (
            "{scheme: standard-webhooks, secret: payment-webhook, delivery: later}",
            "/delivery",
            "config.unknown-variant",
        ),
        (
            "{scheme: standard-webhooks, delivery: inline}",
            "",
            "config.missing-key",
        ),
        (
            "{scheme: standard-webhooks, secret: payment-webhook, delivery: inline, path: /hook}",
            "/path",
            "config.unknown-key",
        ),
    ] {
        let diagnostic = webhook_refusal(webhook);
        assert_eq!(
            (diagnostic.code.as_str(), diagnostic.path.as_str()),
            (
                code,
                format!("/functions/fee-paid/callers/webhook{member}").as_str()
            ),
            "{webhook}"
        );
    }
}

#[test]
fn the_access_report_names_a_webhook_caller_without_its_secret() {
    const REVIEW_INBOX: &str = "  review-inbox:
    callers:
      machine: {}
";
    let report = |functions: &str| {
        access_report::AccessReport::from(
            &function_plan(&format!("functions:\n{functions}")).expect("the functions compile"),
        )
    };
    let without = report(&format!(
        "  fee-paid:\n    callers:\n      machine: {{}}\n{REVIEW_INBOX}"
    ));
    let with = report(&format!(
        "  fee-paid:
    callers:
      machine: {{}}
      webhook: {{scheme: standard-webhooks, secret: payment-webhook, delivery: inline}}
{REVIEW_INBOX}"
    ));

    let json: serde_json::Value =
        serde_json::from_str(&report("  fee-paid:\n    callers:\n      webhook: {scheme: path-token, secret: payment-webhook, delivery: inline}\n").into_json(None).unwrap())
            .unwrap();
    assert_eq!(json["functions"][0]["callers"], json!({"webhook": true}));
    let encoded = with.into_json(None).unwrap();
    assert!(!encoded.contains("payment-webhook"), "{encoded}");
    // The saved report reads back as a comparison baseline.
    let with: access_report::AccessReport = serde_json::from_str(&encoded).unwrap();

    let text = with.to_string();
    assert!(
        text.contains("\n  Machine callers: default service caller client\n  Webhook callers: a sender Session verifies\n"),
        "{text}"
    );
    assert!(!text.contains("payment-webhook"), "{text}");
    // A function without a webhook caller keeps its report bytes.
    assert_eq!(
        with.functions()[1].summary(),
        without.functions()[1].summary()
    );
    assert!(!without.to_string().contains("Webhook"));
    let unchanged = serde_json::to_value(&without).unwrap();
    assert!(unchanged["functions"][1]["callers"]
        .get("webhook")
        .is_none());

    assert_eq!(
        with.changes_from(&without)
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["widened: fee-paid admits webhook callers"]
    );
    assert_eq!(
        without
            .changes_from(&with)
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["narrowed: fee-paid no longer admits webhook callers"]
    );
}

#[cfg(feature = "schema")]
#[test]
fn service_schema_offers_only_inline_webhook_delivery() {
    let schema = serde_json::to_value(service_schema()).unwrap();
    let reference = schema["$defs"]["CallersDeclaration"]["properties"]["webhook"]["anyOf"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|branch| branch["$ref"].as_str())
        .expect("the optional webhook block references its schema");
    let block = schema
        .pointer(reference.strip_prefix('#').unwrap())
        .unwrap();
    assert_eq!(block["additionalProperties"], false);
    let mut required = block["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|key| key.as_str().unwrap())
        .collect::<Vec<_>>();
    required.sort_unstable();
    assert_eq!(required, ["delivery", "scheme", "secret"]);
    let text = serde_json::to_string(block).unwrap();
    assert!(
        text.contains("standard-webhooks") && text.contains("path-token"),
        "{text}"
    );
    assert!(
        text.contains("inline") && !text.contains("queued"),
        "{text}"
    );
    assert_eq!(
        block["properties"]["secret"]["pattern"],
        "^[a-z][a-z0-9-]{0,62}$"
    );
}

#[test]
fn limits_stream_defaults_are_30_and_60() {
    let plan = function_plan(
        "functions:
  review-inbox:
    callers: {page: {roles: [officer]}}
    limits: {stream: {}}
  apply-for-permit:
    callers: {page: {roles: [officer]}}
    limits: {stream: {idleSeconds: 1, maximumSeconds: 900, productCalls: false}}
  assess-permit:
    callers: {page: {roles: [officer]}}
    limits: {timeoutSeconds: 1, stream: {maximumSeconds: 1}}
  nightly-reminders:
    callers: {machine: {}}
    limits: {timeoutSeconds: 900, stream: {maximumSeconds: 900}}
  fee-paid:
    callers: {machine: {}}
",
    )
    .expect("page and machine streams may last up to 900 seconds");
    let limits = |name| serde_json::to_value(&compiled(&plan, name).limits).unwrap();
    assert_eq!(limits("review-inbox")["timeoutSeconds"], 10);
    assert_eq!(
        limits("review-inbox")["stream"],
        json!({"idleSeconds": 30, "maximumSeconds": 60, "productCalls": false})
    );
    assert_eq!(
        limits("apply-for-permit")["stream"],
        json!({"idleSeconds": 1, "maximumSeconds": 900, "productCalls": false})
    );
    assert_eq!(limits("assess-permit")["stream"]["maximumSeconds"], 1);
    assert_eq!(limits("nightly-reminders")["timeoutSeconds"], 900);
    assert_eq!(limits("nightly-reminders")["stream"]["maximumSeconds"], 900);
    assert!(limits("fee-paid").get("stream").is_none());

    #[cfg(feature = "schema")]
    {
        let schema = serde_json::to_value(service_schema()).unwrap();
        let stream = &schema["$defs"]["LimitsDeclaration"]["properties"]["stream"];
        let reference = stream["anyOf"]
            .as_array()
            .unwrap()
            .iter()
            .find_map(|branch| branch["$ref"].as_str())
            .expect("the optional stream block references its schema");
        let block = schema
            .pointer(reference.strip_prefix('#').unwrap())
            .unwrap();
        assert_eq!(block["type"], "object");
        assert_eq!(block["additionalProperties"], false);
        assert!(block.get("required").is_none());
        let members = &block["properties"];
        for (key, default) in [("idleSeconds", 30), ("maximumSeconds", 60)] {
            assert_eq!(members[key]["minimum"], 1);
            assert_eq!(members[key]["maximum"], 900);
            assert_eq!(members[key]["default"], default);
        }
        assert_eq!(members["productCalls"]["default"], false);
    }

    let refused = |stream: &str, member: &str, code: &str, fix: &str| {
        let diagnostic = stream_refusal(stream);
        assert_eq!(
            diagnostic.path,
            format!("/functions/review-inbox/limits/stream{member}")
        );
        assert_eq!(diagnostic.code, code);
        assert_eq!(diagnostic.suggested_action, fix);
    };
    refused(
        "true",
        "",
        "config.invalid-type",
        "Write the members as a mapping.",
    );
    refused(
        "{idleSecond: 1}",
        "/idleSecond",
        "config.unknown-key",
        "Rename `idleSecond` to `idleSeconds`, or remove it.",
    );
    refused(
        "{idleSeconds: '1'}",
        "/idleSeconds",
        "config.expected-integer",
        "Remove the quotes.",
    );
    refused(
        "{maximumSeconds: 1.5}",
        "/maximumSeconds",
        "config.expected-integer",
        "Write digits only.",
    );
    refused(
        "{productCalls: 1}",
        "/productCalls",
        "config.expected-boolean",
        "Write true or false.",
    );
    refused(
        "{productCalls: null}",
        "/productCalls",
        "config.null-value",
        "Give a value, or remove the key if the member is optional.",
    );
    for member in ["idleSeconds", "maximumSeconds"] {
        for seconds in [0, 901] {
            refused(
                &format!("{{{member}: {seconds}}}"),
                &format!("/{member}"),
                "config.out-of-range",
                "Write a whole number of seconds from 1 to 900.",
            );
        }
    }
}

fn stream_refusal(stream: &str) -> Diagnostic {
    refusal(
        function_plan(&format!(
            "functions:\n  review-inbox:\n    limits: {{stream: {stream}}}\n"
        ))
        .err()
        .expect("the stream declaration is refused"),
    )
}

#[test]
fn stream_duration_accepts_only_the_full_bound_name() {
    let diagnostic = stream_refusal("{maxSeconds: 30}");
    assert_eq!(diagnostic.code, "config.unknown-key");
    assert_eq!(
        diagnostic.path,
        "/functions/review-inbox/limits/stream/maxSeconds"
    );
    assert!(diagnostic.suggested_action.contains("maximumSeconds"));
}

#[test]
fn compiled_stream_limits_round_trip_and_keep_both_clocks_bounded() {
    let mut encoded = serde_json::to_value(limits(10)).unwrap();
    encoded["stream"] = json!({"idleSeconds": 900, "maximumSeconds": 60, "productCalls": false});
    let compiled: CompiledLimits = serde_json::from_value(encoded.clone()).unwrap();
    assert_eq!(serde_json::to_value(compiled).unwrap(), encoded);
    for member in ["idleSeconds", "maximumSeconds"] {
        for seconds in [0, 901] {
            let mut invalid = encoded.clone();
            invalid["stream"][member] = json!(seconds);
            assert!(serde_json::from_value::<CompiledLimits>(invalid).is_err());
        }
    }
}

#[test]
fn stream_max_below_timeout_is_refused() {
    for limits in [
        "{timeoutSeconds: 20, stream: {maximumSeconds: 19}}",
        "{stream: {maximumSeconds: 9}}",
        "{timeoutSeconds: 61, stream: {}}",
    ] {
        let diagnostic = refusal(
            function_plan(&format!(
                "functions:\n  nightly-reminders:\n    callers: {{machine: {{}}}}\n    limits: {limits}\n"
            ))
            .err()
            .expect("the stream must allow time for the first byte"),
        );
        assert_eq!(
            diagnostic.path,
            "/functions/nightly-reminders/limits/stream/maximumSeconds"
        );
        assert_eq!(diagnostic.code, "rstack.service.function-limit-range");
        assert_eq!(
            diagnostic.message,
            "stream.maximumSeconds must not be below timeoutSeconds."
        );
        assert_eq!(
            diagnostic.suggested_action,
            "Raise stream.maximumSeconds, or lower timeoutSeconds. They default to 60 and 10."
        );
    }
}

#[test]
fn public_stream_above_60_seconds_is_refused() {
    let public = |max_seconds| {
        function_plan(&format!(
            "functions:
  review-inbox:
    callers: {{public: {{}}}}
    asService: {{role: intake, products: [permits]}}
    limits: {{stream: {{idleSeconds: 900, maximumSeconds: {max_seconds}}}}}
"
        ))
    };
    let diagnostic = refusal(public(61).err().expect("public streams stop at 60 seconds"));
    assert_eq!(
        diagnostic.path,
        "/functions/review-inbox/limits/stream/maximumSeconds"
    );
    assert_eq!(diagnostic.code, "rstack.service.function-limit-range");
    assert_eq!(
        diagnostic.message,
        "stream.maximumSeconds must be between 1 and 60 for a public function."
    );
    assert_eq!(
        diagnostic.suggested_action,
        "Lower stream.maximumSeconds to 60 or less, or use a page or machine caller."
    );
    public(60).expect("a public stream may last 60 seconds even with a longer idle limit");
}

#[test]
fn stream_product_calls_can_cover_the_whole_answer() {
    let plan = function_plan(
        "functions:
  review-inbox:
    callers: {page: {roles: [officer]}}
    asCaller: [permits]
    limits: {stream: {maximumSeconds: 900, productCalls: true}}
  apply-for-permit:
    callers: {public: {}}
    asService: {role: intake, products: [permits]}
    limits: {stream: {productCalls: true}}
",
    )
    .expect("page and public streams may declare product calls for the whole answer");
    for (name, maximum) in [("review-inbox", 900), ("apply-for-permit", 60)] {
        let limits = &compiled(&plan, name).limits;
        assert_eq!(limits.timeout_seconds, 10);
        let stream = limits.stream.as_ref().unwrap();
        assert_eq!(stream.maximum_seconds, maximum);
        assert!(stream.product_calls);
    }
}

#[test]
fn default_machine_callers_need_no_roles() {
    let plan = function_plan(
        "functions:
  nightly-reminders:
    callers: {machine: {}}
    limits: {timeoutSeconds: 900}
",
    )
    .expect("the default machine client needs no role");
    assert_eq!(
        compiled(&plan, "nightly-reminders").callers.machine,
        Some(MachineCallers { roles: Vec::new() })
    );
    assert_eq!(
        compiled(&plan, "nightly-reminders").limits.timeout_seconds,
        900
    );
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
            format!("functions: {{renew: {{schedule: {{dev: 'keep'}}}}}}\n{ordinary}{block_dev}"),
            "functions: {renew: {schedule: {dev: 'keep'}}}\nui:\n  project: web\n  output: dist\n",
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
fn service_schema_explains_who_may_call_from_a_machine() {
    let schema = serde_json::to_value(service_schema()).unwrap();
    assert_eq!(
        schema.pointer("/$defs/CallersDeclaration/properties/machine/description"),
        Some(&serde_json::json!(
            "Machine clients of this service. With no roles, only the service's generated caller client may call. With roles, only clients holding one of those roles may call."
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

#[test]
fn postgres_names_match_design_vectors_and_bounds() {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct NameVector {
        service_id: String,
        connection: String,
        database: String,
        role: String,
    }

    let vectors: Vec<NameVector> = serde_json::from_str(include_str!(
        "../../../../deploy/examples/business-registration/tests/connection-names.json"
    ))
    .unwrap();
    assert_eq!(vectors.len(), 11);

    let mut seen_pairs = BTreeSet::new();
    let mut seen_stems = BTreeSet::new();
    let mut saw_maximum = false;
    let mut saw_store = false;
    for vector in &vectors {
        let pair = (vector.service_id.as_str(), vector.connection.as_str());
        assert!(
            seen_pairs.insert(pair),
            "duplicate vector pair: {}/{}",
            vector.service_id,
            vector.connection
        );
        let (database, role) = postgres_names(&vector.service_id, &vector.connection);
        assert_eq!(
            database, vector.database,
            "{}/{}",
            vector.service_id, vector.connection
        );
        assert_eq!(
            role, vector.role,
            "{}/{}",
            vector.service_id, vector.connection
        );
        let db_stem = database
            .strip_prefix("db_")
            .expect("database name starts with db_");
        let role_stem = role.strip_prefix("rw_").expect("role name starts with rw_");
        assert_eq!(
            db_stem, role_stem,
            "{}/{}",
            vector.service_id, vector.connection
        );
        assert!(database.len() <= 63 && role.len() <= 63);
        assert!(database
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'));
        assert!(role
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'));
        assert!(
            seen_stems.insert(db_stem.to_owned()),
            "distinct pairs must produce distinct stems: {}/{}",
            vector.service_id,
            vector.connection
        );
        if vector.service_id.len() == 64 && vector.connection.len() == 30 {
            assert_eq!(database.len(), 63);
            assert_eq!(role.len(), 63);
            saw_maximum = true;
        }
        if vector.connection == "_store" {
            saw_store = true;
        }
    }
    assert!(saw_maximum);
    assert!(saw_store);
}

#[test]
fn declaration_projection_for_generation_keeps_only_resolved_function_bindings() {
    let source = format!(
        "{SERVICE_HEADER}{FUNCTION_SERVICE}connections:
  ledger: {{kind: postgres, migrations: migrations/ledger}}
store: {{collections: [receipts]}}
functions:
  save:
    connections: [ledger]
    store: [receipts]
    secrets: [dispatch-key]
  show: {{}}
"
    );
    let read =
        |s: &str| access_report::Declaration::read_for_generation("service.yaml", s.as_bytes());
    let (declaration, bindings) = read(&source).unwrap();
    assert_eq!(declaration.functions.len(), 2);
    let save = &bindings[&id("save")];
    assert_eq!(
        save.connections,
        [ManifestConnection {
            name: id("ledger"),
            kind: ConnectionKind::Postgres
        }]
    );
    assert_eq!(save.store, [id("receipts")]);
    assert_eq!(save.secrets, [id("dispatch-key")]);
    let show = &bindings[&id("show")];
    assert!(show.connections.is_empty() && show.store.is_empty() && show.secrets.is_empty());
    for invalid in [
        source.replace("connections: [ledger]", "connections: [unknown]"),
        source.replace("store: [receipts]", "store: [unknown]"),
        source.replace("dispatch-key", "connection-ledger"),
    ] {
        assert!(read(&invalid).is_err());
    }
}

#[test]
fn declaration_projection_uses_owner_bindings_without_resolving_files() {
    let source = format!(
        "{SERVICE_HEADER}{FUNCTION_SERVICE}functions:
  find:
    callers: {{public: {{}}}}
    asService: {{role: intake, products: [permits]}}
  list:
    callers: {{page: {{roles: [officer]}}}}
    asCaller: [casework]
"
    );
    let declaration = access_report::Declaration::read("service.yaml", source.as_bytes()).unwrap();
    let register = &declaration.projects[0];
    assert_eq!(register.instance.as_str(), "permits");
    assert_eq!(register.product, "breg");
    assert_eq!(register.entry, Path::new("registry/registry.yaml"));
    assert_eq!(register.pointer, "/products/breg/projects/permits/path");
    assert_eq!(
        declaration.projects[1].entry,
        Path::new("casework/casework.yaml")
    );
    let function = &declaration.functions[0];
    assert_eq!(function.entry, Path::new("functions/find/index.ts"));
    assert!(function.public);
    assert!(function.as_caller.is_empty());
    let identity = function.as_service.as_ref().unwrap();
    assert_eq!(identity.role.as_str(), "intake");
    assert_eq!(
        identity.products[0].project.as_ref().unwrap().as_str(),
        "permits"
    );
    assert_eq!(declaration.roles["intake"]["breg"], ["permit-intake"]);
    assert_eq!(
        declaration.functions[1].as_caller[0].name.as_str(),
        "casework"
    );
    assert_eq!(
        declaration.functions[1].page.as_ref().unwrap().roles[0].as_str(),
        "officer"
    );
    for invalid in [
        source.replace(
            "roles:\n",
            "roles:\n  officer: {actorKind: human, accessProfiles: {breg: [reader]}}\n",
        ),
        source.replace("role: intake", "role: missing"),
        source.replace("permits: {path: registry}", "casework: {path: registry}"),
    ] {
        assert!(access_report::Declaration::read("service.yaml", invalid.as_bytes()).is_err());
    }
}

#[test]
fn changes_keep_structured_subjects_without_changing_the_saved_report() {
    use access_report::{AccessReport, ChangeMember, Direction};
    let source = format!(
        "{SERVICE_HEADER}{FUNCTION_SERVICE}functions:
  find:
    callers: {{public: {{}}}}
    asService: {{role: intake, products: [permits]}}
"
    );
    let report =
        |text: &str| AccessReport::from_declaration("service.yaml", text.as_bytes()).unwrap();
    let old = report(&source);
    let new = report(&source.replace("[permit-intake]", "[permit-intake, extra]"));
    let changes = new.changes_from(&old);
    assert_eq!(changes.len(), 1);
    let subject = changes[0].subject().unwrap();
    assert_eq!(subject.function.as_str(), "find");
    assert!(
        matches!(&subject.member, ChangeMember::ServiceProfile { product, profile }
        if product.as_str() == "permits" && profile.as_str() == "extra")
    );
    assert_eq!(changes[0].direction(), Direction::Widened);
    let saved = new.into_json(Some(changes)).unwrap();
    let parsed: Value = serde_json::from_str(&saved).unwrap();
    assert_eq!(
        parsed["changes"][0],
        json!({
            "direction": "widened",
            "detail": "find adds service access profile extra for permits"
        })
    );
    let earlier = report(&source.replace(
        "    callers: {public: {}}",
        "    callers: {machine: {}}\n    secrets: [private-token]",
    ));
    let comparison = old.changes_from(&earlier);
    let subjects: Vec<_> = comparison.iter().map(|c| c.subject().unwrap()).collect();
    assert!(subjects
        .iter()
        .any(|s| matches!(s.member, ChangeMember::PublicCallers)));
    assert!(subjects
        .iter()
        .any(|s| matches!(s.member, ChangeMember::Secret)));
    assert!(!serde_json::to_string(&subjects)
        .unwrap()
        .contains("private-token"));
}

#[test]
fn service_access_evidence_is_bounded_and_does_not_publish_connection_or_secret_names() {
    let source = format!(
        "{SERVICE_HEADER}{FUNCTION_SERVICE}functions:
  intake-job:
    callers: {{machine: {{}}}}
    asService: {{role: intake, products: [permits]}}
"
    );
    let report = |text: &str| {
        access_report::AccessReport::from_declaration("service.yaml", text.as_bytes()).unwrap()
    };
    let before = report(&source);
    let after = report(&format!(
        "{source}    secrets: [private-token]\n    limits: {{timeoutSeconds: 29}}\n"
    ));
    let one = after.access_evidence(&before, 1);
    assert_eq!(one.changes.len(), 1);
    assert!(one.truncated);
    let all = after.access_evidence(&before, 16);
    assert_eq!(all.changes.len(), 2);
    assert!(!all.truncated);
    let encoded = serde_json::to_string(&all).unwrap();
    assert!(encoded.contains("timeoutSeconds"));
    assert!(!encoded.contains("private-token"));
    assert!(before.access_evidence(&before, 0).changes.is_empty());
}

/// A service with two Casework projects, whose roles each name one of them.
fn two_offices(service: &str) -> Result<ServicePlan, Report> {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    for (project, manifest) in [
        ("registry", "registry.yaml"),
        ("north", "casework.yaml"),
        ("south", "casework.yaml"),
    ] {
        fs::create_dir(root.join(project)).unwrap();
        fs::write(root.join(project).join(manifest), "").unwrap();
    }
    fs::write(root.join("manifest.yaml"), "").unwrap();
    fs::create_dir_all(root.join("functions/inbox")).unwrap();
    fs::write(root.join("functions/inbox/index.ts"), "").unwrap();
    fs::write(
        root.join("service.yaml"),
        format!("{SERVICE_HEADER}{service}"),
    )
    .unwrap();
    plan(&root.join("service.yaml"), Options::default())
}

const TWO_OFFICES: &str = "service: {manifest: manifest.yaml, publicService: permits}
products:
  breg: {projects: {register: {path: registry}}}
  casework: {projects: {north-office: {path: north}, south-office: {path: south}}}
";

#[test]
fn several_casework_projects_each_have_a_name_a_role_and_a_client_member() {
    let service = format!(
        "{TWO_OFFICES}roles:
  north-clerk: {{actorKind: human, accessProfiles: {{north-office: [staff]}}}}
  sender: {{actorKind: service, accessProfiles: {{south-office: [requester]}}}}
functions:
  inbox:
    asCaller: [north-office]
    asService: {{role: sender, products: [south-office]}}
    callers: {{page: {{roles: [north-clerk]}}}}
"
    );
    let plan = two_offices(&service).unwrap();
    let projects = plan
        .products
        .iter()
        .map(|product| {
            (
                product.id.as_str(),
                product.product,
                product.member.as_deref(),
                product.source_pointer(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        projects,
        [
            (
                "register",
                "breg",
                Some("register"),
                "/products/breg/projects/register/path"
            ),
            (
                "north-office",
                "casework",
                Some("northOffice"),
                "/products/casework/projects/north-office/path"
            ),
            (
                "south-office",
                "casework",
                Some("southOffice"),
                "/products/casework/projects/south-office/path"
            ),
        ]
    );
    let inbox = compiled(&plan, "inbox");
    assert_eq!(
        inbox.as_caller,
        [one_of_several(
            "north-office",
            ProductKind::Casework,
            "northOffice"
        )]
    );
    assert_eq!(
        inbox.as_service.as_ref().unwrap().products,
        [one_of_several(
            "south-office",
            ProductKind::Casework,
            "southOffice"
        )]
    );
    assert_eq!(
        plan.client_arguments.as_ref().unwrap()[2..],
        [
            "--casework-project",
            "northOffice",
            "--casework-project",
            "southOffice"
        ]
    );
    let report: Value = serde_json::from_str(
        &access_report::AccessReport::from(&plan)
            .into_json(None)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        report["functions"][0]["asService"]["accessProfiles"],
        json!({"south-office": ["requester"]}),
        "{report}"
    );

    // The role reaches the other office, so it has nothing for this one.
    let refused =
        two_offices(&service.replace("products: [south-office]", "products: [north-office]"));
    assert_eq!(
        codes_and_paths(&refused.err().unwrap()),
        found(&[(
            "rstack.service.function-role-no-access-profile",
            "/functions/inbox/asService/products/0"
        )])
    );
    // A function names the office as well.
    let refused = two_offices(&service.replace("asCaller: [north-office]", "asCaller: [casework]"));
    assert_eq!(
        codes_and_paths(&refused.err().unwrap()),
        found(&[(
            "rstack.service.function-product-spelling",
            "/functions/inbox/asCaller/0"
        )])
    );
}

#[test]
fn a_role_never_reaches_several_casework_projects_through_the_product_name() {
    for profiles in [
        "casework: [staff]",
        "casework: [staff], north-office: [staff]",
        "casework: [staff], register: [clerk]",
    ] {
        let report = two_offices(&format!(
            "{TWO_OFFICES}roles: {{clerk: {{actorKind: human, accessProfiles: {{{profiles}}}}}}}\n"
        ))
        .err()
        .expect("the role does not say which office it means");
        let diagnostic = refusal(report);
        assert_eq!(diagnostic.code, "rstack.service.role-project");
        assert_eq!(diagnostic.path, "/roles/clerk/accessProfiles/casework");
        assert!(diagnostic.source.unwrap().line.is_some());
    }
}

/// A service with two registers and two Evidence projects.
fn two_of_each(service: &str) -> Result<ServicePlan, Report> {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    for (project, manifest) in [
        ("births", "registry.yaml"),
        ("land", "registry.yaml"),
        ("age", "evidence.yaml"),
        ("title", "evidence.yaml"),
    ] {
        fs::create_dir(root.join(project)).unwrap();
        fs::write(root.join(project).join(manifest), "").unwrap();
    }
    fs::write(root.join("manifest.yaml"), "").unwrap();
    fs::create_dir_all(root.join("functions/inbox")).unwrap();
    fs::write(root.join("functions/inbox/index.ts"), "").unwrap();
    fs::write(
        root.join("service.yaml"),
        format!(
            "{SERVICE_HEADER}service: {{manifest: manifest.yaml, publicService: permits}}
products:
  breg: {{projects: {{births: {{path: births}}, land: {{path: land}}}}}}
  evidence: {{projects: {{age: {{path: age}}, title: {{path: title}}}}}}
{service}"
        ),
    )
    .unwrap();
    plan(&root.join("service.yaml"), Options::default())
}

#[test]
fn a_function_gets_only_the_profiles_its_role_has_for_that_project() {
    let service = "roles:
  sender: {actorKind: service, accessProfiles: {births: [reader], land: [writer], age: [run]}}
functions:
  inbox:
    asService: {role: sender, products: [births, age]}
    callers: {machine: {roles: [sender]}}
";
    let plan = two_of_each(service).unwrap();
    assert_eq!(
        compiled(&plan, "inbox")
            .as_service
            .as_ref()
            .unwrap()
            .products,
        [
            one_of_several("births", ProductKind::Breg, "births"),
            one_of_several("age", ProductKind::Evidence, "age"),
        ]
    );
    let report: Value = serde_json::from_str(
        &access_report::AccessReport::from(&plan)
            .into_json(None)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        report["functions"][0]["asService"]["accessProfiles"],
        json!({"births": ["reader"], "age": ["run"]}),
        "{report}"
    );
    let refused = two_of_each(&service.replace("products: [births, age]", "products: [title]"));
    assert_eq!(
        codes_and_paths(&refused.err().unwrap()),
        found(&[(
            "rstack.service.function-role-no-access-profile",
            "/functions/inbox/asService/products/0"
        )])
    );
}

#[test]
fn a_role_never_reaches_several_projects_through_the_product_name() {
    for (kind, profiles) in [
        ("breg", "breg: [reader]"),
        ("breg", "breg: [reader], births: [reader]"),
        ("evidence", "births: [reader], evidence: [run]"),
    ] {
        let diagnostic = refusal(
            two_of_each(&format!(
                "roles: {{clerk: {{actorKind: human, accessProfiles: {{{profiles}}}}}}}\n"
            ))
            .err()
            .expect("the role does not say which project it means"),
        );
        assert_eq!(diagnostic.code, "rstack.service.role-project");
        assert_eq!(
            diagnostic.path,
            format!("/roles/clerk/accessProfiles/{kind}")
        );
    }
}

#[test]
fn casework_project_names_are_distinct_and_leave_the_product_name_free() {
    let several = |projects: &str| {
        refusal(
            two_offices(&TWO_OFFICES.replace(
                "{north-office: {path: north}, south-office: {path: south}}",
                projects,
            ))
            .err()
            .expect("the project names are refused"),
        )
    };
    let diagnostic = several("{register: {path: north}, south-office: {path: south}}");
    assert_eq!(diagnostic.code, "rstack.service.product-id");
    let diagnostic = several("{casework: {path: north}, south-office: {path: south}}");
    assert_eq!(diagnostic.code, "rstack.service.client-member");
    let diagnostic = several("{south-office: {path: north}, south-office: {path: south}}");
    assert_eq!(diagnostic.path, "/products/casework/projects/south-office");
    let diagnostic = several("{}");
    assert_eq!(diagnostic.code, "rstack.service.projects");

    for casework in [
        "{path: north, projects: {south-office: {path: south}}}",
        "{}",
    ] {
        let diagnostic = refusal(
            two_offices(&format!("products: {{casework: {casework}}}\n"))
                .err()
                .expect("one form is required"),
        );
        assert_eq!(diagnostic.code, "rstack.service.projects");
        assert_eq!(diagnostic.path, "/products/casework");
    }
}

#[test]
fn one_named_casework_project_keeps_the_product_name() {
    let plan = two_offices(
        "service: {manifest: manifest.yaml, publicService: permits}
products:
  breg: {projects: {register: {path: registry}}}
  casework: {projects: {north-office: {path: north}}}
roles:
  clerk: {actorKind: human, accessProfiles: {casework: [staff]}}
functions: {inbox: {asCaller: [casework], callers: {page: {roles: [clerk]}}}}
",
    )
    .unwrap();
    assert_eq!(plan.products[1].id.as_str(), "north-office");
    assert_eq!(
        compiled(&plan, "inbox").as_caller,
        [product(
            "casework",
            ProductKind::Casework,
            false,
            "casework"
        )]
    );
    assert_eq!(
        plan.client_arguments.unwrap()[2..],
        ["--products", "casework"]
    );
}

#[test]
fn a_development_run_names_the_casework_projects_it_cannot_start_together() {
    let directory = Directory::new("audiences: {}\n").service(
        "products: {casework: {projects: {north-office: {path: casework}, south-office: {path: casework}}}}\n",
    );
    let diagnostic = refusal(directory.plan().err().unwrap());
    assert_eq!(diagnostic.code, "rstack.service.dev-product");
    assert!(
        diagnostic
            .message
            .ends_with("The service names north-office, south-office."),
        "{}",
        diagnostic.message
    );
}
