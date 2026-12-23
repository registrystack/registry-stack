// SPDX-License-Identifier: Apache-2.0
//! Two offices install one service release and adopt the next one separately.
use super::*;
use registry_platform_config::sha256_uri;
use registry_platform_yaml::Reader;
use std::collections::BTreeMap;

const OLD: [&str; 2] = ["P", "F"];
const NEW: [&str; 2] = ["CLEAR", "FAIL"];

fn yaml(path: &Path) -> Value {
    Reader::new("source.yaml")
        .scan(&fs::read(path).unwrap())
        .unwrap()
        .unwrap()
        .to_json_value()
}

// The publisher's copy of one release. Its first code means a passed check.
fn publish(version: &str, codes: [&str; 2]) -> tempfile::TempDir {
    let source = installation();
    let mut service = yaml(&source.path().join("packs/district/service.yaml"));
    let body =
        &mut service["operations"]["read-assessment"]["responseSchema"]["properties"]["body"];
    body["properties"]["finding"]["enum"] = json!(["recorded", "withheld", "pending"]);
    body["properties"]["accessCode"] = json!({"type":"string","enum":codes});
    body["if"] = json!({"properties":{"finding":{"const":"recorded"}}});
    body["then"] = json!({"required":["accessCode"]});
    let meanings = BTreeMap::from([(codes[0], "passed"), (codes[1], "failed")]);
    service["offers"]["assessment"]["classification"] = json!({
        "onResult":"recorded",
        "observations":{"access":{"label":"Path access","path":"/body/accessCode","codes":meanings}},
        "findings":["served","unserved"],
        "rows":[
            {"when":{"access":"passed"},"finding":"served"},
            {"when":{"access":"failed"},"finding":"unserved"}
        ]
    });
    let service = serde_norway::to_string(&service).unwrap();
    let mut pack = yaml(&source.path().join("packs/district/pack.yaml"));
    pack["version"] = json!(version);
    pack["members"]["service.yaml"] = json!(sha256_uri(service.as_bytes()));
    let release = tempfile::tempdir().unwrap();
    fs::write(release.path().join("service.yaml"), service).unwrap();
    fs::write(
        release.path().join("pack.yaml"),
        serde_norway::to_string(&pack).unwrap(),
    )
    .unwrap();
    release
}

fn install(root: &Path, alias: &str, release: &Path) {
    let folder = root.join("packs").join(alias);
    fs::create_dir_all(&folder).unwrap();
    for name in ["service.yaml", "pack.yaml"] {
        fs::copy(release.join(name), folder.join(name)).unwrap();
    }
    let pack = yaml(&folder.join("pack.yaml"));
    let path = root.join("dependencies.yaml");
    let mut pins = yaml(&path);
    pins["releases"][alias] = json!({
        "publisher":pack["publisher"],"id":pack["id"],"version":pack["version"],
        "digest":sha256_uri(&fs::read(folder.join("pack.yaml")).unwrap())
    });
    fs::write(path, serde_norway::to_string(&pins).unwrap()).unwrap();
}

fn files(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut found = BTreeMap::new();
    let mut folders = vec![root.to_path_buf()];
    while let Some(folder) = folders.pop() {
        for entry in fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                folders.push(path);
            } else {
                let name = path.strip_prefix(root).unwrap().display().to_string();
                found.insert(name, fs::read(&path).unwrap());
            }
        }
    }
    found
}

// One office reads the report once. The other checks a refused stop again.
struct Office {
    name: &'static str,
    event: &'static str,
    subject: &'static str,
    checks: usize,
}

const NORTH: Office = Office {
    name: "north",
    event: "district.submitted",
    subject: "/subject/recordReference",
    checks: 1,
};
const SOUTH: Office = Office {
    name: "south",
    event: "district.received",
    subject: "/data/newApplication",
    checks: 2,
};

impl Office {
    // Every way through the procedure: the results of its reads in order.
    fn routes(&self) -> Vec<Vec<&'static str>> {
        let mut routes = vec![vec!["incomplete"]];
        let mut before = vec!["selected"];
        for check in 1..=self.checks {
            for result in ["served", "unserved", "withheld", "pending-at-limit"] {
                if result != "unserved" || check == self.checks {
                    routes.push([before.as_slice(), &[result]].concat());
                }
            }
            before.push("unserved");
        }
        routes
    }

    fn choices(&self) -> Value {
        let mut placements =
            vec![json!({"id":"work-1","offer":"district.selection","from":"start","exit":"next"})];
        for check in 1..=self.checks {
            placements.push(json!({
                "id":format!("work-{}", check + 1),"offer":"district.assessment",
                "from":format!("work-{check}"),"waitSeconds":86_400 * check,
                "exit":if check == 1 {"selected"} else {"unserved"}
            }));
        }
        let endings = self
            .routes()
            .iter()
            .enumerate()
            .map(|(index, route)| {
                let result = route.last().unwrap();
                json!({"id":format!("end-{}", index + 1),"from":format!("work-{}", route.len()),
                "exit":result,"label":format!("{} {result} {}", self.name, route.len()),
                "meaning":meaning(result),"followUp":{"office":"transport","work":"Review the journey."}})
            })
            .collect::<Vec<_>>();
        json!({"start":self.event,"limitSeconds":432_000,"placements":placements,"endings":endings,
            "deadlineFollowUp":{"office":"transport","work":"Check the outstanding journey."}})
    }

    // The office predicts each route itself, with the codes of the release it
    // uses at each check.
    fn examples(&self, codes: &[[&str; 2]]) -> Vec<Value> {
        let start = json!({"application":"application-21"});
        let journey = json!({"route":"R11","stop":"S7","planRevision":"2"});
        self.routes().iter().enumerate().map(|(index, route)| {
            let reads = route.iter().enumerate().map(|(step, result)| {
                let id = format!("work-{}", step + 1);
                let mut read = json!({"id":id,"query":if step == 0 {&start} else {&journey},"result":result});
                match *result {
                    "selected" => read["output"] = journey.clone(),
                    "served" => read["observations"] = json!({"access":codes[step - 1][0]}),
                    "unserved" => read["observations"] = json!({"access":codes[step - 1][1]}),
                    _ => {}
                }
                read
            }).collect::<Vec<_>>();
            json!({"id":route.join("-"),"start":start,"events":{self.event:{self.subject:"application-21"}},
                "reads":reads,"ending":format!("end-{}", index + 1),"office":"transport"})
        }).collect()
    }

    fn promote(&self, root: &Path, examples: &[Value], success: bool) -> Value {
        let collection = json!({
            "project":{"id":format!("{}-check", self.name),"label":"Check stop access"},
            "examples":examples
        });
        fs::write(root.join("examples.json"), collection.to_string()).unwrap();
        run(root, "author", &["--promote"], success)
    }
}

// A checked revision in its own folder, with only the installed releases.
fn checked(installed: &Path, promoted: &Value) -> tempfile::TempDir {
    let project = tempfile::tempdir().unwrap();
    let root = project.path();
    fs::create_dir(root.join("fixtures")).unwrap();
    for (name, bytes) in files(installed) {
        if name.starts_with("packs/") || name == "dependencies.yaml" {
            fs::create_dir_all(root.join(&name).parent().unwrap()).unwrap();
            fs::write(root.join(name), bytes).unwrap();
        }
    }
    for (name, text) in promoted["files"].as_object().unwrap() {
        fs::write(root.join(name), text.as_str().unwrap()).unwrap();
    }
    project
}

fn behaviour(root: &Path) -> Value {
    let output = tempfile::tempdir().unwrap();
    let package = output.path().join("package");
    run(
        root,
        "package",
        &["--output", package.to_str().unwrap()],
        true,
    );
    json!({
        "check":run(root, "check", &["--explain", "--deny-warnings"], true),
        "test":run(root, "test", &[], true),
        "reopened":run(root, "author", &["--draft"], true),
        "package":files(&package).into_iter().map(|(name, bytes)| (name, sha256_uri(&bytes))).collect::<BTreeMap<_, _>>()
    })
}

// The first checked revision, made only from the installed release.
fn first_revision(office: &Office, release: &Path) -> (tempfile::TempDir, Value) {
    let draft = installation();
    let root = draft.path();
    install(root, "district", release);
    save(root, &plan(root, &office.choices(), true));
    let promoted = office.promote(root, &office.examples(&[OLD; 2]), true);
    (checked(root, &promoted), promoted)
}

// Reopen the office's own files and choose the other release where asked.
fn reopened(root: &Path, alias: &str, checks: &[usize]) -> Value {
    let mut choices = run(root, "author", &["--draft"], true)["choices"].clone();
    for check in checks {
        choices["placements"][*check]["provider"] = json!(format!("{alias}.assessment"));
    }
    choices
}

// The saved draft holds these predictions, so promotion tries them as they are.
fn adopt(
    office: &Office,
    root: &Path,
    mut choices: Value,
    examples: &[Value],
    success: bool,
) -> Value {
    choices["examples"] = json!(examples);
    save(root, &plan(root, &choices, true));
    office.promote(root, examples, success)
}

// What must differ in the source when every use of the release adopts it.
fn with_new_codes(first: &Value, next: &Value, version: &str, provider: &str) -> Value {
    let mut expected = first.clone();
    expected["project"]["version"] = json!(version);
    // The digest covers the added release. Checking the project verifies it.
    expected["authoring"]["dependencies"] = next["authoring"]["dependencies"].clone();
    for (_, placement) in expected["authoring"]["placements"].as_object_mut().unwrap() {
        if placement["offer"] == "district.assessment" {
            placement["provider"] = json!(provider);
        }
    }
    expected["operations"]["work-2"]["responseSchema"]["properties"]["body"]["properties"]
        ["accessCode"]["enum"] = json!(NEW);
    expected
}

fn diagram(root: &Path) -> Vec<u8> {
    fs::read(root.join("procedure.bpmn")).unwrap()
}

fn withheld(report: &Value) {
    for supplied in ["PRIVATE", "CLEAR", "application-21", "R11"] {
        assert!(!report.to_string().contains(supplied), "{report}");
    }
}

// The report names the activity and the field, never the code it was given.
fn unknown_code(report: &Value, file: &str, path: &str, step: &str) {
    withheld(report);
    let finding = &report["diagnostics"][0];
    assert_eq!(finding["code"], "coordinator.procedure.draft", "{report}");
    assert_eq!(finding["source"]["file"], file, "{report}");
    assert_eq!(finding["path"], path, "{report}");
    let message = words(finding);
    assert!(
        message.contains(step)
            && message.contains("Check whether the stop is served")
            && message.contains("Path access"),
        "{message}"
    );
    let next = finding["suggestedAction"].as_str().unwrap();
    assert!(
        next.contains("service version") && next.contains("draft"),
        "{next}"
    );
}

#[test]
fn two_offices_adopt_the_same_release_at_different_times() {
    let publisher = publish("1.0.1", OLD);
    let (north, north_first) = first_revision(&NORTH, publisher.path());
    let (south, south_first) = first_revision(&SOUTH, publisher.path());
    // From here each office has only the files it installed itself.
    drop(publisher);
    let (north, south) = (north.path(), south.path());
    behaviour(north);
    let before = behaviour(south);
    let source = files(south);

    let publisher = publish("2.0.0", NEW);
    install(north, "district-next", publisher.path());
    install(south, "spring", publisher.path());
    drop(publisher);
    let choices = reopened(north, "district-next", &[1]);
    let promoted = adopt(&NORTH, north, choices, &NORTH.examples(&[NEW]), true);
    let north_second = checked(north, &promoted);
    behaviour(north_second.path());
    let north_next = workflow_file(&promoted);
    // The routes, bindings and waits are the same, with one provider choice
    // and its codes changed.
    assert_eq!(
        north_next,
        with_new_codes(
            &workflow_file(&north_first),
            &north_next,
            "2",
            "district-next.assessment"
        )
    );
    assert_eq!(diagram(north_second.path()), diagram(north));

    // The other office has the release too, under its own name. Until it
    // chooses it, the checked procedure and its package do not change.
    let after = behaviour(south);
    for report in ["check", "test", "package"] {
        assert_eq!(after[report], before[report], "{report}");
    }
    let mut now = files(south);
    now.retain(|name, _| !name.starts_with("packs/spring/"));
    assert_ne!(now.remove("dependencies.yaml"), None);
    let mut source = source;
    source.remove("dependencies.yaml");
    assert_eq!(now, source);

    // Its two checks use the same activity, and either can adopt first.
    for (check, codes) in [(1, [NEW, OLD]), (2, [OLD, NEW])] {
        let copy = checked(south, &south_first);
        let root = copy.path();
        let choices = reopened(root, "spring", &[check]);
        // One wrong code each, at the first example that reaches that check.
        for wrong in [[OLD, OLD], [NEW, NEW]] {
            let examples = SOUTH.examples(&wrong);
            let refused = adopt(&SOUTH, root, choices.clone(), &examples, false);
            let (step, path) = if wrong[0] == codes[0] {
                ("work-3", "/examples/4/reads/2/observations/access")
            } else {
                ("work-2", "/examples/1/reads/1/observations/access")
            };
            unknown_code(&refused, "examples.json", path, step);
        }
        let promoted = adopt(&SOUTH, root, choices, &SOUTH.examples(&codes), true);
        let second = checked(root, &promoted);
        behaviour(second.path());
        assert_eq!(diagram(second.path()), diagram(south));

        // The checks shared one operation, named after the first. With two
        // releases each has its own, so one binding changes: the second one,
        // whichever of them adopted.
        let mixed = workflow_file(&promoted);
        let south_first = workflow_file(&south_first);
        let mut workflow = south_first["workflow"].clone();
        assert_eq!(workflow["bindings"]["work-3"]["operation"], "work-2");
        workflow["bindings"]["work-3"]["operation"] = json!("work-3");
        assert_eq!(mixed["workflow"], workflow);
        for (operation, codes) in [("work-2", codes[0]), ("work-3", codes[1])] {
            assert_eq!(
                mixed["operations"][operation]["responseSchema"]["properties"]["body"]
                    ["properties"]["accessCode"]["enum"],
                json!(codes)
            );
        }

        // When the other check follows, they share one operation again.
        let root = second.path();
        let choices = reopened(root, "spring", &[1, 2]);
        let promoted = adopt(&SOUTH, root, choices, &SOUTH.examples(&[NEW; 2]), true);
        let third = checked(root, &promoted);
        behaviour(third.path());
        assert_eq!(diagram(third.path()), diagram(south));
        let both = workflow_file(&promoted);
        assert_eq!(
            both,
            with_new_codes(&south_first, &both, "3", "spring.assessment")
        );
    }
}

#[test]
fn an_unknown_code_is_not_reported_as_a_different_finding() {
    let publisher = publish("1.0.1", OLD);
    let intact = publish("2.0.0", NEW);
    // This release is pinned and complete, but FAIL now means a passed check.
    let reversed = publish("2.0.0", [NEW[1], NEW[0]]);
    let (project, _) = first_revision(&SOUTH, publisher.path());
    let root = project.path();
    install(root, "district-next", intact.path());
    install(root, "reversed", reversed.path());
    let examples = SOUTH.examples(&[OLD, NEW]);
    let attempt = |example: &Value, success: bool| {
        fs::write(root.join("example.json"), example.to_string()).unwrap();
        let report = run(root, "author", &["--example"], success);
        withheld(&report);
        report
    };
    let second_check = &examples[4];
    assert_eq!(second_check["reads"][2]["result"], "served");

    let mut choices = reopened(root, "district-next", &[2]);
    choices["examples"] = json!(examples);
    save(root, &plan(root, &choices, true));
    attempt(second_check, true);
    let mut wrong = second_check.clone();
    for code in [OLD[0], "PRIVATE-CODE"] {
        wrong["reads"][2]["observations"]["access"] = json!(code);
        unknown_code(
            &attempt(&wrong, false),
            "example.json",
            "/expect/reads/2/observations/access",
            "work-3",
        );
    }
    for codes in [
        json!({"PRIVATE":"CLEAR"}),
        json!({"access":"CLEAR","PRIVATE":"CLEAR"}),
    ] {
        wrong["reads"][2]["observations"] = codes;
        let report = attempt(&wrong, false);
        let finding = &report["diagnostics"][0];
        assert_eq!(finding["path"], "/expect/reads/2/observations", "{report}");
        let message = words(finding);
        assert!(
            message.contains("work-3") && message.contains("Check whether the stop is served"),
            "{message}"
        );
    }

    // A sample kept beside the predicted route has the same codes to repair.
    let mut kept = examples[0].clone();
    let mut sample = second_check["reads"][2].clone();
    kept["comparisonReads"] = json!([sample]);
    attempt(&kept, true);
    sample["observations"]["access"] = json!(OLD[0]);
    kept["comparisonReads"] = json!([sample]);
    let path = "/comparisonReads/0/observations/access";
    unknown_code(&attempt(&kept, false), "example.json", path, "work-3");
    let mut collection = examples.clone();
    collection[0] = kept;
    let choices = reopened(root, "district-next", &[2]);
    let refused = adopt(&SOUTH, root, choices, &collection, false);
    let path = format!("/examples/0{path}");
    unknown_code(&refused, "examples.json", &path, "work-3");

    // A known code with another meaning reaches another ending instead.
    let choices = reopened(root, "reversed", &[2]);
    let refused = adopt(&SOUTH, root, choices, &examples, false);
    assert_eq!(
        refused["diagnostics"][0]["source"]["file"],
        "fixtures/selected-unserved-served.yaml"
    );
    for (report, code) in [
        (&refused, "coordinator.scenario.expectation"),
        (
            &attempt(second_check, false),
            "coordinator.example.ends-elsewhere",
        ),
    ] {
        let finding = &report["diagnostics"][0];
        assert_eq!(finding["code"], code, "{report}");
        assert!(words(finding).ends_with("end-5 end-6"), "{finding}");
    }
}
