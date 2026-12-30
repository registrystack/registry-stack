// SPDX-License-Identifier: Apache-2.0
use super::*;
use registry_breg_client::{RegistryRecord, RegistryRecordMeta, RegistryRecordSingleResponse};
use serde_json::json;

const ISSUER: &str = "https://issuer.example.test";
const ID: &str = "c302d6ac-1300-4b19-8f4c-9bb4a78133d6";

fn sample() -> RegistryRecordSingleResponse {
    RegistryRecordSingleResponse {
        json_ld_context: None,
        extensions: Default::default(),
        meta: RegistryRecordMeta {
            registry_id: "ledger".into(),
            dataset_id: "data".into(),
            record_type_id: "account".into(),
            extensions: Default::default(),
        },
        data: RegistryRecord {
            record_id: ID.into(),
            revision_id: "4".into(),
            domain_data: BTreeMap::from([("term".into(), json!("2030-01-05"))]),
            extensions: Default::default(),
        },
    }
}

fn projection() -> Value {
    json!({"recordType":"account","route":"accounts","dataset":"data",
        "recordId":"object","revision":"observed","identity":"holder","status":"current",
        "fields":{"end":"term"},"proposed":["end"]})
}

#[test]
fn standalone_read_is_closed_and_exact_without_a_review() {
    let read: Read = serde_json::from_value(projection()).unwrap();
    let mut record = sample();
    let Observation::Confirmed {
        output, evidence, ..
    } = read.project("ledger", ID, Some(4), &record).unwrap()
    else {
        panic!()
    };
    assert_eq!(
        output,
        json!({"holder":ID,"status":"current","end":"2030-01-05"})
    );
    assert_eq!(evidence["recordType"], "account");
    assert_eq!(evidence["revision"], 4);
    assert!(evidence.get("submission").is_none());
    assert!(read.project("ledger", ID, Some(3), &record).is_err());
    assert!(read.project("elsewhere", ID, Some(4), &record).is_err());
    record
        .data
        .domain_data
        .insert("unapproved".to_owned(), json!("private"));
    assert!(read.project("ledger", ID, Some(4), &record).is_err());
    record.data.domain_data.clear();
    assert!(read.project("ledger", ID, Some(4), &record).is_err());
}

#[test]
fn filing_pins_human_source_exact_facts_and_original_time() {
    let mut config = projection();
    config["filing"] = json!({"subject":"subject","initiator":"initiator","issuer":ISSUER,
        "principalClaim":"sub","issuerField":"filedByIssuer","claimField":"claim",
        "subjectField":"person","firstSubmittedAt":"filedAt","subjectFields":["term"]});
    let read: Read = serde_json::from_value(config).unwrap();
    let mut record = sample();
    record.data.domain_data.extend(BTreeMap::from([
        ("filedByIssuer".into(), json!(ISSUER)),
        ("claim".into(), json!("sub")),
        ("person".into(), json!("originator")),
        ("filedAt".into(), json!("2028-05-01T04:12:34Z")),
    ]));
    let Observation::Confirmed {
        output, evidence, ..
    } = read.project("ledger", ID, Some(4), &record).unwrap()
    else {
        panic!()
    };
    let submission = &evidence["submission"];
    assert_eq!(
        submission["subject"]["digest"],
        json!(digest(&json!({"recordId":ID,"revision":4,"term":"2030-01-05"})).unwrap())
    );
    assert_eq!(output["subject"], json!(digest(submission).unwrap()));
    assert_eq!(
        output["initiator"],
        json!(digest(&submission["initiator"]).unwrap())
    );
    assert!(!output.to_string().contains("originator"));
    record
        .data
        .domain_data
        .insert("filedByIssuer".to_owned(), json!("https://other.invalid"));
    assert!(read.project("ledger", ID, Some(4), &record).is_err());
}

fn action() -> Action {
    serde_json::from_value(json!({
        "name":"alter_term","definitionRevision":ContentDigest::for_bytes(b"compiled"),
        "inputs":{"itemId":"item","term":"proposed"},
        "targets":{"itemId":{"route":"accounts","recordType":"account","dataset":"data","field":"term"}},
        "effects":{"changed":{"recordType":"account","target":"itemId","recordId":"applied","revision":"version"}}
    })).unwrap()
}

#[test]
fn action_receipt_requires_every_named_effect_and_exact_next_revision() {
    let action = action();
    let expected = BTreeMap::from([("itemId".to_owned(), (ID.to_owned(), 4))]);
    let result = json!({"changed":{"recordType":"account","recordId":ID,"revision":5}});
    assert_eq!(
        action.project_effects(&expected, &result).unwrap(),
        json!({"status":"committed","applied":ID,"version":5})
    );
    for (field, wrong) in [
        ("recordType", json!("other")),
        ("recordId", json!(Uuid::new_v4())),
        ("revision", json!(6)),
    ] {
        let mut changed = result.clone();
        changed["changed"][field] = wrong;
        assert!(action.project_effects(&expected, &changed).is_err());
    }
    assert!(action.project_effects(&expected, &json!({})).is_err());
    let mut extra = result;
    extra["hidden"] = extra["changed"].clone();
    assert!(action.project_effects(&expected, &extra).is_err());
}

#[test]
fn target_is_selected_by_exact_producer_and_field_even_for_equal_values() {
    let source = Proof {
        step: "second".to_owned(),
        operation: "books.load".to_owned(),
        group: "target".to_owned(),
        field: "item".to_owned(),
    };
    let mut protected = json!({"roles":{"target":"second.account"},"steps":{
        "first":{"operation":"books.load","output":{"item":ID},"evidence":{"revision":2}},
        "second":{"operation":"books.load","output":{"item":ID,"account":ID},"evidence":{"revision":4}}
    }});
    assert_eq!(
        source.selected(&protected).unwrap()["evidence"]["revision"],
        4
    );
    protected["roles"]["target"] = json!("first.item");
    assert!(source.selected(&protected).is_err());
    protected["roles"]["target"] = json!("second.unknown");
    assert!(source.selected(&protected).is_err());
    protected["roles"]["target"] = json!("second.item");
    protected["steps"]["second"]["operation"] = json!("other.load");
    assert!(source.selected(&protected).is_err());
}

#[test]
fn guarded_approval_rebuilds_every_display_field_from_named_sources() {
    let mut approval = json!({
        "target":"itemId","producer":"sender","authority":"authority",
        "policy":{"id":"prolong","version":"2","digest":ContentDigest::for_bytes(b"policy")},
        "subject":"filing","receipt":"choice","request":"decisionId","result":"resultId","submission":"submission",
        "subjectFields":["accountNo","priorTerm","offered"],"contextFields":["accountNo","priorTerm"],"contextInputs":["newTerm"]
    });
    let facts = json!({"priorTerm":"2027-01-31","offered":"2028-01-31","accountNo":"A-1"});
    for class in [false, true] {
        if class {
            approval["contextInputs"] = json!(["newTerm", "rate"]);
        }
        let pin: Approval = serde_json::from_value(approval.clone()).unwrap();
        for date in ["2028-01-31", "2032-01-31"] {
            let mut mapped = json!({"newTerm":date,"itemId":ID});
            let mut required = json!({"accountNo":"A-1","priorTerm":"2027-01-31","newTerm":date});
            if class {
                mapped["rate"] = json!("special");
                required["rate"] = json!("special");
            }
            assert_eq!(
                pin.display(&facts, mapped.as_object().unwrap()).unwrap(),
                required
            );
            mapped.as_object_mut().unwrap().remove("newTerm");
            assert!(pin.display(&facts, mapped.as_object().unwrap()).is_err());
        }
    }
}

fn collection_config() -> Value {
    json!({
        "recordType":"account","route":"accounts","dataset":"data",
        "identity":"id","version":"revision","output":"members","status":"loaded",
        "fields":{"end":"term"},"pageSize":1,"maximumPages":2,"maximumBytes":4096,
        "maximumItems":2,"request":{"type":"query","snapshot":true,"equals":{"term":"end"}}
    })
}

#[test]
fn bounded_collection_refuses_replays_duplicates_and_wrong_surfaces() {
    let config: Collection = serde_json::from_value(collection_config()).unwrap();
    let mut rows = collection::Rows::new(&config, "ledger");
    let sample = sample();
    let mut later = sample.clone();
    later.data.record_id = "10d23cd7-cfc4-489c-a32a-871b0855bad9".into();
    rows.page(1, 100).unwrap();
    rows.push(&sample.meta, &sample.data).unwrap();
    assert!(rows.push(&sample.meta, &sample.data).is_err());
    let mut concealed = later.clone();
    concealed.data.domain_data.clear();
    assert!(rows.push(&concealed.meta, &concealed.data).is_err());
    concealed.meta.registry_id = "untrusted".into();
    assert!(rows.push(&concealed.meta, &later.data).is_err());
    rows.page(1, 100).unwrap();
    rows.push(&later.meta, &later.data).unwrap();
    assert!(rows.page(1, 100).is_err());
    let Observation::Confirmed {
        output, evidence, ..
    } = rows.finish(Some("pinned".into())).unwrap()
    else {
        panic!()
    };
    assert_eq!(output["status"], "loaded");
    assert_eq!(output["members"][0]["id"], later.data.record_id);
    assert_eq!(output["members"][1]["id"], ID);
    assert_eq!(output["members"][1]["revision"], 4);
    assert_eq!(evidence["snapshot"], "pinned");
    assert_eq!(evidence["members"][1]["revision"], 4);
    assert_eq!(evidence["members"][0]["recordId"], later.data.record_id);
    assert!(evidence["members"][0].get("end").is_none());
    let mut too_large = collection::Rows::new(&config, "ledger");
    assert!(too_large.page(2, 100).is_err());
    assert!(too_large.page(1, 4097).is_err());
}

#[test]
fn query_is_pinned_and_data_cannot_supply_extra_clauses() {
    let config: Collection = serde_json::from_value(collection_config()).unwrap();
    assert_eq!(
        config
            .filter(&json!({"end":"it' or hidden eq '1"}))
            .unwrap()
            .unwrap(),
        "term eq 'it'' or hidden eq ''1'"
    );
    assert!(config.filter(&json!({})).is_err());
    assert!(config.filter(&json!({"end":"x\n"})).is_err());
    let mut wrong = collection_config();
    wrong["request"]["path"] = json!("other");
    assert!(serde_json::from_value::<Collection>(wrong).is_err());
}

#[test]
fn atomic_transfer_requires_both_named_effects_and_is_never_an_upsert() {
    let mut action = action();
    let second = "10d23cd7-cfc4-489c-a32a-871b0855bad9";
    action.effects.insert(serde_json::from_value(json!("received")).unwrap(),
        serde_json::from_value(json!({"recordType":"account","target":"intoId","recordId":"received","revision":"versionTo"})).unwrap());
    let expected = BTreeMap::from([
        ("itemId".to_string(), (ID.to_string(), 4)),
        ("intoId".to_string(), (second.to_string(), 9)),
    ]);
    let results = json!({"changed":{"recordType":"account","recordId":ID,"revision":5},
        "received":{"recordType":"account","recordId":second,"revision":10}});
    let output = action.project_effects(&expected, &results).unwrap();
    assert_eq!(output["received"], second);
    assert_eq!(output["versionTo"], 10);
    for changed in [
        json!({"changed":results["changed"]}),
        json!({"changed":results["received"],"received":results["changed"]}),
        json!({"changed":results["changed"],"received":results["changed"]}),
    ] {
        assert!(action.project_effects(&expected, &changed).is_err());
    }
}

#[test]
fn create_can_project_only_a_new_record() {
    let action:Action=serde_json::from_value(json!({"name":"open","definitionRevision":ContentDigest::for_bytes(b"compiled"),
        "inputs":{"item":"business"},"targets":{},"effects":{"account":{"recordType":"account","recordId":"output"}}})).unwrap();
    let mut result = json!({"account":{"recordType":"account","recordId":ID,"revision":1}});
    assert_eq!(
        action.project_effects(&BTreeMap::new(), &result).unwrap(),
        json!({"status":"committed","output":ID})
    );
    result["account"]["revision"] = json!(2);
    assert!(action.project_effects(&BTreeMap::new(), &result).is_err());
}

fn proposal_pin(request: Value) -> Proposal {
    serde_json::from_value(
        json!({"action":"alter_term","definitionRevision":ContentDigest::for_bytes(b"compiled"),
        "maximumBytes":8192,"status":"loaded","identity":"proposal","submission":"submission","request":request}),
    )
    .unwrap()
}

#[test]
fn current_proposal_projects_only_the_named_proposed_values_and_a_real_revision() {
    let pin = proposal_pin(
        json!({"type":"current","proposalId":"id","version":"revision",
        "state":"state","fields":{"proposedTerm":"offered"}}),
    );
    let input = json!({"id":ID,"actionId":"alter_term","actionRevision":ContentDigest::for_bytes(b"compiled"),
        "submissionVersion":3,"revision":7,"state":"submitted","links":{},"input":{"offered":"2032-01-31"}});
    let proposal = serde_json::from_value(input.clone()).unwrap();
    let output = pin.current(&proposal, Some(7)).unwrap();
    assert_eq!(
        output,
        json!({"proposal":ID,"submission":3,"revision":7,"state":"submitted","proposedTerm":"2032-01-31"})
    );
    assert!(pin.current(&proposal, Some(6)).is_err());
    for (field, wrong) in [
        ("input", json!({})),
        ("input", json!({"offered":"2032-01-31","private":"hidden"})),
        ("actionId", json!("other")),
        ("actionRevision", json!(ContentDigest::for_bytes(b"other"))),
    ] {
        let mut changed = input.clone();
        changed[field] = wrong;
        let proposal = serde_json::from_value(changed).unwrap();
        assert!(pin.current(&proposal, Some(7)).is_err());
    }
}

#[test]
fn exact_submission_never_substitutes_current_status_or_another_submission() {
    let pin = proposal_pin(
        json!({"type":"retained","proposalId":"id","submissionVersion":"wanted",
        "review":"decision","effect":"frozen","current":"latest"}),
    );
    let digest = ContentDigest::for_bytes(b"frozen");
    let reply = json!({"id":ID,"actionId":"alter_term","submissionVersion":2,"current":false,
        "review":{"state":"rejected"},"application":null,"effectDigest":digest});
    let submission = serde_json::from_value(reply).unwrap();
    let output = pin.retained(&submission, ID, 2).unwrap();
    assert_eq!(
        output,
        json!({"proposal":ID,"submission":2,"latest":false,"decision":"rejected","frozen":digest})
    );
    assert!(pin.retained(&submission, ID, 3).is_err());
    assert!(pin
        .retained(&submission, &Uuid::new_v4().to_string(), 2)
        .is_err());
}

#[test]
fn approval_form_binds_named_fields_and_the_complete_ordered_files() {
    let pin:Approval=serde_json::from_value(json!({
        "target":"itemId","producer":"sender","authority":"authority",
        "policy":{"id":"prolong","version":"2","digest":ContentDigest::for_bytes(b"policy")},
        "subject":"filing","receipt":"choice","request":"decisionId","result":"resultId","submission":"submission",
        "subjectFields":["accountNo"],"contextFields":["accountNo"],"contextInputs":["newTerm"],
        "resultFields":["newTerm"],"resultFiles":["reports"]
    })).unwrap();
    let file = || {
        json!({"documentId":Uuid::new_v4(),"versionId":Uuid::new_v4(),
        "digest":ContentDigest::for_bytes(b"file"),"mediaType":"application/pdf","byteSize":4})
    };
    let (a, b) = (file(), file());
    let approved = json!({"newTerm":"2028-01-31","reports":[a,b]});
    let command = json!({"newTerm":"2028-01-31","itemId":ID});
    let check = |answer: &Value| {
        let mut inputs = command.as_object().unwrap().clone();
        pin.bind_form(Some(answer), &mut inputs)?;
        Ok::<_, Error>(inputs)
    };
    let inputs = check(&approved).unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(inputs["reports"].as_str().unwrap()).unwrap(),
        approved["reports"]
    );
    for changed in [
        json!({"newTerm":"2030-01-31","reports":[a,b]}),
        json!({"newTerm":"2028-01-31"}),
        json!({"newTerm":"2028-01-31","reports":[a,a]}),
        json!({"newTerm":"2028-01-31","reports":[]}),
        json!({"newTerm":"2028-01-31","reports":[a,b],"extra":true}),
    ] {
        assert!(check(&changed).is_err());
    }
}

#[test]
fn supporting_read_uses_an_originally_selected_field_and_the_same_source() {
    let read: Read = serde_json::from_value(projection()).unwrap();
    let Observation::Confirmed {
        output, evidence, ..
    } = read.project("ledger", ID, Some(4), &sample()).unwrap()
    else {
        panic!()
    };
    let selected = json!({"output":output,"evidence":evidence});
    let action = action();
    let target = action.targets.values().next().unwrap();
    assert_eq!(
        target.supporting(&selected, "holder").unwrap(),
        json!("2030-01-05")
    );
    assert!(target.supporting(&selected, "end").is_err());
    for (name, changed) in [
        ("historical", json!(true)),
        ("route", json!("private")),
        ("dataset", json!("other")),
        ("selection", json!({"end":"unselected"})),
    ] {
        let mut row = selected.clone();
        row["evidence"][name] = changed;
        assert!(target.supporting(&row, "holder").is_err());
    }
}

#[test]
fn equality_metadata_is_the_named_capability_not_the_wire_token() {
    assert!(collection::supports_equality(&[
        "equals".into(),
        "prefix".into()
    ]));
    assert!(!collection::supports_equality(&[
        "contains".into(),
        "eq".into()
    ]));
    assert!(!collection::supports_equality(&[]));
}

#[test]
fn historical_reads_need_the_complete_authorized_projection() {
    assert!(read::selection_allowed(true, 3, 3));
    assert!(!read::selection_allowed(true, 2, 3));
    assert!(!read::selection_allowed(true, 3, 2));
    assert!(!read::selection_allowed(true, 0, 0));
    assert!(read::selection_allowed(false, 2, 3));
}

#[test]
fn filing_separates_proposal_submission_and_target_revision() {
    let owner:ProposalFiling=serde_json::from_value(json!({
        "reference":"accountId","recordType":"account","route":"accounts","dataset":"data",
        "targetId":"account","targetRevision":"observed","submissionVersion":"expected",
        "identity":{"subject":"subject","initiator":"initiator","issuer":ISSUER,"principalClaim":"sub",
        "issuerField":"filedByIssuer","claimField":"claim","subjectField":"person","firstSubmittedAt":"filedAt"}
    })).unwrap();
    let proposal_id = Uuid::new_v4().to_string();
    let effect = ContentDigest::for_bytes(b"frozen");
    let source = json!({"id":proposal_id,"actionId":"alter_term","actionRevision":ContentDigest::for_bytes(b"compiled"),
        "submissionVersion":3,"revision":7,"state":"submitted","links":{},"input":{"accountId":ID},
        "effectDigest":effect,"firstSubmittedAt":"2028-07-14T01:00:00Z",
        "verifiedOwner":{"version":1,"digest":owner.descriptor().unwrap(),"targetRevision":4}});
    let proposal = serde_json::from_value(source.clone()).unwrap();
    let mut record = sample();
    record.data.domain_data = BTreeMap::from([
        ("filedByIssuer".into(), json!(ISSUER)),
        ("claim".into(), json!("sub")),
        ("person".into(), json!("filing-human")),
        ("filedAt".into(), json!("2026-04-04T01:00:00Z")),
    ]);
    let filing = owner.bind("ledger", &proposal, 3, &record).unwrap();
    assert_eq!(filing.subject.subject_type, "proposal");
    assert_eq!(filing.subject.id, proposal_id);
    assert_eq!(filing.subject.version, "3");
    assert_eq!(filing.subject.digest, effect);
    assert_eq!(filing.initiator.subject, "filing-human");
    assert_eq!(
        filing.first_submitted_at.to_rfc3339(),
        "2028-07-14T01:00:00+00:00"
    );
    assert!(owner.bind("ledger", &proposal, 2, &record).is_err());
    for (field, bad) in [
        ("actingFor", json!(ID)),
        ("verifiedOwner", Value::Null),
        ("input", json!({})),
        ("firstSubmittedAt", Value::Null),
        (
            "verifiedOwner",
            json!({"version":1,"digest":ContentDigest::for_bytes(b"wrong"),"targetRevision":4}),
        ),
        (
            "verifiedOwner",
            json!({"version":1,"digest":owner.descriptor().unwrap(),"targetRevision":7}),
        ),
    ] {
        let mut wrong = source.clone();
        wrong[field] = bad;
        let document = serde_json::from_value(wrong).unwrap();
        assert!(owner.bind("ledger", &document, 3, &record).is_err());
    }
    record
        .data
        .domain_data
        .insert("claim".into(), json!("other"));
    assert!(owner.bind("ledger", &proposal, 3, &record).is_err());
}

#[test]
fn register_instants_preserve_the_instant_without_rewriting_untyped_facts() {
    let fields: Fields = serde_json::from_value(json!({
        "recorded": {"type":"instant"}, "note": {"type":"string","maximumLength":80}
    }))
    .unwrap();
    let stamp = "2030-01-05T00:01:02.012345+01:30";
    let mut row = json!({"recorded":stamp, "note":stamp});
    assert!(!fields["recorded"].accepts(&row["recorded"]));
    validate_projection(&fields, &mut row).unwrap();
    assert_eq!(row["recorded"], "2030-01-04T22:31:02.012345Z");
    assert_eq!(row["note"], stamp);
    for mut bad in [
        json!({"note":stamp}),
        json!({"note":stamp,"recorded":"2030-01-05T00:01:02"}),
        json!({"note":stamp,"recorded":123}),
        json!({"note":stamp,"recorded":null}),
    ] {
        assert!(validate_projection(&fields, &mut bad).is_err());
    }
}

#[test]
fn guarded_display_reconstructs_frozen_files_from_the_submitted_snapshot() {
    let descriptor = json!({
        "target":"itemId","producer":"sender","authority":"authority",
        "policy":{"id":"prolong","version":"2","digest":ContentDigest::for_bytes(b"policy")},
        "subject":"filing","receipt":"choice","request":"decisionId","result":"resultId","submission":"submission",
        "subjectFields":["accountNo"],"contextFields":["accountNo"],"contextInputs":["newTerm"],
        "contextFiles":["reports"],"answers":{"visit":"visit"}
    });
    let pin: Approval = serde_json::from_value(descriptor.clone()).unwrap();
    let mut scalar = descriptor;
    scalar.as_object_mut().unwrap().remove("contextFiles");
    let other: Approval = serde_json::from_value(scalar).unwrap();
    assert_ne!(
        pin.descriptor(None).unwrap(),
        other.descriptor(None).unwrap()
    );
    let file = || {
        json!({"documentId":Uuid::new_v4(),"versionId":Uuid::new_v4(),
        "digest":ContentDigest::for_bytes(b"file"),"mediaType":"application/pdf","byteSize":4})
    };
    let (a, b) = (file(), file());
    let bind = |files: Value| {
        let submitted = json!({"display":{"accountNo":"A-1","reports":files}, "answers":{}});
        let mut inputs = Map::new();
        let mut display = json!({"accountNo":"A-1"});
        pin.bind_display_files(&submitted, &mut display, &mut inputs)?;
        assert_eq!(submitted["display"], display);
        assert_eq!(
            serde_json::from_str::<Value>(inputs["reports"].as_str().unwrap()).unwrap(),
            files
        );
        Ok::<_, Error>(inputs)
    };
    assert_ne!(bind(json!([a, b])).unwrap(), bind(json!([b, a])).unwrap());
    for invalid in [json!([a, a]), json!([]), Value::Null, json!("unverified")] {
        assert!(bind(invalid).is_err());
    }
}

#[test]
fn installed_wire_register_rejects_an_unreachable_disposition() {
    let provider: Value = serde_json::from_slice(include_bytes!(
        "../../../../products/flow/examples/inventory/contracts/providers/breg.inventory.json"
    ))
    .unwrap();
    let mut definition = provider["operations"]["action"][0].clone();
    let create: Action = serde_json::from_value(json!({
        "name":"create_slot", "definitionRevision":ContentDigest::for_bytes(b"compiled"),
        "inputs":{"item":"businessId","quantity":"quantity","label":"label"},"targets":{},
        "effects":{"created":{"recordType":"slot","recordId":"slot","revision":"version"}}
    }))
    .unwrap();
    create
        .check(&serde_json::from_value(definition.clone()).unwrap())
        .unwrap();
    definition["outputs"]["status"]["codes"] = json!(["committed", "refused"]);
    assert!(create
        .check(&serde_json::from_value(definition).unwrap())
        .is_err());
}

#[test]
fn single_record_read_rejects_an_unreachable_status() {
    let read: Read = serde_json::from_value(projection()).unwrap();
    let mut definition = json!({
        "activity":"read-record", "recipient":"worker", "purpose":"check",
        "inputs":{"object":{"type":"reference"}, "observed":{"type":"integer"}},
        "outputs":{"status":{"type":"code","basis":"confirmed","codes":["current"]},
                   "holder":{"type":"reference","basis":"confirmed"},
                   "end":{"type":"date","basis":"proposed"}},
        "origins":{},
        "recovery":{"method":"read","protection":"none","maximumAttempts":3,
                    "retryDelaySeconds":5,"windowSeconds":3600,"evidenceSeconds":86400}
    });
    let check = |value| read.check(&serde_json::from_value(value).unwrap());
    check(definition.clone()).unwrap();
    definition["outputs"]["status"]["codes"] = json!(["current", "changed"]);
    assert!(check(definition).is_err());
}

/// The change follows the creation, and no step reads the record between them.
fn created_then_changed() -> registry_flow_core::Plan {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/flow/examples/inventory");
    let mut files = registry_flow_core::load(path).unwrap().sources().clone();
    let process = files.get_mut("processes/transfer.bpmn").unwrap();
    let text = String::from_utf8(process.clone()).unwrap();
    let changed = text.replace(r#"from="original.slot""#, r#"from="origin.slot""#);
    assert_ne!(text, changed);
    *process = changed.into_bytes();
    let contract = files
        .get_mut("contracts/providers/breg.inventory.json")
        .unwrap();
    let mut provider: Value = serde_json::from_slice(contract).unwrap();
    let origin = &mut provider["operations"]["action"][2]["origins"]["slot"];
    origin["operation"] = json!("action");
    origin["settings"] = json!({"action":"create_slot","projection":"from"});
    *contract = serde_json::to_vec(&provider).unwrap();
    registry_flow_core::load_sources(files).unwrap().plan
}

#[tokio::test]
async fn a_record_that_the_run_created_is_changed_without_a_read() {
    let plan = created_then_changed();
    let process = &plan.processes["transfer"];
    let step = &process.steps["rename"];
    let binding = Binding {
        destination: "breg.inventory".into(),
        audience: "urn:example:inventory".into(),
        role: "stock".into(),
        kind: registry_flow::Kind::Exclusive,
        owner_expiry: false,
        maximum_attempts: 4,
        retry_delay_seconds: 3,
        attempt_timeout_milliseconds: 1000,
        recovery_seconds: 3600,
        receipt_seconds: 3600,
        business_uniqueness: true,
    };
    // Nothing listens there, so only the checks before the first call pass.
    let gone = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint: url::Url = format!("http://{}", gone.local_addr().unwrap())
        .parse()
        .unwrap();
    drop(gone);
    let token =
        Arc::new(registry_platform_httputil::client::StaticToken::new("disposable").unwrap());
    let config: Config = serde_json::from_value(json!({
        "source":"inventory","registryRevision":ContentDigest::for_bytes(b"register"),
        "action":{"name":"relabel","definitionRevision":ContentDigest::for_bytes(b"compiled"),
            "inputs":{"slotId":"slot","label":"label","change":"businessId"},
            "targets":{"slotId":{"route":"slots","recordType":"slot","dataset":"stock","field":"label"}},
            "effects":{"changed":{"recordType":"slot","target":"slotId",
                "recordId":"slot","revision":"version"}}}
    }))
    .unwrap();
    let connections = BTreeMap::from([(
        "register.action".to_owned(),
        crate::binding::Connection {
            endpoint: endpoint.clone(),
            token: token.clone(),
            profile: "clerk".into(),
            binding: binding.clone(),
        },
    )]);
    let owner = install(
        &config,
        Context {
            plan: &plan,
            process,
            step,
            operation: plan.operation(step).unwrap(),
            binding: &binding,
            profile: "clerk".into(),
            endpoint,
            token,
            peer: registry_platform_httputil::PeerPolicy::AcceptDevelopmentPeer,
            database: None,
            proposed: true,
            resolver: Arc::new(registry_platform_config::SecretResolver::disabled()),
            connections: &connections,
        },
    )
    .unwrap();
    let request = |id: &str, results: Value| Invocation {
        run: Uuid::new_v4(),
        step: "rename".into(),
        operation: "register.action".into(),
        operation_key: Uuid::new_v4().to_string(),
        destination: binding.destination.clone(),
        audience: binding.audience.clone(),
        service_role: binding.role.clone(),
        binding_revision: "checked".into(),
        deadline_seconds: None,
        call: json!({"step":"rename","operation":"register.action",
            "action":"relabel","projection":"from",
            "values":{"slot":id,"label":"next","businessId":Uuid::new_v4()}}),
        protected: json!({"process":"transfer","roles":{"changed":"origin.slot"},
            "steps":{"origin":{"operation":"register.action",
                "output":{"status":"committed","slot":ID,"version":1},
                "evidence":{"action":"create_slot","applicationId":Uuid::new_v4(),
                    "results":results}}}}),
    };
    let created = |kind: &str, id: &str, revision: u64| json!({"created":{"recordType":kind,"recordId":id,"revision":revision}});
    let accepted = request(ID, created("slot", ID, 1));
    assert_eq!(owner.access(&accepted).await, Err(Error::Unavailable));
    let other = Uuid::new_v4().to_string();
    for refused in [
        request(&other, created("slot", ID, 1)),
        request(&other, created("slot", &other, 1)),
        request(ID, created("slot", &other, 1)),
        request(ID, created("shelf", ID, 1)),
        request(ID, created("slot", ID, 0)),
        request(ID, json!({})),
    ] {
        assert_eq!(owner.access(&refused).await, Err(Error::Invalid));
    }
}
