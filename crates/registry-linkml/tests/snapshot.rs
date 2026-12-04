//! The embedded PublicSchema snapshot reads, and reads as the model the pin
//! says it is. The counts below are facts about the pinned commit; a
//! snapshot refresh that changes them changes this test on purpose.

use registry_linkml::publicschema::{
    self, convergence, featured, inline_only, label, property_groups, sensitivity, Sensitivity,
    LANGUAGES,
};
use registry_linkml::Range;

#[test]
fn the_pin_matches_the_embedded_root_schema() {
    let pin = publicschema::pin().expect("PIN.yaml reads");
    let model = publicschema::model().expect("the snapshot reads");
    assert_eq!(pin.version, "0.3.0");
    assert_eq!(model.version.as_deref(), Some(pin.version.as_str()));
    assert_eq!(model.license.as_deref(), Some(pin.license.as_str()));
    assert_eq!(
        pin.license_url,
        "https://creativecommons.org/licenses/by/4.0/"
    );
    assert!(
        publicschema::LICENSE_NOTICE.contains(&pin.license_url),
        "the notice links the licence the pin names"
    );
    assert_eq!(
        pin.repository,
        "https://github.com/PublicSchema/publicschema.org"
    );
    assert_eq!(pin.commit.len(), 40);
    assert_eq!(pin.files.len(), 33);
    assert_eq!(pin.files[0], "schema/publicschema.yaml");
    assert_eq!(model.id, "https://publicschema.org/linkml/publicschema");
    assert_eq!(model.name, "publicschema");
    assert_eq!(model.prefixes["publicschema"], "https://publicschema.org/");
    assert!(
        publicschema::LICENSE_NOTICE.starts_with("Creative Commons Attribution 4.0 International")
    );
}

#[test]
fn the_snapshot_has_the_pinned_shape() {
    let model = publicschema::model().expect("the snapshot reads");
    assert_eq!(model.classes.len(), 146);
    assert_eq!(model.slots.len(), 635);
    assert_eq!(model.enums.len(), 132);
    let values: usize = model.enums.values().map(|e| e.values.len()).sum();
    assert_eq!(values, 10_301);
    let abstract_classes: Vec<&str> = model
        .classes
        .values()
        .filter(|class| class.is_abstract)
        .map(|class| class.name.as_str())
        .collect();
    assert_eq!(
        abstract_classes,
        [
            "Agent",
            "AgriculturalHolderRole",
            "CivilStatusDocument",
            "Credential",
            "Event",
            "Group",
            "IdentifiedAnimalUnit",
            "Party",
            "Profile",
            "VitalEvent"
        ]
    );
    let featured_count = model
        .classes
        .values()
        .filter(|class| featured(class))
        .count();
    assert_eq!(featured_count, 29);
    assert_eq!(model.enums["Language"].values.len(), 7_927);
    assert_eq!(model.enums["Occupation"].values.len(), 619);
}

#[test]
fn person_carries_its_inherited_slots_first() {
    let model = publicschema::model().expect("the snapshot reads");
    let person = &model.classes["Person"];
    assert_eq!(person.uri, "https://publicschema.org/Person");
    assert_eq!(person.is_a.as_deref(), Some("Party"));
    assert_eq!(person.mixins, ["Agent"]);
    assert!(featured(person));
    assert_eq!(label(person, "en"), Some("Person"));
    assert_eq!(label(person, "fr"), Some("Personne"));
    assert_eq!(label(person, "es"), Some("Persona"));
    let slots = model.induced_slots("Person").expect("Person resolves");
    assert_eq!(slots.len(), 36);
    let first: Vec<&str> = slots
        .iter()
        .take(3)
        .map(|slot| slot.name.as_str())
        .collect();
    assert_eq!(first, ["name", "identifiers", "identity_documents"]);
    assert!(model.is_subclass_of("Household", "Party").unwrap());
    assert!(model.is_subclass_of("Household", "Group").unwrap());
    assert!(!model.is_subclass_of("Person", "Group").unwrap());
    let groups = property_groups(person).expect("Person declares groups");
    assert_eq!(groups[0].category, "identity");
    assert!(groups[0].properties.contains(&"given_name".to_owned()));
}

#[test]
fn slot_conventions_read_from_the_snapshot() {
    let model = publicschema::model().expect("the snapshot reads");
    let sex = &model.slots["sex"];
    assert_eq!(sex.range, Range::Enum("Sex".into()));
    let sex_values: Vec<&str> = model.enums["Sex"]
        .values
        .iter()
        .map(|value| value.text.as_str())
        .collect();
    assert_eq!(sex_values[..3], ["not_known", "male", "female"]);
    assert_eq!(
        model.enums["Sex"].values[1].meaning.as_deref(),
        Some("https://publicschema.org/Sex/male")
    );
    assert_eq!(label(&model.enums["Sex"].values[1], "fr"), Some("Masculin"));

    let person_ref = &model.slots["person"];
    assert_eq!(person_ref.range, Range::Class("Person".into()));
    assert_eq!(
        sensitivity(person_ref).unwrap(),
        Some(Sensitivity::Sensitive)
    );
    let identifiers = &model.slots["identifiers"];
    assert_eq!(identifiers.range, Range::Class("Identifier".into()));
    assert!(identifiers.multivalued);
    let evidence = convergence(identifiers)
        .unwrap()
        .expect("identifiers has evidence");
    assert_eq!((evidence.system_count, evidence.total_systems), (5, 6));
    assert_eq!(
        publicschema::bespoke_type(&model.slots["geometry"]),
        Some("geojson_geometry")
    );

    // Every convention annotation in the snapshot parses.
    for slot in model.slots.values() {
        convergence(slot).unwrap_or_else(|error| panic!("{error}"));
        sensitivity(slot).unwrap_or_else(|error| panic!("{error}"));
    }
    // The credential classes lack some translated labels. Consumers must
    // retain the name fallback.
    let mut unlabelled = Vec::new();
    for class in model.classes.values() {
        convergence(class).unwrap_or_else(|error| panic!("{error}"));
        property_groups(class).unwrap_or_else(|error| panic!("{error}"));
        if LANGUAGES
            .iter()
            .any(|language| label(class, language).is_none())
        {
            unlabelled.push(class.name.as_str());
        }
    }
    assert_eq!(
        unlabelled,
        [
            "Credential",
            "EnrollmentCredential",
            "IdentityCredential",
            "PaymentCredential"
        ]
    );
    assert!(model.slots.values().all(|slot| slot.title.is_some()));
    assert!(model.enums.values().all(|enum_| enum_.title.is_some()));
    let restricted = model
        .slots
        .values()
        .filter(|slot| sensitivity(slot).unwrap() == Some(Sensitivity::Restricted))
        .count();
    assert_eq!(restricted, 3);
}

#[test]
fn public_service_subject_sensitivity_is_declared_by_each_class() {
    let model = publicschema::model().expect("the snapshot reads");
    let subject = &model.slots["subject_uri"];
    assert_eq!(sensitivity(subject).unwrap(), None);
    for concept in ["ServiceApplication", "AdministrativeDecision"] {
        let slots = model.induced_slots(concept).expect("the class resolves");
        assert!(slots.iter().any(|slot| slot.name == subject.name));
        assert_eq!(
            publicschema::sensitivity_in_class(&model, &model.classes[concept], subject)
                .expect("the contextual sensitivity is valid"),
            Some(Sensitivity::Sensitive),
            "{concept}.subject_uri",
        );
    }
}

#[test]
fn inline_value_classes_and_list_properties_are_explicit_in_the_snapshot() {
    let model = publicschema::model().expect("the snapshot reads");
    let inline_classes: Vec<&str> = model
        .classes
        .values()
        .filter(|class| inline_only(class))
        .map(|class| class.name.as_str())
        .collect();
    assert_eq!(inline_classes, ["CodedValue", "QuantityValue"]);

    for (class, required) in [
        ("CodedValue", &["code_value", "code_scheme"][..]),
        (
            "QuantityValue",
            &["quantity_value", "unit_code", "unit_scheme"][..],
        ),
    ] {
        let required_slots: Vec<&str> = model
            .induced_slots(class)
            .expect("the inline value class resolves")
            .into_iter()
            .filter(|slot| slot.required)
            .map(|slot| slot.name.as_str())
            .collect();
        assert_eq!(required_slots, required, "{class} required slots");
    }

    for (owner, property, range) in [
        ("ProfessionalLicense", "profession_code", "CodedValue"),
        (
            "WaterUseAuthorization",
            "authorized_water_quantity",
            "QuantityValue",
        ),
    ] {
        let slot = &model.slots[property];
        assert_eq!(slot.range, Range::Class(range.to_owned()));
        assert!(slot.multivalued, "{owner}.{property} is a list");
        assert!(model
            .induced_slots(owner)
            .expect("the owning class resolves")
            .iter()
            .any(|carried| carried.name == property));
    }
}

#[test]
fn draft_starter_concepts_preserve_typed_holder_semantics() {
    let model = publicschema::model().expect("the snapshot reads");
    assert_eq!(
        publicschema::pin().unwrap().commit,
        "af10377ab57a416b07e93cc8277764895e974689"
    );
    assert_eq!(
        model.classes["Farm"].uri,
        "https://publicschema.org/agri/Farm"
    );
    assert!(!model.is_subclass_of("Farm", "Group").unwrap());
    assert!(model.classes["AgriculturalHolderRole"].is_abstract);
    for (role, field, target) in [
        ("PersonAgriculturalHolderRole", "holder_person", "Person"),
        (
            "OrganizationAgriculturalHolderRole",
            "holder_organization",
            "Organization",
        ),
        ("GroupAgriculturalHolderRole", "holder_group", "Group"),
    ] {
        assert!(model
            .is_subclass_of(role, "AgriculturalHolderRole")
            .unwrap());
        assert_eq!(model.slots[field].range, Range::Class(target.into()));
        let slots = model.induced_slots(role).expect("the role resolves");
        assert!(slots.iter().any(|slot| slot.name == "holder_farm"));
    }
    assert_eq!(
        model.slots["holder_farm"].range,
        Range::Class("Farm".into())
    );
    assert_eq!(
        model.classes["PublicOrganization"].uri,
        "https://publicschema.org/PublicOrganization"
    );
    // FarmerRegistration refines an inherited slot's description through
    // `slot_usage`; the refinement leaves the inherited shape unchanged.
    let registration = model
        .induced_slots("FarmerRegistration")
        .expect("FarmerRegistration resolves");
    let subject = registration
        .iter()
        .find(|slot| slot.name == "registered_subject")
        .expect("the registered subject is inherited");
    assert_eq!(subject.range, Range::Type("uri".into()));
}
