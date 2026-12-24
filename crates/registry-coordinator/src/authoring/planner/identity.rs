// SPDX-License-Identifier: Apache-2.0
//! Which record a start or a record read is about. An owner's question needs
//! it, because the office answers about one exact version of one record.
use super::{
    record_read::{RecordRead, RECORD_ID, REVISION},
    CoordinatorService, Start,
};
use crate::{authoring::FieldName, CoordinatorError, Result};
use registry_platform_yaml::LocalId;
use registry_review_protocol::{ContentDigest, SubjectBinding};
use serde::Deserialize;
use serde_json::Value;

/// The record that the supplied information is about, for questions that an
/// owner writes. Each field is a required text field of the produced type.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(super) struct RecordSubject {
    /// Source of the record, as registered with the review service.
    pub source: LocalId,
    /// Type of the record in that source.
    #[serde(rename = "type")]
    pub kind: LocalId,
    /// Field with the identifier of the record. A record read has its own.
    #[serde(default)]
    pub id_field: Option<FieldName>,
    /// Field with the version of the record. A record read has its own.
    #[serde(default)]
    pub version_field: Option<FieldName>,
    /// Field that staff know the work by. Without it, the identifier.
    #[serde(default)]
    pub reference_field: Option<FieldName>,
}

/// The fields of one produced type that name a record and its version.
#[derive(Clone, Copy)]
pub(super) struct Record<'a> {
    pub source: &'a LocalId,
    pub kind: &'a LocalId,
    pub id: &'a str,
    pub version: &'a str,
    pub reference: &'a str,
}

impl Record<'_> {
    /// Whether both are records of one type in one source.
    pub(super) fn is_like(&self, other: &Record) -> bool {
        self.source == other.source && self.kind == other.kind
    }
}

impl RecordSubject {
    fn record<'a>(&'a self, id: &'a str, version: &'a str) -> Record<'a> {
        Record {
            source: &self.source,
            kind: &self.kind,
            id,
            version,
            reference: self.reference_field.as_ref().map_or(id, |field| &field.0),
        }
    }

    fn check(&self, role: &Value, at: &str) -> Result<()> {
        let refused = |member: &str, message: String, action: &str| {
            CoordinatorError::new("pack.contract", message)
                .at("service.yaml", format!("{at}/{member}"))
                .suggest(action)
        };
        for (member, field) in [
            ("idField", &self.id_field),
            ("versionField", &self.version_field),
            ("referenceField", &self.reference_field),
        ] {
            let Some(field) = field else { continue };
            let required = role["required"]
                .as_array()
                .is_some_and(|names| names.iter().any(|name| name == &field.0));
            if !required || role["properties"][&field.0]["type"] != "string" {
                return Err(refused(
                    member,
                    format!("The type has no required text field {}.", field.0),
                    "Name a required text field of the type that this supplies.",
                ));
            }
        }
        SubjectBinding {
            source: self.source.to_string(),
            subject_type: self.kind.to_string(),
            id: "id".into(),
            version: "version".into(),
            digest: ContentDigest::for_bytes(b"contract check"),
        }
        .check()
        .map_err(|_| {
            refused(
                "source",
                "The source or the type of the record is too long.".into(),
                "Shorten the source or the type.",
            )
        })
    }
}

impl Start {
    /// The record this start is about, once `check_identity` has passed.
    pub(super) fn identity(&self) -> Option<Record<'_>> {
        let subject = self.subject.as_ref()?;
        Some(subject.record(
            &subject.id_field.as_ref()?.0,
            &subject.version_field.as_ref()?.0,
        ))
    }
}

impl RecordRead {
    /// The record this read is about. Every read supplies its identifier and
    /// its revision, so the service only adds what the office calls them.
    pub(super) fn identity(&self) -> Option<Record<'_>> {
        let subject = self.subject.as_ref()?;
        Some(subject.record(self.field(RECORD_ID)?, self.field(REVISION)?))
    }
}

impl CoordinatorService {
    pub(super) fn check_start_identity(&self, start: &Start) -> Result<()> {
        let Some(subject) = &start.subject else {
            return Ok(());
        };
        for (member, field) in [
            ("idField", &subject.id_field),
            ("versionField", &subject.version_field),
        ] {
            if field.is_none() {
                return Err(CoordinatorError::new(
                    "pack.contract",
                    format!("The subject of a start needs {member}."),
                )
                .at("service.yaml", format!("/subject/{member}"))
                .suggest("Name the field of the event that holds it. Only a record read has its own identifier and version."));
            }
        }
        subject.check(self.role(&start.produces)?, "/subject")
    }

    /// A read proves one revision of one record. Another field could name a
    /// different one, so the service cannot replace either of the two.
    pub(super) fn check_read_identity(&self, read: &RecordRead) -> Result<()> {
        let Some(subject) = &read.subject else {
            return Ok(());
        };
        for (member, field, own) in [
            ("idField", &subject.id_field, RECORD_ID),
            ("versionField", &subject.version_field, REVISION),
        ] {
            if field
                .as_ref()
                .is_some_and(|field| read.path(&field.0) != own)
            {
                return Err(CoordinatorError::new(
                    "pack.contract",
                    "The office must be asked about the record and the revision that were read.",
                )
                .at("service.yaml", format!("/record/subject/{member}"))
                .suggest(format!("Leave out {member}, or name the fact at {own}.")));
            }
        }
        subject.check(self.role(&read.produces)?, "/record/subject")
    }
}
