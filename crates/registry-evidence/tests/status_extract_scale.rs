// SPDX-License-Identifier: Apache-2.0

//! The extract reader at scale: a generated 1,000,000-record extract read,
//! checked, mapped and keyed the way a reconciliation run reads it, with no
//! database. It runs in well under a minute in a debug build. To see the
//! elapsed time and the process's peak resident memory it prints, run:
//!
//! ```text
//! cargo test -p registry-evidence --test status_extract_scale -- --nocapture
//! ```

use std::io::{BufWriter, Write as _};
use std::time::Instant;

use registry_evidence::config::{SelectorProfile, SourceChangeMapping};
use registry_evidence::status::{KeyRing, KeyVersion, PseudonymKeyRing, StatusKey};
use registry_evidence::status_reconciliation::{read_extract, ExpectedExtract};
use registry_evidence::status_source_changes::RequirementMapping;
use serde_json::json;
use zeroize::Zeroizing;

const RECORDS: u64 = 1_000_000;
const PUBLISHER: &str = "https://registry.example.org";
const HANDLE: &str = "practice-permit";

fn mapping() -> RequirementMapping {
    let profile: SelectorProfile = serde_json::from_value(json!({
        "maximumAggregateBytes": 256,
        "fields": {
            "person_ref": {"type": "string", "minimumBytes": 1, "maximumBytes": 64},
            "birth_date": {"type": "date"}
        }
    }))
    .expect("selector profile parses");
    let mapping: SourceChangeMapping = serde_json::from_value(json!({
        "publisher": PUBLISHER,
        "mappingVersion": 1,
        "recordType": "permit",
        "fields": {"person_ref": "personRef", "birth_date": "birthDate"},
        "statusField": "state",
        "statusValues": {"active": "valid", "paused": "suspended", "withdrawn": "revoked"}
    }))
    .expect("mapping parses");
    RequirementMapping::new(
        "urn:example:requirement:practice-permit:v1",
        HANDLE,
        "person-reference",
        profile,
        mapping,
    )
}

/// The peak resident set size of this process, in KiB, where the platform
/// reports it.
fn peak_resident_kib() -> Option<u64> {
    std::fs::read_to_string("/proc/self/status")
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))
        .and_then(|value| value.trim().trim_end_matches(" kB").trim().parse().ok())
}

#[test]
fn a_million_record_extract_is_read_checked_and_keyed_in_bounded_memory() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("extract.jsonl");
    {
        let mut file = BufWriter::new(std::fs::File::create(&path).unwrap());
        writeln!(
            file,
            "{}",
            json!({
                "kind": "header",
                "schema": "registry.evidence.status-reconciliation-extract/v1",
                "extractId": "scale-1m",
                "publisher": PUBLISHER,
                "mapping": HANDLE,
                "publishedAt": "2026-12-01T00:00:00Z"
            })
        )
        .unwrap();
        let states = ["active", "paused", "withdrawn", "archived"];
        for index in 0..RECORDS {
            writeln!(
                file,
                "{}",
                json!({
                    "kind": "record",
                    "revision": index + 1,
                    "projection": {
                        "personRef": format!("person-{index:010}"),
                        "birthDate": format!("19{:02}-{:02}-{:02}", index % 100, index % 12 + 1, index % 28 + 1),
                        "state": states[(index % 4) as usize]
                    }
                })
            )
            .unwrap();
        }
        writeln!(
            file,
            "{}",
            json!({"kind": "trailer", "recordCount": RECORDS})
        )
        .unwrap();
        file.flush().unwrap();
    }
    let bytes = std::fs::metadata(&path).unwrap().len();
    let keys = PseudonymKeyRing::new(
        KeyRing::new(
            StatusKey::new(KeyVersion::new(1).unwrap(), Zeroizing::new(vec![0x51; 32])).unwrap(),
            Vec::new(),
        )
        .unwrap(),
    );
    let mapping = mapping();
    let fields = ["personRef", "birthDate", "state"];
    let before = peak_resident_kib();
    let started = Instant::now();
    let mut mapped = 0_u64;
    let mut ignored = 0_u64;
    let summary = read_extract(
        std::fs::File::open(&path).unwrap(),
        ExpectedExtract {
            publisher: PUBLISHER,
            handle: HANDLE,
            fields: &fields,
        },
        |_, projection| {
            match mapping.read(&projection, false) {
                Ok((subject, _)) => {
                    keys.lookup_pseudonyms(&subject).expect("subject keys");
                    mapped += 1;
                }
                Err(_) => ignored += 1,
            }
            Ok(())
        },
    )
    .expect("the extract is complete");
    let elapsed = started.elapsed();
    // The reader holds one line at a time: a 126 MB file must not raise
    // the peak resident memory anywhere near its size.
    if let (Some(before), Some(after)) = (before, peak_resident_kib()) {
        assert!(
            after.saturating_sub(before) < 64 * 1024,
            "peak memory grew by {} KiB",
            after.saturating_sub(before)
        );
    }
    assert_eq!(summary.records, RECORDS);
    assert_eq!(mapped, RECORDS / 4 * 3);
    assert_eq!(ignored, RECORDS / 4);
    println!(
        "read {RECORDS} records ({bytes} bytes) in {:.1}s; peak resident memory {} KiB before, {} KiB after",
        elapsed.as_secs_f64(),
        before.map_or_else(|| "unknown".to_owned(), |kib| kib.to_string()),
        peak_resident_kib().map_or_else(|| "unknown".to_owned(), |kib| kib.to_string()),
    );
}
