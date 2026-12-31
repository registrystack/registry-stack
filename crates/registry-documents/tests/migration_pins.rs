// SPDX-License-Identifier: Apache-2.0
//! Every Document Store migration file is pinned by its sha256. The migration
//! ledger records versions only, so a database that applied a version never
//! reads its file again: an edit would change fresh installs and leave every
//! existing database behind. A change to the schema is the next version.

use std::path::Path;

use registry_platform_testing::assert_migration_pins;

const PINS: &[(&str, &str)] = &[
    (
        "0100_documents.sql",
        "d21dae145068a46052af7ec69076ad2bdf883a0e550325db66c811380fe91575",
    ),
    (
        "0101_activation_posture.sql",
        "b984c63d7402d024752955aed60dd3b9b5dd821a0210ca64a0e1bbc1a6ec1df9",
    ),
    (
        "0102_document_party.sql",
        "42d1782ea10447cf7c1e07e36c50b70ab0ae7998d8245088fc65ff5eeecde59d",
    ),
    (
        "0103_performance_indexes.sql",
        "6151c44726b40815a340444595bb0eb18c76db9d031ad873829daca5a3641c95",
    ),
    (
        "0104_verification_job_part.sql",
        "6b68de955dbf063936e5e959c8ac5161ddb08bb08c59bce0f4abe20ea91a0fb8",
    ),
    (
        "0105_grant_sign_in_issuer.sql",
        "10708e989cf34d8253a66c43b75e83bd53c6e678a640b390a75f5fa120c9e4c9",
    ),
    (
        "0106_custody_sign_in_issuer.sql",
        "2e6f62298437c8eebc493ae8bdaeb5e12baa4cb9c61a9dc8e451065f72808e07",
    ),
    (
        "0107_closed_keys.sql",
        "2c373021c7ed7244b8d572505d85d5a1942cdfe8409745bcfac5e232c255b640",
    ),
];

#[test]
fn every_migration_file_is_pinned_by_its_digest() {
    assert_migration_pins(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations"),
        PINS,
    );
}
