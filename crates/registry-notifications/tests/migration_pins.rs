// SPDX-License-Identifier: Apache-2.0
//! Every Notifications migration file is pinned by its sha256. The migration
//! ledger records versions only, so a database that applied a version never
//! reads its file again: an edit would change fresh installs and leave every
//! existing database behind. A change to the schema is the next version.

use std::path::Path;

use registry_platform_testing::assert_migration_pins;

const PINS: &[(&str, &str)] = &[
    (
        "0100_messaging.sql",
        "0a91c7183781fcf67bc4993cbff5c86caa8b1300345730bbaaa00b15f829a3e5",
    ),
    (
        "0101_dispatch_lease_expiry.sql",
        "2a505e1bac1e306880409ddc67c0fb0a55a5ca65714b41875eda7ac176b9796d",
    ),
    (
        "0102_activation_posture.sql",
        "a18f643199189538139927ea61749ca829ba3868ff37cb054877deee8df1e475",
    ),
    (
        "0103_unerased_payload_index.sql",
        "d6e4c6b5072c0b53cbe630a71d662dd6ca626b19965633983eff70089ce7a81e",
    ),
    (
        "0104_idempotency_key_length.sql",
        "733db02da5d4c0519bedf8b75af3125192567175417b2810a7b4618b35dae803",
    ),
    (
        "0105_message_prevention.sql",
        "381b428f74418fdab3df9bb659eeae897b99dea3607242d34774c8f010e1a501",
    ),
    (
        "0106_recipient_limit.sql",
        "7f81cd161831902e29e230adc566b92a2908a6d25d01be8cbd4f290b16b3621d",
    ),
];

#[test]
fn every_migration_file_is_pinned_by_its_digest() {
    assert_migration_pins(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations"),
        PINS,
    );
}
