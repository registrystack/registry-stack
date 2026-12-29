// SPDX-License-Identifier: Apache-2.0
//! Every Booking migration file is pinned by its sha256. The migration
//! ledger records versions only, so a database that applied a version never
//! reads its file again: an edit would change fresh installs and leave every
//! existing database behind. A change to the schema is the next version.

use std::path::Path;

use registry_platform_testing::assert_migration_pins;

const PINS: &[(&str, &str)] = &[
    (
        "0200_scheduling.sql",
        "0e488c27a47818f21455292f030940bccc6dd82878fd6fe5baeef7dddda84b6f",
    ),
    (
        "0201_activation_posture.sql",
        "70b15bade04de9c5a5cc1d1486a2307c3c8e619c9a1faa0d7dc201316803ac28",
    ),
    (
        "0202_intent_event_product.sql",
        "0e16a7129537e7a174d3015cf787d18296d8151bb33390aa98e555c5454e7d6c",
    ),
];

#[test]
fn every_migration_file_is_pinned_by_its_digest() {
    assert_migration_pins(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations"),
        PINS,
    );
}
