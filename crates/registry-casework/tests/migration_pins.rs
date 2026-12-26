// SPDX-License-Identifier: Apache-2.0
//! Every Casework migration file is pinned by its sha256. The migration
//! ledger records versions only, so a database that applied a version never
//! reads its file again: an edit would change fresh installs and leave every
//! existing database behind. A change to the schema is the next version.

use std::path::Path;

use registry_platform_testing::assert_migration_pins;

const PINS: &[(&str, &str)] = &[
    (
        "0200_reviews.sql",
        "72a4b39c7f2cc64e28c1241b76c7277ee4b2581832ca8a2168d84f46b94d6b98",
    ),
    (
        "0201_activation_posture.sql",
        "3eacf388a3ebcc488315291f17c466bcc877932fd2a3c83c2333b36d2d02f85f",
    ),
    (
        "0202_review_asks.sql",
        "873aee1a92d83d68cab6deea87b15543db608bf4adc40d85f3bee1fc2318ac35",
    ),
    (
        "0203_review_request_title.sql",
        "72978c1122b746c069b7a0ff5324ad9a2547501a94ffda3f48adb33630054102",
    ),
    (
        "0204_performance_indexes.sql",
        "c9c117249a9ff62671aeeff91920d46409b6ece24675b1b03b3a2fb397e796c9",
    ),
    (
        "0205_review_carried_approvals.sql",
        "eb8b25234a430b67d80a5780969e6817168c0a2e364ef7788f21dc77c79d4aef",
    ),
    (
        "0206_review_waiting_since.sql",
        "8953b0dc119245a9d1870b435a16eef8885e6bf88060f20cc9f28aa0e0c07b8f",
    ),
    (
        "0207_review_files.sql",
        "270280c7a8469eeaf09e775b3ec7e386ec422521036f1aff8d4ba7dae143315a",
    ),
    (
        "0208_review_work.sql",
        "8927a45e7f7b4118660b3fe3c3ff630a61ca52aab7c5768ea203421ac09f399b",
    ),
    (
        "0209_review_expiry.sql",
        "6c5aa6d4fe5d6376fe6b77f53213eb1bcdc4c308cf4dfc112b88900fe883e5b5",
    ),
];

#[test]
fn every_migration_file_is_pinned_by_its_digest() {
    assert_migration_pins(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations"),
        PINS,
    );
}
