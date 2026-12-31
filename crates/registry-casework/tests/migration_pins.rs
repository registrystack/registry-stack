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
    (
        "0210_review_forms.sql",
        "60292cde58dd1c74a2c62610054f8eab900a68e5f8152ef1ce4c973c378dd202",
    ),
    (
        "0211_review_file_slots.sql",
        "3b1e0ba0080b70f18441599d09959017e736db620abf92e85501a8604706cb47",
    ),
    (
        "0212_review_exchanges.sql",
        "8f4bb755fd58427d89b7fc0e2ce45046ab36f3aa3a7c6247886ffb7c2253f8aa",
    ),
    (
        "0213_review_submission_closures.sql",
        "2cad03b2cca37033606ec5d03ee73302ec61fd8b0924280c4b0dc05b64a21705",
    ),
    (
        "0214_review_work_ids.sql",
        "a15a4bf0023f69c6aac249f4186323a356dc61c2f1c2cbcab4f64272f8bfe1a3",
    ),
    (
        "0215_review_groups.sql",
        "107927d3d8e2a096b0897fb045521b1cf94709ddadaebe0137f08d1d025ff6cc",
    ),
    (
        "0216_review_returns.sql",
        "f42b51150bd1abc0ae36ed066cd0dbbd95974cf201e536703756578b87607f2a",
    ),
    (
        "0217_task_hook_events.sql",
        "d8121b7695bd4be09e9fd6fd6e384aad00bf2d525d6c36bd01edce6f7d61d69e",
    ),
    (
        "0218_review_answer_currency.sql",
        "5bffdcac52c70ab3840b6ad777d2319b8024499acb3322c705d886e1fba284e7",
    ),
];

#[test]
fn every_migration_file_is_pinned_by_its_digest() {
    assert_migration_pins(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations"),
        PINS,
    );
}
