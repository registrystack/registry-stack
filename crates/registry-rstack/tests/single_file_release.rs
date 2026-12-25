// SPDX-License-Identifier: Apache-2.0

//! Releases ship `rstack` as one plain file. AWS-LC's FIPS module is a separate
//! library on macOS, so the program must use plain AWS-LC and must not link it.
//!
//! The tree is read for this one package, as the release builds it. This test
//! program itself can link the FIPS module when one cargo call builds several
//! packages, because cargo joins their features. It is not the released file.

use std::process::Command;

#[test]
fn the_released_program_does_not_link_the_fips_module() {
    for target in [
        "aarch64-apple-darwin",
        "aarch64-unknown-linux-gnu",
        "x86_64-unknown-linux-gnu",
    ] {
        let output = Command::new(env!("CARGO"))
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args(["tree", "--locked", "-p", env!("CARGO_PKG_NAME")])
            .args(["-e", "normal", "--prefix", "none", "--format", "{p}"])
            .args(["--target", target])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "cargo tree failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let tree = String::from_utf8(output.stdout).unwrap();
        let names: Vec<_> = tree
            .lines()
            .filter_map(|line| line.split_whitespace().next())
            .collect();
        assert!(names.contains(&"aws-lc-sys"), "unexpected tree:\n{tree}");
        assert!(
            !names.contains(&"aws-lc-fips-sys"),
            "rstack links the AWS-LC FIPS module. Find the edge with: \
             cargo tree -p registry-rstack -e normal --target {target} -i aws-lc-fips-sys"
        );
    }
}
