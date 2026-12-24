// SPDX-License-Identifier: Apache-2.0

//! Releases ship `registry-manifest` for macOS as one bare file, and installed
//! `rstack` versions look it up under that name. AWS-LC's FIPS module is a
//! separate library on macOS, so the program must not link it.

use std::process::Command;

#[test]
fn the_released_program_does_not_link_the_fips_module() {
    let output = Command::new(env!("CARGO"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["tree", "--locked", "-p", env!("CARGO_PKG_NAME")])
        .args(["-e", "normal", "--prefix", "none", "--format", "{p}"])
        .args(["--target", "aarch64-apple-darwin"])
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
        "registry-manifest links the AWS-LC FIPS module. Find the edge with: \
         cargo tree -p registry-manifest-cli -e normal --target aarch64-apple-darwin \
         -i aws-lc-fips-sys"
    );
}
