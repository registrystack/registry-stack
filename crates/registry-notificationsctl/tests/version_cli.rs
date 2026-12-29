// SPDX-License-Identifier: Apache-2.0

use std::process::Command;

fn version_output(args: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_notificationsctl"))
        .args(args)
        .output()
        .unwrap_or_else(|err| panic!("notificationsctl {} runs: {err}", args.join(" ")));

    assert_eq!(
        output.status.code(),
        Some(0),
        "notificationsctl {} failed with {:?}: stdout={} stderr={}",
        args.join(" "),
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "notificationsctl {} wrote stderr: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("notificationsctl version output is UTF-8")
}

#[test]
fn version_output_is_plain_text_in_human_and_json_formats() {
    let expected = format!(
        "notificationsctl {}\n",
        registry_platform_buildinfo::DISPLAY_VERSION
    );
    let invocations: [&[&str]; 4] = [
        &["--version"],
        &["-V"],
        &["--format", "json", "--version"],
        &["--format=json", "--version"],
    ];
    for args in invocations {
        assert_eq!(version_output(args), expected, "args: {args:?}");
    }
}

#[test]
fn version_output_distinguishes_the_build_identity() {
    let expected = if registry_platform_buildinfo::IS_RELEASE_BUILD {
        env!("CARGO_PKG_VERSION").to_owned()
    } else if registry_platform_buildinfo::IS_NIGHTLY_BUILD {
        registry_platform_buildinfo::DISPLAY_VERSION.to_owned()
    } else {
        format!("{}-dev", env!("CARGO_PKG_VERSION"))
    };

    assert_eq!(
        version_output(&["--version"]),
        format!("notificationsctl {expected}\n")
    );
}
