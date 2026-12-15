use std::process::Command;

fn version_output(args: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_evidencectl"))
        .args(args)
        .output()
        .unwrap_or_else(|err| panic!("evidencectl {args:?} runs: {err}"));

    assert!(
        output.status.success(),
        "evidencectl {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "evidencectl {args:?} wrote to stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn version_output_uses_user_facing_command_name() {
    for args in [&["--version"][..], &["-V"][..]] {
        assert_eq!(
            version_output(args),
            format!(
                "evidencectl {}\n",
                registry_platform_buildinfo::DISPLAY_VERSION
            )
        );
    }
}

#[test]
fn version_output_stays_plain_text_under_json_format() {
    assert_eq!(
        version_output(&["--format", "json", "--version"]),
        format!(
            "evidencectl {}\n",
            registry_platform_buildinfo::DISPLAY_VERSION
        )
    );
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
        format!("evidencectl {expected}\n")
    );
}
