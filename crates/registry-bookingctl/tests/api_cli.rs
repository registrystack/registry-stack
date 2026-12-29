use std::process::Command;

#[test]
fn api_and_saved_connections_are_available_without_a_runtime_config() {
    for arguments in [["api", "--help"], ["connection", "--help"]] {
        let output = Command::new(env!("CARGO_BIN_EXE_bookingctl"))
            .args(arguments)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let help = String::from_utf8(output.stdout).unwrap();
        assert!(help.contains(if arguments[0] == "api" {
            "--connection"
        } else {
            "add"
        }));
    }
}

#[test]
fn raw_api_refuses_report_format_before_network_access() {
    let output = Command::new(env!("CARGO_BIN_EXE_bookingctl"))
        .args(["api", "/v1/offerings", "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("--format does not apply"));
}

#[test]
fn retired_policy_filename_never_selects_or_overwrites_an_authored_project() {
    let root = tempfile::tempdir().unwrap();
    let project = root.path().join("counter");
    let ctl = env!("CARGO_BIN_EXE_bookingctl");
    let output = Command::new(ctl)
        .arg("init")
        .arg(&project)
        .args(["--template", "standalone-exact-time"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let current = project.join("booking.yaml");
    let previous = project.join("scheduling.yaml");
    let policy = std::fs::read(&current).unwrap();
    std::fs::rename(&current, &previous).unwrap();
    for mixed in [false, true] {
        if mixed {
            std::fs::write(&current, &policy).unwrap();
        }
        for command in ["check", "package"] {
            let mut action = Command::new(ctl);
            action.arg(command).arg(&project).args(["--format", "json"]);
            let package = root.path().join("package");
            if command == "package" {
                action.arg("--output").arg(&package);
            }
            let refusal = action.output().unwrap();
            assert!(!refusal.status.success());
            let report = String::from_utf8(refusal.stdout).unwrap();
            for expected in [
                "booking.project.retired-file",
                "booking.yaml",
                "BookingProject",
                "project.id",
            ] {
                assert!(report.contains(expected), "{report}");
            }
            assert!(!package.exists());
            assert_eq!(std::fs::read(&previous).unwrap(), policy);
            assert_eq!(current.exists(), mixed);
            if mixed {
                assert_eq!(std::fs::read(&current).unwrap(), policy);
            }
        }
    }
}
