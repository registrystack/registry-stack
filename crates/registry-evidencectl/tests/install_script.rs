// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use tempfile::TempDir;

const TEST_VERSION: &str = "v9.8.7";
const TEST_DEV_VERSION: &str = "v9.8.7-dev.12345.2";
const BINARIES: [&str; 3] = ["evidence", "evidencectl", "evidence-oid4vci"];

#[cfg(unix)]
#[test]
fn unpinned_installer_resolves_the_latest_numbered_release() {
    let fixture = InstallerFixture::new();
    let output = fixture.command_without_version().output().unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("latest numbered Evidence toolset installer"),
        "stderr: {stderr}"
    );
    assert_eq!(
        fs::read_to_string(fixture.fake_curl_log()).unwrap(),
        "https://github.com/registrystack/registry-stack/releases/latest/download/evidencectl-install.sh\n"
    );
}

#[cfg(unix)]
#[test]
fn installer_rejects_noncanonical_release_tags() {
    for tag in [
        "9.8.7",
        "v9.8",
        "latest",
        "v09.8.7",
        "v9.8.7-rc1",
        "v9.8.7-dev.1",
        "v9.8.7-dev.0.1",
        "v9.8.7-dev.1.0",
        "v9.8.7-dev.01.1",
        "v9.8.7-dev.1.01",
    ] {
        let fixture = InstallerFixture::for_release(tag);
        let output = fixture.run();
        assert!(!output.status.success(), "tag {tag} must be refused");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("non-canonical"),
            "tag {tag} stderr: {stderr}"
        );
        assert!(
            !fixture.fake_curl_log().exists(),
            "must fail before download"
        );
    }
}

#[cfg(unix)]
#[test]
fn installer_help_describes_the_toolset_and_verification_contract() {
    let fixture = InstallerFixture::new();
    let mut command = fixture.command_without_version();
    command.arg("--help");
    let output = command.output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    for expected in [
        "evidence runtime",
        "evidencectl adopter",
        "evidence-oid4vci wallet delivery",
        "curl -fsSL https://github.com/registrystack/registry-stack/releases/latest/download/evidencectl-install.sh | bash",
        "SHA256SUMS",
        "EVIDENCECTL_ASSET_DIR",
        "release/VERIFY.md",
    ] {
        assert!(stdout.contains(expected), "help must mention {expected}");
    }
}

#[cfg(unix)]
#[test]
fn versioned_installer_asset_selects_its_own_release_without_an_override() {
    let fixture = InstallerFixture::new();
    let versioned = fixture
        .temp_path()
        .join(format!("evidencectl-{TEST_VERSION}-install.sh"));
    fs::copy(installer_path(), &versioned).unwrap();
    let output = fixture.command_for(&versioned, false).output().unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    fixture.assert_toolset_installed();
}

#[cfg(unix)]
#[test]
fn released_installer_supports_the_conventional_curl_pipe() {
    let fixture = InstallerFixture::new();
    let rendered = fixture.rendered_installer();
    let output = fixture.command_from_stdin(&rendered).output().unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    fixture.assert_toolset_installed();
}

#[cfg(unix)]
#[test]
fn development_installer_supports_the_curl_pipe_and_names_its_limit() {
    let fixture = InstallerFixture::for_release(TEST_DEV_VERSION);
    let rendered = fixture.rendered_installer();
    let output = fixture.command_from_stdin(&rendered).output().unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    fixture.assert_toolset_installed();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Development build"), "stdout: {stdout}");
    assert!(
        stdout.contains("unsupported prerelease"),
        "stdout: {stdout}"
    );
    assert!(stdout.contains("not signed"), "stdout: {stdout}");

    let downloads = fs::read_to_string(fixture.fake_curl_log()).unwrap();
    assert_eq!(downloads.lines().count(), BINARIES.len() + 1);
    assert!(
        downloads
            .lines()
            .all(|url| url.contains(&format!("/releases/download/{TEST_DEV_VERSION}/"))),
        "download URLs: {downloads}"
    );
}

#[cfg(unix)]
#[test]
fn versioned_development_installer_selects_its_own_prerelease() {
    let fixture = InstallerFixture::for_release(TEST_DEV_VERSION);
    let versioned = fixture
        .temp_path()
        .join(format!("evidencectl-{TEST_DEV_VERSION}-install.sh"));
    fs::copy(installer_path(), &versioned).unwrap();
    let output = fixture.command_for(&versioned, false).output().unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    fixture.assert_toolset_installed();
}

#[cfg(unix)]
#[test]
fn released_installer_rejects_a_mismatched_release_override_from_stdin() {
    let fixture = InstallerFixture::new();
    let rendered = fixture.rendered_installer();
    let mut command = fixture.command_from_stdin(&rendered);
    command.env("EVIDENCECTL_VERSION", "v1.2.3");
    let output = command.output().unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Refusing a release override"),
        "stderr: {stderr}"
    );
    assert!(
        !fixture.fake_curl_log().exists(),
        "must fail before download"
    );
}

#[cfg(unix)]
#[test]
fn released_installer_rejects_a_filename_that_names_another_release() {
    let fixture = InstallerFixture::new();
    let rendered = fixture.rendered_installer();
    let mismatched = fixture.temp_path().join("evidencectl-v1.2.3-install.sh");
    fs::rename(rendered, &mismatched).unwrap();
    let output = fixture.command_for(&mismatched, false).output().unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("embedded release does not match its filename"),
        "stderr: {stderr}"
    );
    assert!(
        !fixture.fake_curl_log().exists(),
        "must fail before download"
    );
}

#[cfg(unix)]
#[test]
fn versioned_installer_asset_rejects_a_mismatched_release_override() {
    let fixture = InstallerFixture::new();
    let versioned = fixture
        .temp_path()
        .join(format!("evidencectl-{TEST_VERSION}-install.sh"));
    fs::copy(installer_path(), &versioned).unwrap();
    let mut command = fixture.command_for(&versioned, false);
    command.env("EVIDENCECTL_VERSION", "v1.2.3");
    let output = command.output().unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Refusing a release override"),
        "stderr: {stderr}"
    );
    assert!(
        !fixture.fake_curl_log().exists(),
        "must fail before download"
    );
}

#[cfg(unix)]
#[test]
fn installer_checksum_verifies_and_installs_the_complete_toolset() {
    let fixture = InstallerFixture::new();
    let output = fixture.run();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    fixture.assert_toolset_installed();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("Integrity checks passed"),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains("Authenticity check not performed"),
        "stdout: {stdout}"
    );
}

#[cfg(unix)]
#[test]
fn verified_local_asset_mode_installs_without_network_downloads() {
    let fixture = InstallerFixture::new();
    let mut command = fixture.command();
    command.env("EVIDENCECTL_ASSET_DIR", fixture.release_dir());
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    fixture.assert_toolset_installed();
    assert!(
        !fixture.fake_curl_log().exists(),
        "asset-dir mode must not download"
    );
}

#[cfg(unix)]
#[test]
fn unsupported_platform_fails_before_download_without_a_partial_install() {
    let fixture = InstallerFixture::new();
    let mut command = fixture.command();
    command.env("FAKE_UNAME_S", "SunOS");
    let output = command.output().unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("No prebuilt Evidence toolset asset"),
        "stderr: {stderr}"
    );
    assert!(
        !fixture.fake_curl_log().exists(),
        "must fail before download"
    );
    assert!(!fixture.install_dir().exists(), "nothing may be installed");
}

#[cfg(unix)]
#[test]
fn missing_checksum_entry_refuses_the_whole_install() {
    let fixture = InstallerFixture::new();
    fixture.rewrite_sums_without("evidencectl");
    let output = fixture.run();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("SHA256SUMS has no entry"),
        "stderr: {stderr}"
    );
    fixture.assert_nothing_installed();
}

#[cfg(unix)]
#[test]
fn checksum_failure_preserves_the_existing_toolset() {
    let fixture = InstallerFixture::new();
    fixture.preinstall_previous_toolset();
    fixture.corrupt_release_asset("evidence-oid4vci");
    let output = fixture.run();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Checksum verification failed"),
        "stderr: {stderr}"
    );
    fixture.assert_previous_toolset_intact();
}

#[cfg(unix)]
#[test]
fn installer_switches_all_commands_through_one_toolset_pointer() {
    let fixture = InstallerFixture::new();

    let output = fixture.run();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    fixture.assert_toolset_installed();
    for binary in BINARIES {
        assert_eq!(
            fs::read_link(fixture.install_dir.join(binary)).unwrap(),
            PathBuf::from(format!(".evidence-current/{binary}")),
            "{binary} must be a stable command link through the toolset pointer"
        );
    }
    assert!(
        fs::symlink_metadata(fixture.install_dir.join(".evidence-current"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    fixture.assert_active_toolset_is_traversable();
}

#[cfg(unix)]
#[test]
fn failed_atomic_pointer_switch_preserves_the_previous_toolset() {
    let fixture = InstallerFixture::new();
    fixture.preinstall_previous_toolset();

    // Migrating the legacy direct binaries renames the pointer once before the
    // switch, so on such a fixture the switch is the second rename onto it.
    let output = fixture.run_failing_pointer_switch(2);

    assert!(!output.status.success());
    for binary in BINARIES {
        assert_eq!(
            fs::read_to_string(fixture.install_dir.join(binary)).unwrap(),
            format!("{binary} previous binary\n"),
            "{binary} must still resolve to the file it resolved to before"
        );
    }
    fixture.assert_active_toolset_is_traversable();
}

#[cfg(unix)]
#[test]
fn failed_atomic_pointer_switch_preserves_a_command_the_pointer_does_not_carry() {
    let fixture = InstallerFixture::new();
    fixture.preinstall_pointer_toolset_without_adopter_commands();

    // The pointer is already a symbolic link, so no migration precedes the
    // switch and the switch is the first rename onto it.
    let output = fixture.run_failing_pointer_switch(1);

    assert!(!output.status.success());
    for binary in BINARIES {
        assert_eq!(
            fs::read_to_string(fixture.install_dir.join(binary)).unwrap(),
            format!("{binary} previous binary\n"),
            "{binary} must still resolve to the file it resolved to before"
        );
    }
}

#[cfg(unix)]
#[test]
fn a_command_the_pointer_does_not_carry_is_adopted_after_the_switch() {
    let fixture = InstallerFixture::new();
    fixture.preinstall_pointer_toolset_without_adopter_commands();

    let output = fixture.run();

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    fixture.assert_toolset_installed();
    for binary in ["evidencectl", "evidence-oid4vci"] {
        assert!(
            fixture.install_dir.join(binary).is_symlink(),
            "an adopted command must become a stable command link"
        );
    }
}

#[cfg(unix)]
#[test]
fn a_legacy_flat_toolset_is_adopted_behind_the_pointer() {
    let fixture = InstallerFixture::new();
    fixture.preinstall_previous_toolset();

    let output = fixture.run();

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    // The whole legacy toolset is adopted: every command becomes a stable link
    // through the pointer, and the pointer carries the new toolset.
    fixture.assert_toolset_installed();
    assert!(
        fs::symlink_metadata(fixture.install_dir.join(".evidence-current"))
            .unwrap()
            .file_type()
            .is_symlink(),
        "the migrated pointer must be a symbolic link"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains(TEST_VERSION),
        "completion must name the installed version: {stdout}"
    );
    let install_dir = fixture.install_dir.display().to_string();
    assert!(
        stdout.contains(install_dir.as_str()),
        "completion must name the install directory: {stdout}"
    );
    assert!(
        stdout.contains(".evidence-current"),
        "completion must name the toolset pointer: {stdout}"
    );
}

#[cfg(unix)]
#[test]
fn partial_replacement_rolls_back_the_previous_toolset() {
    let fixture = InstallerFixture::new();
    fixture.preinstall_previous_toolset();
    let output = fixture.run_with_second_mv_failure();
    assert!(!output.status.success());
    fixture.assert_previous_toolset_intact();
}

// macOS ships bash 3.2, so `/usr/bin/env bash` finds a shell without
// associative arrays, `mapfile`, or case conversion on any Mac that has no
// newer bash installed. The installer advertises macOS arm64, and the runners
// that execute this suite carry bash 5, so the portable-construct guard has to
// be a property of the source text rather than of the interpreter under test.
#[cfg(unix)]
#[test]
fn installer_avoids_shell_constructs_stock_macos_bash_cannot_parse() {
    let source = fs::read_to_string(installer_path()).unwrap();
    for (construct, describe) in [
        ("declare -A", "associative arrays"),
        ("local -A", "associative arrays"),
        ("mapfile", "mapfile"),
        ("readarray", "readarray"),
        ("${!", "indirect or key expansion"),
        (",,}", "lowercase expansion"),
        ("^^}", "uppercase expansion"),
    ] {
        assert!(
            !source.contains(construct),
            "install.sh uses {describe} ('{construct}'), which bash 3.2 cannot parse"
        );
    }
}

#[cfg(unix)]
#[test]
fn installer_installs_under_stock_macos_bash() {
    let Some(bash) = stock_macos_bash() else {
        // Linux runners have no bash 3.2 to borrow. The construct guard above
        // is what protects this path there.
        return;
    };
    let fixture = InstallerFixture::new();
    let output = reinterpret(fixture.command(), &bash).output().unwrap();
    assert!(
        output.status.success(),
        "bash 3.2 install failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    fixture.assert_toolset_installed();
}

#[cfg(unix)]
#[test]
fn stock_macos_bash_rollback_restores_the_previous_toolset() {
    let Some(bash) = stock_macos_bash() else {
        return;
    };
    let fixture = InstallerFixture::new();
    fixture.preinstall_previous_toolset();
    let output = reinterpret(fixture.mv_failure_command(), &bash)
        .output()
        .unwrap();
    assert!(!output.status.success());
    fixture.assert_previous_toolset_intact();
}

#[cfg(unix)]
#[test]
fn musl_system_refuses_before_download() {
    let fixture = InstallerFixture::new();
    let mut command = fixture.command();
    command.env("FAKE_LIBC_MUSL", "1");
    let output = command.output().unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("No musl build of the Evidence toolset is published"),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("container images"), "stderr: {stderr}");
    assert!(
        !fixture.fake_curl_log().exists(),
        "must fail before download"
    );
    assert!(!fixture.install_dir().exists(), "nothing may be installed");
}

#[cfg(unix)]
#[test]
fn glibc_below_the_floor_refuses_before_download() {
    let (major, minor) = glibc_floor();
    let fixture = InstallerFixture::new();
    let mut command = fixture.command();
    command.env("FAKE_GLIBC", format!("{major}.{}", minor - 1));
    let output = command.output().unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&format!("This system has GNU libc {major}.{}", minor - 1)),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains(&format!("need {major}.{minor} or newer")),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("Nothing was installed"), "stderr: {stderr}");
    assert!(
        !fixture.fake_curl_log().exists(),
        "must fail before download"
    );
    assert!(!fixture.install_dir().exists(), "nothing may be installed");
}

#[cfg(unix)]
#[test]
fn glibc_at_the_floor_installs_the_complete_toolset() {
    let (major, minor) = glibc_floor();
    let fixture = InstallerFixture::new();
    let start_log = fixture.start_log();
    let mut command = fixture.command();
    command.env("FAKE_GLIBC", format!("{major}.{minor}"));
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read_to_string(&start_log).unwrap(),
        "evidence\nevidencectl\nevidence-oid4vci\n",
        "every staged binary must be started before the toolset is selected"
    );
    fixture.assert_toolset_installed();
}

#[cfg(unix)]
#[test]
fn linux_binary_that_cannot_start_leaves_the_previous_toolset_selected() {
    for failing in BINARIES {
        let fixture = InstallerFixture::new();
        fixture.preinstall_runnable_pointer_toolset();
        fixture.make_release_binary_unstartable(failing);

        let output = fixture.run();

        assert!(
            !output.status.success(),
            "a release whose {failing} cannot start must be refused"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(&format!(
                "The staged {failing} {TEST_VERSION} did not start on this system, \
                 so this release cannot run here."
            )),
            "stderr: {stderr}"
        );
        assert!(
            stderr.contains("need the GNU libc that release was built for"),
            "stderr: {stderr}"
        );
        assert!(
            stderr.contains("The installed toolset is unchanged."),
            "stderr: {stderr}"
        );
        fixture.assert_previous_pointer_toolset_selected();
    }
}

#[cfg(unix)]
#[test]
fn macos_install_does_not_consult_the_linux_libc_preflight() {
    let fixture = InstallerFixture::new();
    let mut command = fixture.command();
    command
        .env("FAKE_UNAME_S", "Darwin")
        .env("FAKE_UNAME_M", "arm64")
        .env("FAKE_LIBC_MUSL", "1");
    let output = command.output().unwrap();
    // The fixture publishes Linux assets only, so a macOS run stops at the
    // download. Reaching that point is the proof the preflight stayed silent.
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("musl"), "stderr: {stderr}");
    assert!(
        stderr.contains("Could not read the published"),
        "stderr: {stderr}"
    );
}

#[cfg(unix)]
#[test]
fn installer_carries_the_shared_glibc_floor() {
    let (major, minor) = glibc_floor();
    let source = fs::read_to_string(installer_path()).unwrap();
    assert!(
        source.contains(&format!("libc_floor=\"{major}.{minor}\"")),
        "install.sh must carry the generated floor from release/glibc-floor.env"
    );
    assert!(
        source.contains("BEGIN generated libc preflight"),
        "install.sh must carry the generated preflight block"
    );
}

#[cfg(unix)]
struct InstallerFixture {
    _temp: TempDir,
    fake_bin: PathBuf,
    release_dir: PathBuf,
    install_dir: PathBuf,
    version: String,
}

#[cfg(unix)]
impl InstallerFixture {
    fn new() -> Self {
        Self::for_release(TEST_VERSION)
    }

    fn for_release(version: &str) -> Self {
        let temp = TempDir::new().unwrap();
        let fake_bin = temp.path().join("fake-bin");
        let release_dir = temp.path().join("release");
        let install_dir = temp.path().join("install");
        fs::create_dir_all(&fake_bin).unwrap();
        fs::create_dir_all(&release_dir).unwrap();
        write_executable(
            &fake_bin.join("curl"),
            r#"#!/usr/bin/env bash
set -euo pipefail
url=""
dest=""
while [[ "$#" -gt 0 ]]; do
  case "$1" in
    -o) dest="$2"; shift 2 ;;
    -*) shift ;;
    *) url="$1"; shift ;;
  esac
done
if [[ -n "${FAKE_CURL_LOG:-}" ]]; then
  printf '%s\n' "$url" >> "$FAKE_CURL_LOG"
fi
cp "${FAKE_RELEASE_DIR}/${url##*/}" "$dest"
"#,
        );
        write_executable(
            &fake_bin.join("uname"),
            r#"#!/usr/bin/env bash
case "${1:-}" in
  -s) printf '%s\n' "${FAKE_UNAME_S:-Linux}" ;;
  -m) printf '%s\n' "${FAKE_UNAME_M:-x86_64}" ;;
  *) exit 1 ;;
esac
"#,
        );
        // The libc preflight reads the running C library through these two
        // commands. Faking both keeps the test identical on a macOS workstation
        // and on a Linux runner, where the real ones answer differently.
        write_executable(
            &fake_bin.join("getconf"),
            r#"#!/usr/bin/env bash
if [[ "${1:-}" == GNU_LIBC_VERSION && "${FAKE_LIBC_MUSL:-0}" -ne 1 ]]; then
  printf 'glibc %s\n' "${FAKE_GLIBC:-2.41}"
  exit 0
fi
exit 1
"#,
        );
        write_executable(
            &fake_bin.join("ldd"),
            r#"#!/usr/bin/env bash
if [[ "${FAKE_LIBC_MUSL:-0}" -eq 1 ]]; then
  printf 'musl libc (x86_64)\n' >&2
  printf 'Version 1.2.5\n' >&2
  exit 1
fi
printf 'ldd (GNU libc) %s\n' "${FAKE_GLIBC:-2.41}"
"#,
        );
        // The fixture presents a Linux host whatever the workstation runs, so
        // the installer's GNU pointer switch asks for mv -T. A macOS
        // workstation spells that same guarantee mv -h, so translate it there
        // and pass it through untouched on a Linux runner. Stock macOS bash
        // 3.2 also runs this shim, so it keeps to constructs bash 3.2 parses.
        write_executable(
            &fake_bin.join("mv"),
            r#"#!/usr/bin/env bash
set -euo pipefail
if [[ "$(/usr/bin/uname -s)" != Darwin ]]; then
  exec /bin/mv "$@"
fi
arguments=()
for argument in "$@"; do
  case "$argument" in
    -Tf | -fT) arguments+=(-f -h) ;;
    -T) arguments+=(-h) ;;
    *) arguments+=("$argument") ;;
  esac
done
exec /bin/mv "${arguments[@]}"
"#,
        );
        let fixture = Self {
            _temp: temp,
            fake_bin,
            release_dir,
            install_dir,
            version: version.to_string(),
        };
        fixture.write_release_assets();
        fixture
    }

    fn write_release_assets(&self) {
        let mut checksums = Vec::new();
        for binary in BINARIES {
            let asset = self.asset_name(binary);
            let path = self.release_dir.join(&asset);
            // Published without the executable bit, so the installed mode is
            // the installer's own doing.
            fs::write(
                &path,
                fixture_binary(binary, &self.version, &self.start_log()),
            )
            .unwrap();
            checksums.push(format!("{}  {}\n", sha256(&path), asset));
        }
        fs::write(self.release_dir.join("SHA256SUMS"), checksums.concat()).unwrap();
    }

    /// Replaces one release asset with a binary that cannot start, the way a
    /// binary built for a newer GNU libc cannot, and rewrites the checksums so
    /// the asset still passes integrity verification.
    fn make_release_binary_unstartable(&self, failing: &str) {
        let mut checksums = Vec::new();
        for binary in BINARIES {
            let asset = self.asset_name(binary);
            let path = self.release_dir.join(&asset);
            if binary == failing {
                fs::write(
                    &path,
                    r#"#!/usr/bin/env bash
printf '%s\n' "$0: /lib/x86_64-linux-gnu/libc.so.6: version 'GLIBC_9.99' not found" >&2
exit 1
"#,
                )
                .unwrap();
            }
            checksums.push(format!("{}  {}\n", sha256(&path), asset));
        }
        fs::write(self.release_dir.join("SHA256SUMS"), checksums.concat()).unwrap();
    }

    fn asset_name(&self, binary: &str) -> String {
        format!("{binary}-{}-linux-amd64", self.version)
    }

    fn rewrite_sums_without(&self, excluded: &str) {
        let mut checksums = Vec::new();
        for binary in BINARIES {
            if binary == excluded {
                continue;
            }
            let asset = self.asset_name(binary);
            let path = self.release_dir.join(&asset);
            checksums.push(format!("{}  {}\n", sha256(&path), asset));
        }
        fs::write(self.release_dir.join("SHA256SUMS"), checksums.concat()).unwrap();
    }

    fn corrupt_release_asset(&self, binary: &str) {
        let path = self.release_dir.join(self.asset_name(binary));
        fs::write(&path, b"tampered bytes\n").unwrap();
    }

    fn preinstall_previous_toolset(&self) {
        fs::create_dir_all(&self.install_dir).unwrap();
        for binary in BINARIES {
            fs::write(
                self.install_dir.join(binary),
                format!("{binary} previous binary\n"),
            )
            .unwrap();
        }
    }

    /// A machine an earlier toolset installed through the pointer, carrying
    /// adopter commands installed outside the pointer. The pointer is already
    /// a symbolic link, so the one-time migration does not run.
    fn preinstall_pointer_toolset_without_adopter_commands(&self) {
        let toolset = self.install_dir.join(".evidence-toolset.earlier");
        fs::create_dir_all(&toolset).unwrap();
        let path = toolset.join("evidence");
        write_executable(&path, "evidence previous binary\n");
        std::os::unix::fs::symlink(
            ".evidence-current/evidence",
            self.install_dir.join("evidence"),
        )
        .unwrap();
        for binary in ["evidencectl", "evidence-oid4vci"] {
            fs::write(
                self.install_dir.join(binary),
                format!("{binary} previous binary\n"),
            )
            .unwrap();
        }
        std::os::unix::fs::symlink(
            ".evidence-toolset.earlier",
            self.install_dir.join(".evidence-current"),
        )
        .unwrap();
    }

    /// A machine an earlier release installed in full through the pointer,
    /// with commands that run.
    fn preinstall_runnable_pointer_toolset(&self) {
        let toolset = self.install_dir.join(".evidence-toolset.earlier");
        fs::create_dir_all(&toolset).unwrap();
        for binary in BINARIES {
            write_executable(
                &toolset.join(binary),
                &format!("#!/usr/bin/env bash\nprintf '%s\\n' '{binary} previous binary'\n"),
            );
            std::os::unix::fs::symlink(
                format!(".evidence-current/{binary}"),
                self.install_dir.join(binary),
            )
            .unwrap();
        }
        std::os::unix::fs::symlink(
            ".evidence-toolset.earlier",
            self.install_dir.join(".evidence-current"),
        )
        .unwrap();
    }

    fn assert_previous_pointer_toolset_selected(&self) {
        assert_eq!(
            fs::read_link(self.install_dir.join(".evidence-current")).unwrap(),
            PathBuf::from(".evidence-toolset.earlier"),
            "the toolset pointer must not move"
        );
        for binary in BINARIES {
            let output = Command::new(self.install_dir.join(binary))
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{binary} stderr: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(
                String::from_utf8(output.stdout).unwrap(),
                format!("{binary} previous binary\n")
            );
        }
        let mut entries: Vec<String> = fs::read_dir(&self.install_dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        entries.sort();
        assert_eq!(
            entries,
            [
                ".evidence-current",
                ".evidence-toolset.earlier",
                "evidence",
                "evidence-oid4vci",
                "evidencectl"
            ],
            "the refused release must leave nothing staged behind"
        );
    }

    fn assert_previous_toolset_intact(&self) {
        for binary in BINARIES {
            let contents = fs::read_to_string(self.install_dir.join(binary)).unwrap();
            assert_eq!(
                contents,
                format!("{binary} previous binary\n"),
                "{binary} must keep its previous contents"
            );
        }
    }

    fn assert_toolset_installed(&self) {
        for binary in BINARIES {
            let path = self.install_dir.join(binary);
            assert_eq!(
                fs::read_link(&path).unwrap(),
                PathBuf::from(format!(".evidence-current/{binary}")),
                "{binary} must be a stable command link through the toolset pointer"
            );
            let output = Command::new(&path).output().unwrap();
            assert!(
                output.status.success(),
                "{binary} stderr: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(
                String::from_utf8(output.stdout).unwrap(),
                format!("{binary} release binary\n")
            );
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o755, "{binary} must be executable");
        }
        assert!(
            fs::symlink_metadata(self.install_dir.join(".evidence-current"))
                .unwrap()
                .file_type()
                .is_symlink(),
            "the toolset pointer must be a symbolic link"
        );
    }

    fn assert_active_toolset_is_traversable(&self) {
        let permissions = fs::metadata(self.install_dir.join(".evidence-current"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(permissions & 0o111, 0o111);
    }

    fn assert_nothing_installed(&self) {
        for binary in BINARIES {
            assert!(
                !self.install_dir.join(binary).exists(),
                "{binary} must not be installed"
            );
        }
    }

    fn run(&self) -> std::process::Output {
        self.command().output().unwrap()
    }

    /// Runs an install whose `nth` rename onto the toolset pointer fails.
    fn run_failing_pointer_switch(&self, nth: u32) -> std::process::Output {
        write_executable(
            &self.fake_bin.join("mv"),
            r#"#!/usr/bin/env bash
set -euo pipefail
destination=""
for argument in "$@"; do
  destination="$argument"
done
if [[ "$destination" == */.evidence-current ]]; then
  count=0
  if [[ -f "$FAKE_MV_COUNT" ]]; then
    read -r count < "$FAKE_MV_COUNT"
  fi
  count=$((count + 1))
  printf '%s\n' "$count" > "$FAKE_MV_COUNT"
  if [[ "$count" -eq "$FAKE_MV_FAIL_AT" ]]; then
    exit 73
  fi
fi
if [[ "$(/usr/bin/uname -s)" != Darwin ]]; then
  exec "$REAL_MV" "$@"
fi
arguments=()
for argument in "$@"; do
  case "$argument" in
    -Tf | -fT) arguments+=(-f -h) ;;
    -T) arguments+=(-h) ;;
    *) arguments+=("$argument") ;;
  esac
done
exec "$REAL_MV" "${arguments[@]}"
"#,
        );
        self.command()
            .env("REAL_MV", "/bin/mv")
            .env("FAKE_MV_COUNT", self._temp.path().join("pointer-mv-count"))
            .env("FAKE_MV_FAIL_AT", nth.to_string())
            .output()
            .unwrap()
    }

    fn run_with_second_mv_failure(&self) -> std::process::Output {
        self.mv_failure_command().output().unwrap()
    }

    fn mv_failure_command(&self) -> Command {
        write_executable(
            &self.fake_bin.join("mv"),
            r#"#!/usr/bin/env bash
set -euo pipefail
count=0
if [[ -f "$FAKE_MV_COUNT_FILE" ]]; then
  read -r count < "$FAKE_MV_COUNT_FILE"
fi
count=$((count + 1))
printf '%s\n' "$count" > "$FAKE_MV_COUNT_FILE"
if [[ "$count" -eq 2 ]]; then
  exit 73
fi
if [[ "$(/usr/bin/uname -s)" != Darwin ]]; then
  exec "$REAL_MV" "$@"
fi
arguments=()
for argument in "$@"; do
  case "$argument" in
    -Tf | -fT) arguments+=(-f -h) ;;
    -T) arguments+=(-h) ;;
    *) arguments+=("$argument") ;;
  esac
done
exec "$REAL_MV" "${arguments[@]}"
"#,
        );
        let mut command = self.command();
        command
            .env("FAKE_MV_COUNT_FILE", self._temp.path().join("mv-count"))
            .env("REAL_MV", "/bin/mv");
        command
    }

    fn fake_curl_log(&self) -> PathBuf {
        self._temp.path().join("curl-log")
    }

    fn temp_path(&self) -> &Path {
        self._temp.path()
    }

    /// Where each release asset this fixture writes records that it was
    /// started. The path is written into the asset, because the installer
    /// starts a staged binary with an empty environment.
    fn start_log(&self) -> PathBuf {
        self._temp.path().join("started")
    }

    fn rendered_installer(&self) -> PathBuf {
        let source = fs::read_to_string(installer_path()).unwrap();
        let marker = "default_version=\"\"";
        assert_eq!(source.matches(marker).count(), 1);
        let rendered = source.replacen(marker, &format!("default_version=\"{}\"", self.version), 1);
        let path = self._temp.path().join("evidencectl-install.sh");
        fs::write(&path, rendered).unwrap();
        path
    }

    fn release_dir(&self) -> &Path {
        &self.release_dir
    }

    fn install_dir(&self) -> &Path {
        &self.install_dir
    }

    fn command(&self) -> Command {
        self.command_for(&installer_path(), true)
    }

    fn command_without_version(&self) -> Command {
        self.command_for(&installer_path(), false)
    }

    fn command_for(&self, installer: &Path, set_version: bool) -> Command {
        let path = format!(
            "{}:{}",
            self.fake_bin.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let mut command = Command::new("bash");
        command
            .arg(installer)
            .env("PATH", path)
            .env("FAKE_RELEASE_DIR", &self.release_dir)
            .env("FAKE_CURL_LOG", self.fake_curl_log())
            .env("EVIDENCECTL_INSTALL_DIR", &self.install_dir);
        if set_version {
            command.env("EVIDENCECTL_VERSION", &self.version);
        }
        command
    }

    fn command_from_stdin(&self, installer: &Path) -> Command {
        let mut command = self.command_for(Path::new("/dev/stdin"), false);
        command.stdin(Stdio::from(fs::File::open(installer).unwrap()));
        command
    }
}

#[cfg(unix)]
fn installer_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("install.sh")
}

/// `/bin/bash` when it is the bash 3.2 macOS ships, which is the interpreter a
/// Mac without Homebrew bash resolves `/usr/bin/env bash` to.
#[cfg(unix)]
fn stock_macos_bash() -> Option<PathBuf> {
    let path = PathBuf::from("/bin/bash");
    let output = Command::new(&path).arg("--version").output().ok()?;
    let banner = String::from_utf8_lossy(&output.stdout);
    banner.contains("version 3.").then_some(path)
}

/// Rebuild a prepared fixture command against a different shell, keeping its
/// arguments and environment.
#[cfg(unix)]
fn reinterpret(source: Command, shell: &Path) -> Command {
    let mut command = Command::new(shell);
    command.args(source.get_args());
    for (key, value) in source.get_envs() {
        match value {
            Some(value) => command.env(key, value),
            None => command.env_remove(key),
        };
    }
    command
}

#[cfg(unix)]
/// Write an executable script through a child process. A concurrent test's
/// fork then never inherits a descriptor that is open for writing on it, which
/// would refuse its start with "Text file busy".
fn write_executable(path: &Path, script: &str) {
    use std::io::Write as _;
    let mut writer = Command::new("sh")
        .args(["-c", "cat > \"$1\" && chmod 755 \"$1\"", "sh"])
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    writer
        .stdin
        .take()
        .unwrap()
        .write_all(script.as_bytes())
        .unwrap();
    assert!(writer.wait().unwrap().success());
}

/// A release asset that starts: it answers `--version` the way a build of
/// `tag` does and otherwise names itself. A development build answers with the
/// bare `-dev` suffix, without the run numbers its tag ends in.
#[cfg(unix)]
fn fixture_binary(binary: &str, tag: &str, start_log: &Path) -> String {
    let version = tag.trim_start_matches('v');
    let version = match version.split_once("-dev.") {
        Some((base, _)) => format!("{base}-dev"),
        None => version.to_owned(),
    };
    let start_log = start_log.display();
    format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
if [[ "${{1:-}}" == --version ]]; then
  printf '%s\n' '{binary}' >> '{start_log}'
  printf '%s\n' '{binary} {version}'
else
  printf '%s\n' '{binary} release binary'
fi
"#
    )
}

#[cfg(unix)]
fn sha256(path: &Path) -> String {
    for (program, args) in [("shasum", vec!["-a", "256"]), ("sha256sum", vec![])] {
        if let Ok(output) = Command::new(program).args(args).arg(path).output() {
            if output.status.success() {
                return String::from_utf8(output.stdout)
                    .unwrap()
                    .split_whitespace()
                    .next()
                    .unwrap()
                    .to_string();
            }
        }
    }
    panic!("test needs shasum or sha256sum");
}

/// The single home of the floor, read rather than repeated, so a change to
/// release/glibc-floor.env has to travel through the generator to reach here.
fn glibc_floor() -> (u32, u32) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../release/glibc-floor.env");
    let text = fs::read_to_string(&path).unwrap();
    let value = text
        .lines()
        .find_map(|line| line.strip_prefix("REGISTRY_GLIBC_FLOOR="))
        .expect("release/glibc-floor.env declares REGISTRY_GLIBC_FLOOR");
    let (major, minor) = value.trim().split_once('.').unwrap();
    (major.parse().unwrap(), minor.parse().unwrap())
}
