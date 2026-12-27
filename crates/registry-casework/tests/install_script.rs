// SPDX-License-Identifier: Apache-2.0

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

const TEST_VERSION: &str = "v9.8.7";
const BINARIES: [&str; 2] = ["casework", "caseworkctl"];

// Distinguishes fixture roots built within the same process. The wall clock alone is not
// enough: macOS reports CLOCK_REALTIME at 1 microsecond resolution, so two fixtures built in
// close succession within the same test binary can otherwise land on the same nanosecond
// reading and share a root.
static FIXTURE_COUNTER: AtomicU64 = AtomicU64::new(0);

#[test]
fn installer_switches_both_commands_through_one_toolset_pointer() {
    let fixture = InstallerFixture::new();

    let output = fixture.run(false);
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    fixture.assert_release_toolset_active();
    for binary in BINARIES {
        assert_eq!(
            fs::read_link(fixture.install_dir.join(binary)).unwrap(),
            PathBuf::from(format!(".casework-current/{binary}"))
        );
    }
    assert!(
        fs::symlink_metadata(fixture.install_dir.join(".casework-current"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    fixture.assert_active_toolset_is_traversable();
}

#[test]
fn failed_atomic_pointer_switch_preserves_the_previous_toolset() {
    let fixture = InstallerFixture::new();
    fixture.preinstall_previous_toolset();

    let output = fixture.run(true);
    assert!(!output.status.success());
    for binary in BINARIES {
        assert_eq!(
            fs::read_to_string(fixture.install_dir.join(binary)).unwrap(),
            format!("{binary} previous binary\n")
        );
    }
    fixture.assert_active_toolset_is_traversable();
}

#[test]
fn failed_atomic_pointer_switch_preserves_a_command_the_pointer_does_not_carry() {
    let fixture = InstallerFixture::new();
    fixture.preinstall_pointer_toolset_without_ctl();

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

#[test]
fn failed_atomic_pointer_switch_preserves_bregs_mint_link() {
    let fixture = InstallerFixture::new();
    fixture.preinstall_casework_with_breg_mint();
    let mint_link = fixture.install_dir.join("mint");
    let previous_mint_target = fs::read_link(&mint_link).unwrap();
    assert_eq!(previous_mint_target, PathBuf::from(".breg-current/mint"));
    let previous_casework_target =
        fs::read_link(fixture.install_dir.join(".casework-current")).unwrap();

    // The pointer is already a symbolic link, so the injected failure is the
    // first rename onto it.
    let output = fixture.run_failing_pointer_switch(1);

    assert!(!output.status.success());
    assert_eq!(fs::read_link(&mint_link).unwrap(), previous_mint_target);
    assert_eq!(
        fs::read_to_string(&mint_link).unwrap(),
        "mint other product binary\n"
    );
    assert_eq!(
        fs::read_link(fixture.install_dir.join(".casework-current")).unwrap(),
        previous_casework_target
    );
}

#[test]
fn successful_pointer_switch_preserves_retired_command_owned_by_another_product() {
    let fixture = InstallerFixture::new();
    fixture.preinstall_casework_with_breg_mint();

    let output = fixture.run(false);

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    fixture.assert_release_toolset_active();
    assert_eq!(
        fs::read_link(fixture.install_dir.join("mint")).unwrap(),
        PathBuf::from(".breg-current/mint")
    );
}

#[test]
fn failed_post_switch_adoption_restores_every_changed_command_and_pointer() {
    for signal in [None, Some(("INT", 130)), Some(("TERM", 143))] {
        let fixture = InstallerFixture::new();
        fixture.preinstall_casework_with_breg_mint();
        let casework = fixture.install_dir.join("casework");
        fs::remove_file(&casework).unwrap();
        fs::write(&casework, "casework previous binary\n").unwrap();
        let caseworkctl = fixture.install_dir.join("caseworkctl");
        fs::remove_file(&caseworkctl).unwrap();
        fs::write(&caseworkctl, "caseworkctl local wrapper\n").unwrap();
        fs::set_permissions(&caseworkctl, fs::Permissions::from_mode(0o740)).unwrap();
        let previous_casework_target =
            fs::read_link(fixture.install_dir.join(".casework-current")).unwrap();
        let previous_mint_target = fs::read_link(fixture.install_dir.join("mint")).unwrap();
        let previous_caseworkctl_mode = fs::metadata(&caseworkctl).unwrap().permissions().mode();

        // Both commands require adoption. The injected second adoption moves
        // the staged CLI link into place and then either reports failure or
        // terminates the installer, so both EXIT paths must roll back.
        let output = match signal {
            Some((name, _)) => fixture.run_signalled_command_adoption(2, name),
            None => fixture.run_failing_command_adoption(2),
        };

        let case = signal.map_or("injected failure", |(name, _)| name);
        assert!(
            !output.status.success(),
            "{case} adoption unexpectedly succeeded; stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        if let Some((_, code)) = signal {
            assert_eq!(output.status.code(), Some(code));
        }
        assert_eq!(
            fs::read_link(fixture.install_dir.join(".casework-current")).unwrap(),
            previous_casework_target
        );
        assert_eq!(
            fs::read_to_string(fixture.install_dir.join("casework")).unwrap(),
            "casework previous binary\n"
        );
        assert!(!caseworkctl.is_symlink());
        assert_eq!(
            fs::read(&caseworkctl).unwrap(),
            b"caseworkctl local wrapper\n"
        );
        assert_eq!(
            fs::metadata(&caseworkctl).unwrap().permissions().mode(),
            previous_caseworkctl_mode
        );
        assert_eq!(
            fs::read_link(fixture.install_dir.join("mint")).unwrap(),
            previous_mint_target
        );
        assert_eq!(
            fs::read_to_string(fixture.install_dir.join("mint")).unwrap(),
            "mint other product binary\n"
        );
    }
}

#[test]
fn signal_injecting_mv_exits_from_the_signal_it_sends() {
    for (signal, code) in [("INT", 130), ("TERM", 143)] {
        let fixture = InstallerFixture::new();
        fixture.install_failing_mv();
        let source = fixture.root.join(format!("{signal}-source"));
        let destination = fixture.root.join(format!("{signal}-destination"));
        fs::write(&source, "staged link\n").unwrap();

        // The wrapper handles the parent-directed signal and reports the mv
        // child's eventual status. The injector must itself die from the same
        // signal so bash does not treat a normal child exit as cooperative
        // handling of SIGINT.
        let output = Command::new("bash")
            .arg("-c")
            .arg("trap ':' \"$1\"; \"$2\" \"$3\" \"$4\"; status=$?; exit \"$status\"")
            .arg("signal-injector-parent")
            .arg(signal)
            .arg(fixture.fake_bin.join("mv"))
            .arg(&source)
            .arg(&destination)
            .env("REAL_MV", "/bin/mv")
            .env(
                "FAKE_MV_COMMAND_COUNT",
                fixture.root.join("mv-command-count"),
            )
            .env("FAKE_MV_COMMAND_SIGNAL_AT", "1")
            .env("FAKE_MV_COMMAND_SIGNAL", signal)
            .output()
            .unwrap();

        assert_eq!(
            output.status.code(),
            Some(code),
            "{signal} injector status; stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn a_command_the_pointer_does_not_carry_is_adopted_after_the_switch() {
    let fixture = InstallerFixture::new();
    fixture.preinstall_pointer_toolset_without_ctl();

    let output = fixture.run(false);

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    fixture.assert_release_toolset_active();
    assert!(
        fixture.install_dir.join("caseworkctl").is_symlink(),
        "an adopted command must become a stable command link"
    );
}

#[test]
fn musl_system_refuses_before_installing() {
    let fixture = InstallerFixture::linux();
    let mut command = fixture.command();
    command.env("FAKE_LIBC_MUSL", "1");
    let output = command.output().unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("No musl build of Registry Casework is published"),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("container images"), "stderr: {stderr}");
    assert!(
        !fixture.install_dir.exists(),
        "nothing may reach the install directory"
    );
}

#[test]
fn glibc_below_the_floor_refuses_before_installing() {
    let (major, minor) = glibc_floor();
    let fixture = InstallerFixture::linux();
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
        !fixture.install_dir.exists(),
        "nothing may reach the install directory"
    );
}

#[test]
fn glibc_at_the_floor_installs_both_commands() {
    let (major, minor) = glibc_floor();
    let fixture = InstallerFixture::linux();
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
        "casework\ncaseworkctl\n",
        "every staged binary must be started before the toolset is selected"
    );
    fixture.assert_release_toolset_active();
}

#[test]
fn linux_binary_that_cannot_start_leaves_the_previous_toolset_selected() {
    for failing in BINARIES {
        let fixture = InstallerFixture::linux();
        fixture.preinstall_runnable_pointer_toolset();
        fixture.make_release_binary_unstartable(failing);

        let output = fixture.command().output().unwrap();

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

#[test]
fn macos_assets_follow_the_raw_binary_to_bundled_runtime_release_boundary() {
    for version in ["v0.32.9", "v0.33.0"] {
        let fixture = InstallerFixture::macos(version);
        let output = fixture.run(false);
        assert!(
            output.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        fixture.assert_release_toolset_active();
        for binary in BINARIES {
            let stem = format!("{binary}-{version}-macos-arm64");
            if version == "v0.32.9" {
                assert!(fixture.release_dir.join(&stem).is_file());
                assert!(!fixture.release_dir.join(format!("{stem}.tar.gz")).exists());
            } else {
                assert!(fixture.release_dir.join(format!("{stem}.tar.gz")).is_file());
                let bundle = fixture
                    .install_dir
                    .join(".casework-current")
                    .join(format!("{binary}.bundle"));
                assert!(bundle.join(&stem).is_file());
                assert!(bundle.join("libaws_lc_fips_0_14_2_crypto.dylib").is_file());
                assert!(bundle.join("THIRD_PARTY_NOTICES").is_file());
            }
        }
    }
}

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

struct InstallerFixture {
    root: PathBuf,
    release_dir: PathBuf,
    install_dir: PathBuf,
    fake_bin: PathBuf,
    asset_suffix: String,
    forced_uname: Option<(String, String)>,
    version: &'static str,
    macos_bundle: bool,
}

impl InstallerFixture {
    fn new() -> Self {
        Self::build(None)
    }

    /// A fixture that presents a Linux host whatever the workstation runs, so
    /// the Linux-only libc preflight is exercised on macOS as well.
    fn linux() -> Self {
        Self::build(Some(("Linux".to_owned(), "x86_64".to_owned())))
    }

    fn build(forced_uname: Option<(String, String)>) -> Self {
        Self::build_version(forced_uname, TEST_VERSION)
    }

    fn macos(version: &'static str) -> Self {
        Self::build_version(Some(("Darwin".to_owned(), "arm64".to_owned())), version)
    }

    fn build_version(forced_uname: Option<(String, String)>, version: &'static str) -> Self {
        let unique = FIXTURE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "registry-casework-installer-test-{}-{unique}",
            std::process::id()
        ));
        let release_dir = root.join("release");
        let install_dir = root.join("install");
        let fake_bin = root.join("fake-bin");
        fs::create_dir_all(&release_dir).unwrap();
        fs::create_dir_all(&fake_bin).unwrap();
        // The platform and the libc preflight are read through these three
        // commands. Faking all of them keeps the test identical on a macOS
        // workstation and on a Linux runner, where the real ones differ.
        write_executable(
            &fake_bin.join("uname"),
            r#"#!/usr/bin/env bash
case "${1:-}" in
  -s) printf '%s\n' "${FAKE_UNAME_S:-$(/usr/bin/uname -s)}" ;;
  -m) printf '%s\n' "${FAKE_UNAME_M:-$(/usr/bin/uname -m)}" ;;
  *) exec /usr/bin/uname "$@" ;;
esac
"#,
        );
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
        let asset_suffix = match &forced_uname {
            Some((system, machine)) => match (system.as_str(), machine.as_str()) {
                ("Linux", "x86_64") => "linux-amd64".to_owned(),
                ("Darwin", "arm64") => "macos-arm64".to_owned(),
                _ => panic!("unsupported fixture platform"),
            },
            None => platform_suffix().to_owned(),
        };
        let mut components = version.trim_start_matches('v').split('.');
        let major: u32 = components.next().unwrap().parse().unwrap();
        let minor: u32 = components.next().unwrap().parse().unwrap();
        let macos_bundle = asset_suffix == "macos-arm64" && (major > 0 || minor >= 33);
        if forced_uname.is_some() {
            // A forced Linux run reaches the installer's GNU pointer switch,
            // which asks for mv -T. A macOS workstation spells that same
            // guarantee mv -h, so translate it there. A forced macOS run asks
            // for mv -h, which GNU mv spells -T, so translate it back on a
            // Linux runner. Everything else passes through untouched.
            write_executable(
                &fake_bin.join("mv"),
                r#"#!/usr/bin/env bash
set -euo pipefail
host="$(/usr/bin/uname -s)"
arguments=()
for argument in "$@"; do
  case "$host:$argument" in
    Darwin:-Tf | Darwin:-fT) arguments+=(-f -h) ;;
    Darwin:-T) arguments+=(-h) ;;
    Linux:-fh | Linux:-hf) arguments+=(-T -f) ;;
    Linux:-h) arguments+=(-T) ;;
    *) arguments+=("$argument") ;;
  esac
done
exec /bin/mv "${arguments[@]}"
"#,
            );
        }
        let fixture = Self {
            root,
            release_dir,
            install_dir,
            fake_bin,
            asset_suffix,
            forced_uname,
            version,
            macos_bundle,
        };
        fixture.write_release_assets();
        fixture
    }

    fn write_release_assets(&self) {
        let suffix = &self.asset_suffix;
        let mut sums = String::new();
        for binary in BINARIES {
            let stem = format!("{binary}-{}-{suffix}", self.version);
            let asset = if self.macos_bundle {
                format!("{stem}.tar.gz")
            } else {
                stem.clone()
            };
            let path = self.release_dir.join(&asset);
            if self.macos_bundle {
                let source = self.root.join("bundle-sources").join(binary);
                fs::create_dir_all(&source).unwrap();
                write_fixture_binary(&source.join(&stem), binary, self.version, &self.start_log());
                let library = "libaws_lc_fips_0_14_2_crypto.dylib";
                write_executable(&source.join(library), "synthetic library\n");
                fs::write(source.join("THIRD_PARTY_NOTICES"), "synthetic notices\n").unwrap();
                let output = Command::new("tar")
                    .arg("-czf")
                    .arg(&path)
                    .arg("-C")
                    .arg(&source)
                    .args([stem.as_str(), library, "THIRD_PARTY_NOTICES"])
                    .output()
                    .unwrap();
                assert!(
                    output.status.success(),
                    "tar stderr: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            } else {
                write_fixture_binary(&path, binary, self.version, &self.start_log());
            }
            sums.push_str(&format!("{}  {asset}\n", sha256(&path)));
        }
        fs::write(self.release_dir.join("SHA256SUMS"), sums).unwrap();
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

    /// A machine an earlier toolset installed through the pointer, carrying a
    /// standalone CLI installed outside the pointer. The pointer is
    /// already a symbolic link, so the one-time migration does not run.
    fn preinstall_pointer_toolset_without_ctl(&self) {
        let toolset = self.install_dir.join(".casework-toolset.earlier");
        fs::create_dir_all(&toolset).unwrap();
        let binary = "casework";
        let path = toolset.join(binary);
        fs::write(&path, format!("{binary} previous binary\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink(
            format!(".casework-current/{binary}"),
            self.install_dir.join(binary),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            ".casework-toolset.earlier",
            self.install_dir.join(".casework-current"),
        )
        .unwrap();
        fs::write(
            self.install_dir.join("caseworkctl"),
            "caseworkctl previous binary\n",
        )
        .unwrap();
    }

    /// An existing Casework toolset beside a retired Mint command owned by
    /// another product. Updating Casework must preserve that unrelated command.
    fn preinstall_casework_with_breg_mint(&self) {
        let casework_toolset = self.install_dir.join(".casework-toolset.earlier");
        let breg_toolset = self.install_dir.join(".breg-toolset.earlier");
        fs::create_dir_all(&casework_toolset).unwrap();
        fs::create_dir_all(&breg_toolset).unwrap();
        for binary in BINARIES {
            let path = casework_toolset.join(binary);
            fs::write(&path, format!("{binary} previous binary\n")).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let breg_mint = breg_toolset.join("mint");
        fs::write(&breg_mint, "mint other product binary\n").unwrap();
        fs::set_permissions(&breg_mint, fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink(
            ".casework-toolset.earlier",
            self.install_dir.join(".casework-current"),
        )
        .unwrap();
        for binary in ["casework", "caseworkctl"] {
            std::os::unix::fs::symlink(
                format!(".casework-current/{binary}"),
                self.install_dir.join(binary),
            )
            .unwrap();
        }
        std::os::unix::fs::symlink(
            ".breg-toolset.earlier",
            self.install_dir.join(".breg-current"),
        )
        .unwrap();
        std::os::unix::fs::symlink(".breg-current/mint", self.install_dir.join("mint")).unwrap();
    }

    /// A machine an earlier release installed in full through the pointer,
    /// with commands that run.
    fn preinstall_runnable_pointer_toolset(&self) {
        let toolset = self.install_dir.join(".casework-toolset.earlier");
        fs::create_dir_all(&toolset).unwrap();
        for binary in BINARIES {
            write_executable(
                &toolset.join(binary),
                &format!("#!/usr/bin/env bash\nprintf '%s\\n' '{binary} previous binary'\n"),
            );
            std::os::unix::fs::symlink(
                format!(".casework-current/{binary}"),
                self.install_dir.join(binary),
            )
            .unwrap();
        }
        std::os::unix::fs::symlink(
            ".casework-toolset.earlier",
            self.install_dir.join(".casework-current"),
        )
        .unwrap();
    }

    /// Replaces one Linux release asset with a binary that cannot start, the
    /// way a binary built for a newer GNU libc cannot, and rewrites the
    /// checksums so the asset still passes integrity verification.
    fn make_release_binary_unstartable(&self, failing: &str) {
        let suffix = &self.asset_suffix;
        let mut sums = String::new();
        for binary in BINARIES {
            let asset = format!("{binary}-{TEST_VERSION}-{suffix}");
            let path = self.release_dir.join(&asset);
            if binary == failing {
                write_executable(
                    &path,
                    r#"#!/usr/bin/env bash
printf '%s\n' "$0: /lib/x86_64-linux-gnu/libc.so.6: version 'GLIBC_9.99' not found" >&2
exit 1
"#,
                );
            }
            sums.push_str(&format!("{}  {asset}\n", sha256(&path)));
        }
        fs::write(self.release_dir.join("SHA256SUMS"), sums).unwrap();
    }

    fn command(&self) -> Command {
        let path = format!(
            "{}:{}",
            self.fake_bin.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let mut command = Command::new("bash");
        command
            .arg(installer_path())
            .env("PATH", path)
            .env("CASEWORK_VERSION", self.version)
            .env("CASEWORK_ASSET_DIR", &self.release_dir)
            .env("CASEWORK_INSTALL_DIR", &self.install_dir);
        if let Some((system, machine)) = &self.forced_uname {
            command
                .env("FAKE_UNAME_S", system)
                .env("FAKE_UNAME_M", machine);
        }
        command
    }

    fn run(&self, fail_final_pointer_switch: bool) -> Output {
        if fail_final_pointer_switch {
            // Migrating direct binaries renames the pointer once before the
            // switch, so on such a fixture the switch is the second rename.
            return self.run_failing_pointer_switch(2);
        }
        self.command().output().unwrap()
    }

    /// Runs an install whose `nth` rename onto the toolset pointer fails.
    fn run_failing_pointer_switch(&self, nth: u32) -> Output {
        self.install_failing_mv();
        self.command()
            .env("REAL_MV", "/bin/mv")
            .env("FAKE_MV_COUNT", self.root.join("mv-count"))
            .env("FAKE_MV_FAIL_AT", nth.to_string())
            .output()
            .unwrap()
    }

    /// Runs an install whose `nth` post-pointer command adoption moves the new
    /// link into place and then reports failure.
    fn run_failing_command_adoption(&self, nth: u32) -> Output {
        self.install_failing_mv();
        self.command()
            .env("REAL_MV", "/bin/mv")
            .env("FAKE_MV_COMMAND_COUNT", self.root.join("mv-command-count"))
            .env("FAKE_MV_COMMAND_FAIL_AT", nth.to_string())
            .output()
            .unwrap()
    }

    /// Runs an install terminated immediately after the `nth` post-pointer
    /// command adoption has moved the new link into place.
    fn run_signalled_command_adoption(&self, nth: u32, signal: &str) -> Output {
        self.install_failing_mv();
        self.command()
            .env("REAL_MV", "/bin/mv")
            .env("FAKE_MV_COMMAND_COUNT", self.root.join("mv-command-count"))
            .env("FAKE_MV_COMMAND_SIGNAL_AT", nth.to_string())
            .env("FAKE_MV_COMMAND_SIGNAL", signal)
            .output()
            .unwrap()
    }

    fn install_failing_mv(&self) {
        write_executable(
            &self.fake_bin.join("mv"),
            r#"#!/usr/bin/env bash
set -euo pipefail
destination="${@: -1}"
if [[ "$destination" == */.casework-current && -n "${FAKE_MV_FAIL_AT:-}" ]]; then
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
if [[ "$destination" != */.casework-current &&
      ( -n "${FAKE_MV_COMMAND_FAIL_AT:-}" || -n "${FAKE_MV_COMMAND_SIGNAL_AT:-}" ) ]]; then
  count=0
  if [[ -f "$FAKE_MV_COMMAND_COUNT" ]]; then
    read -r count < "$FAKE_MV_COMMAND_COUNT"
  fi
  count=$((count + 1))
  printf '%s\n' "$count" > "$FAKE_MV_COMMAND_COUNT"
  if [[ "$count" -eq "${FAKE_MV_COMMAND_FAIL_AT:-0}" ]]; then
    "$REAL_MV" "$@"
    exit 73
  fi
  if [[ "$count" -eq "${FAKE_MV_COMMAND_SIGNAL_AT:-0}" ]]; then
    "$REAL_MV" "$@"
    kill -s "$FAKE_MV_COMMAND_SIGNAL" "$PPID"
    kill -s "$FAKE_MV_COMMAND_SIGNAL" "$$"
  fi
fi
exec "$REAL_MV" "$@"
"#,
        );
    }

    /// Where each release asset this fixture writes records that it was
    /// started. The path is written into the asset, because the installer
    /// starts a staged binary with an empty environment.
    fn start_log(&self) -> PathBuf {
        self.root.join("started")
    }

    fn assert_release_toolset_active(&self) {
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
                format!("{binary} release binary\n")
            );
        }
    }

    fn assert_previous_pointer_toolset_selected(&self) {
        assert_eq!(
            fs::read_link(self.install_dir.join(".casework-current")).unwrap(),
            PathBuf::from(".casework-toolset.earlier"),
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
                ".casework-current",
                ".casework-toolset.earlier",
                "casework",
                "caseworkctl"
            ],
            "the refused release must leave nothing staged behind"
        );
    }

    fn assert_active_toolset_is_traversable(&self) {
        let permissions = fs::metadata(self.install_dir.join(".casework-current"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(permissions & 0o111, 0o111);
    }
}

impl Drop for InstallerFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn installer_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("install.sh")
}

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

/// A release asset that starts: it answers `--version` the way the published
/// binary does and otherwise names itself.
fn write_fixture_binary(path: &Path, binary: &str, version: &str, start_log: &Path) {
    write_executable(
        path,
        &format!(
            r#"#!/usr/bin/env bash
set -euo pipefail
if [[ "${{1:-}}" == --version ]]; then
  printf '%s\n' '{binary}' >> '{start_log}'
  printf '%s\n' '{binary} {version}'
else
  printf '%s\n' '{binary} release binary'
fi
"#,
            version = version.trim_start_matches('v'),
            start_log = start_log.display()
        ),
    );
}

fn platform_suffix() -> &'static str {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => "linux-amd64",
        ("linux", "aarch64") => "linux-arm64",
        ("macos", "aarch64") => "macos-arm64",
        platform => panic!("installer test runs on a supported platform, got {platform:?}"),
    }
}

fn sha256(path: &Path) -> String {
    for (program, args) in [("shasum", &["-a", "256"][..]), ("sha256sum", &[][..])] {
        if let Ok(output) = Command::new(program).args(args).arg(path).output() {
            if output.status.success() {
                return String::from_utf8(output.stdout)
                    .unwrap()
                    .split_whitespace()
                    .next()
                    .unwrap()
                    .to_owned();
            }
        }
    }
    panic!("installer test needs shasum or sha256sum");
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
