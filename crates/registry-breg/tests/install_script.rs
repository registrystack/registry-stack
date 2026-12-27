// SPDX-License-Identifier: Apache-2.0

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

const TEST_VERSION: &str = "v9.8.7";
const BINARIES: [&str; 2] = ["breg", "bregctl"];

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
            PathBuf::from(format!(".breg-current/{binary}"))
        );
    }
    assert!(
        fs::symlink_metadata(fixture.install_dir.join(".breg-current"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    fixture.assert_active_toolset_is_traversable();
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
        stdout.contains(".breg-current"),
        "completion must name the toolset pointer: {stdout}"
    );
}

#[test]
fn failed_atomic_pointer_switch_preserves_the_previous_toolset() {
    let fixture = InstallerFixture::new();
    fixture.preinstall_previous_toolset();

    let output = fixture.run(true);
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("injected pointer switch failure"),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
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
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("injected pointer switch failure"),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    for binary in BINARIES {
        assert_eq!(
            fs::read_to_string(fixture.install_dir.join(binary)).unwrap(),
            format!("{binary} previous binary\n"),
            "{binary} must still resolve to the file it resolved to before"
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
        fixture.install_dir.join("bregctl").is_symlink(),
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
        stderr.contains("No musl build of the Base Registry Engine is published"),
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
        "breg\nbregctl\n",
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
fn current_macos_bundle_installs_both_commands() {
    let fixture = InstallerFixture::macos();

    let output = fixture.run(false);
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    fixture.assert_release_toolset_active();
    fixture.assert_macos_bundle_members_installed();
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
    macos_bundle: bool,
    forced_uname: Option<(String, String)>,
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

    /// A fixture for the current macOS archive format, including on Linux CI.
    fn macos() -> Self {
        Self::build(Some(("Darwin".to_owned(), "arm64".to_owned())))
    }

    fn build(forced_uname: Option<(String, String)>) -> Self {
        let unique = FIXTURE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "registry-breg-installer-test-{}-{unique}",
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
            Some((system, machine)) => platform_suffix_for(system, machine).to_owned(),
            None => platform_suffix().to_owned(),
        };
        let macos_bundle = asset_suffix == "macos-arm64";
        if forced_uname.is_some() {
            // Translate the installer's platform-specific atomic replacement
            // flag when the forced platform differs from the workstation.
            write_executable(
                &fake_bin.join("mv"),
                r#"#!/usr/bin/env bash
set -euo pipefail
real_system="$(/usr/bin/uname -s)"
forced_system="${FAKE_UNAME_S:-$real_system}"
if [[ "$real_system" == Darwin && "$forced_system" == Linux && "${1:-}" == -Tf ]]; then
  shift
  set -- -f -h "$@"
elif [[ "$real_system" == Linux && "$forced_system" == Darwin && "${1:-}" == -fh ]]; then
  shift
  set -- -Tf "$@"
fi
exec /bin/mv "$@"
"#,
            );
        }
        let fixture = Self {
            root,
            release_dir,
            install_dir,
            fake_bin,
            asset_suffix,
            macos_bundle,
            forced_uname,
        };
        fixture.write_release_assets();
        fixture
    }

    fn write_release_assets(&self) {
        let suffix = &self.asset_suffix;
        let mut sums = String::new();
        for binary in BINARIES {
            let stem = format!("{binary}-{TEST_VERSION}-{suffix}");
            let asset = if self.macos_bundle {
                format!("{stem}.tar.gz")
            } else {
                stem.clone()
            };
            let path = self.release_dir.join(&asset);
            if self.macos_bundle {
                self.write_macos_bundle(binary, &stem, &path);
            } else {
                write_fixture_binary(&path, binary, &self.start_log());
            }
            sums.push_str(&format!("{}  {asset}\n", sha256(&path)));
        }
        fs::write(self.release_dir.join("SHA256SUMS"), sums).unwrap();
    }

    fn write_macos_bundle(&self, binary: &str, stem: &str, archive: &Path) {
        let source_dir = self.root.join("bundle-sources").join(binary);
        fs::create_dir_all(&source_dir).unwrap();
        write_fixture_binary(&source_dir.join(stem), binary, &self.start_log());
        let library = "libaws_lc_fips_0_14_2_crypto.dylib";
        write_executable(
            &source_dir.join(library),
            &format!("{binary} fixture library\n"),
        );
        fs::write(source_dir.join("THIRD_PARTY_NOTICES"), "fixture notices\n").unwrap();

        let output = Command::new("tar")
            .env_remove("REGISTRY_STACK_POSTURE")
            .args(["-czf"])
            .arg(archive)
            .arg("-C")
            .arg(&source_dir)
            .args([stem, library, "THIRD_PARTY_NOTICES"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "tar stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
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
        let toolset = self.install_dir.join(".breg-toolset.earlier");
        fs::create_dir_all(&toolset).unwrap();
        let path = toolset.join("breg");
        write_executable(&path, "breg previous binary\n");
        std::os::unix::fs::symlink(".breg-current/breg", self.install_dir.join("breg")).unwrap();
        std::os::unix::fs::symlink(
            ".breg-toolset.earlier",
            self.install_dir.join(".breg-current"),
        )
        .unwrap();
        fs::write(
            self.install_dir.join("bregctl"),
            "bregctl previous binary\n",
        )
        .unwrap();
    }

    /// A machine an earlier release installed in full through the pointer,
    /// with commands that run.
    fn preinstall_runnable_pointer_toolset(&self) {
        let toolset = self.install_dir.join(".breg-toolset.earlier");
        fs::create_dir_all(&toolset).unwrap();
        for binary in BINARIES {
            write_executable(
                &toolset.join(binary),
                &format!("#!/usr/bin/env bash\nprintf '%s\\n' '{binary} previous binary'\n"),
            );
            std::os::unix::fs::symlink(
                format!(".breg-current/{binary}"),
                self.install_dir.join(binary),
            )
            .unwrap();
        }
        std::os::unix::fs::symlink(
            ".breg-toolset.earlier",
            self.install_dir.join(".breg-current"),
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
        command.env_remove("REGISTRY_STACK_POSTURE");
        command
            .arg(installer_path())
            .env("PATH", path)
            .env("BREG_VERSION", TEST_VERSION)
            .env("BREG_ASSET_DIR", &self.release_dir)
            .env("BREG_INSTALL_DIR", &self.install_dir);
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

    fn install_failing_mv(&self) {
        write_executable(
            &self.fake_bin.join("mv"),
            r#"#!/usr/bin/env bash
set -euo pipefail
destination="${@: -1}"
if [[ "$destination" == */.breg-current ]]; then
  count=0
  if [[ -f "$FAKE_MV_COUNT" ]]; then
    read -r count < "$FAKE_MV_COUNT"
  fi
  count=$((count + 1))
  printf '%s\n' "$count" > "$FAKE_MV_COUNT"
  if [[ "$count" -eq "$FAKE_MV_FAIL_AT" ]]; then
    printf 'injected pointer switch failure\n' >&2
    exit 73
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
                .env_remove("REGISTRY_STACK_POSTURE")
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
            fs::read_link(self.install_dir.join(".breg-current")).unwrap(),
            PathBuf::from(".breg-toolset.earlier"),
            "the toolset pointer must not move"
        );
        for binary in BINARIES {
            let output = Command::new(self.install_dir.join(binary))
                .env_remove("REGISTRY_STACK_POSTURE")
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
            [".breg-current", ".breg-toolset.earlier", "breg", "bregctl"],
            "the refused release must leave nothing staged behind"
        );
    }

    fn assert_macos_bundle_members_installed(&self) {
        let library = "libaws_lc_fips_0_14_2_crypto.dylib";
        for binary in BINARIES {
            let executable = fs::canonicalize(self.install_dir.join(binary)).unwrap();
            let bundle_dir = executable.parent().unwrap();
            assert_eq!(
                fs::read_to_string(bundle_dir.join(library)).unwrap(),
                format!("{binary} fixture library\n")
            );
            assert_eq!(
                fs::read_to_string(bundle_dir.join("THIRD_PARTY_NOTICES")).unwrap(),
                "fixture notices\n"
            );
        }
    }

    fn assert_active_toolset_is_traversable(&self) {
        let permissions = fs::metadata(self.install_dir.join(".breg-current"))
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

/// Write an executable that this test process never holds open for writing.
///
/// A child that another test thread is starting briefly holds a copy of every
/// descriptor this process has open, and the system refuses to run a file
/// while anyone holds it open for writing. A separate process writes the file
/// and has gone before anything runs it.
fn write_executable(path: &Path, body: &str) {
    use std::io::Write as _;
    let mut writer = Command::new("/bin/sh")
        .args(["-c", "cat > \"$1\" && chmod 755 \"$1\"", "sh"])
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()
        .expect("the executable writer starts");
    writer
        .stdin
        .take()
        .expect("the writer has standard input")
        .write_all(body.as_bytes())
        .expect("the executable body is written");
    assert!(writer.wait().expect("the writer ends").success());
}

fn write_fixture_binary(path: &Path, binary: &str, start_log: &Path) {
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
            version = &TEST_VERSION[1..],
            start_log = start_log.display()
        ),
    );
}

fn platform_suffix() -> &'static str {
    platform_suffix_for(std::env::consts::OS, std::env::consts::ARCH)
}

fn platform_suffix_for(system: &str, machine: &str) -> &'static str {
    match (system, machine) {
        ("Linux" | "linux", "x86_64" | "amd64") => "linux-amd64",
        ("Linux" | "linux", "aarch64" | "arm64") => "linux-arm64",
        ("Darwin" | "macos", "aarch64" | "arm64") => "macos-arm64",
        platform => panic!("installer test runs on a supported platform, got {platform:?}"),
    }
}

fn sha256(path: &Path) -> String {
    for (program, args) in [("shasum", &["-a", "256"][..]), ("sha256sum", &[][..])] {
        if let Ok(output) = Command::new(program)
            .env_remove("REGISTRY_STACK_POSTURE")
            .args(args)
            .arg(path)
            .output()
        {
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
