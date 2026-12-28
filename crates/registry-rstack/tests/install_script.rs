// SPDX-License-Identifier: Apache-2.0

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use tempfile::TempDir;

#[path = "fixtures/executable.rs"]
mod executable;
use executable::write_executable;

const TEST_RELEASE: &str = "v9.8.7";
const BUNDLE: &str = "registry-stack-v9.8.7-SHA256SUMS.sigstore.json";

#[test]
fn help_does_not_require_home() {
    let output = Command::new("bash")
        .arg(installer_path())
        .arg("--help")
        .env_remove("HOME")
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("--install-root DIR"));
}

#[test]
fn plain_macos_launcher_archive_bootstraps_without_home() {
    let fixture = InstallerFixture::new();
    let output = fixture.command().output().unwrap();

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let arguments = fs::read_to_string(&fixture.arguments).unwrap();
    assert!(
        arguments.contains(&format!("--bin-dir\n{}\n", fixture.bin_dir.display())),
        "launcher arguments: {arguments}"
    );
    assert!(
        arguments.contains(&format!(
            "--install-root\n{}\n",
            fixture.install_root.display()
        )),
        "launcher arguments: {arguments}"
    );
}

#[test]
fn component_delimiter_is_forwarded_before_an_option_shaped_component() {
    let fixture = InstallerFixture::new();
    let mut command = fixture.command();
    command.args(["--", "--all"]);
    let output = command.output().unwrap();

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let arguments = fs::read_to_string(&fixture.arguments).unwrap();
    assert!(
        arguments.ends_with("--\n--all\n"),
        "launcher arguments: {arguments}"
    );
}

#[test]
fn ordinary_component_selection_is_forwarded_without_a_delimiter() {
    let fixture = InstallerFixture::new();
    let mut command = fixture.command();
    command.arg("breg");
    let output = command.output().unwrap();

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let arguments = fs::read_to_string(&fixture.arguments).unwrap();
    assert!(
        arguments.ends_with("breg\n"),
        "launcher arguments: {arguments}"
    );
    assert!(!arguments.ends_with("--\nbreg\n"));
}

#[test]
fn a_bundle_in_the_asset_directory_is_forwarded() {
    let fixture = InstallerFixture::new();
    let without = fixture.command().output().unwrap();
    assert!(without.status.success(), "{without:?}");
    let arguments = fs::read_to_string(&fixture.arguments).unwrap();
    assert!(!arguments.contains("--checksum-bundle"), "{arguments}");

    fs::write(fixture.assets.join(BUNDLE), "bundle\n").unwrap();
    let with = fixture.command().output().unwrap();

    assert!(with.status.success(), "{with:?}");
    let arguments = fs::read_to_string(&fixture.arguments).unwrap();
    let forwarded = arguments
        .lines()
        .skip_while(|line| *line != "--checksum-bundle")
        .nth(1);
    assert!(
        forwarded.is_some_and(|path| path.ends_with(&format!("/{BUNDLE}"))),
        "{arguments}"
    );
}

#[test]
fn an_asset_directory_names_every_file_it_lacks_at_once() {
    let fixture = InstallerFixture::new();
    let mut present: Vec<String> = Vec::new();
    for entry in fs::read_dir(&fixture.assets).unwrap() {
        let path = entry.unwrap().path();
        present.push(path.file_name().unwrap().to_str().unwrap().to_owned());
        fs::remove_file(path).unwrap();
    }
    assert_eq!(present.len(), 3, "{present:?}");

    let output = fixture.command().output().unwrap();

    assert_eq!(output.status.code(), Some(3), "{output:?}");
    let stderr = String::from_utf8(output.stderr).unwrap();
    for name in present {
        assert!(stderr.contains(&format!(" {name}")), "{name}: {stderr}");
    }
    assert!(!fixture.arguments.exists());
}

#[test]
fn a_bundle_that_is_not_a_file_stops_the_installer() {
    let fixture = InstallerFixture::new();
    symlink("absent", fixture.assets.join(BUNDLE)).unwrap();

    let output = fixture.command().output().unwrap();

    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert!(!fixture.arguments.exists());
}

#[test]
fn an_installation_from_the_network_needs_the_bundle() {
    let fixture = InstallerFixture::new();
    // Serves the asset directory in the place of the release page.
    write_executable(
        fixture.tools.join("curl"),
        format!(
            "#!/bin/sh\nwhile [ $# -gt 1 ]; do [ \"$1\" = --output ] && out=$2; shift; done\n[ -f '{assets}'/\"${{1##*/}}\" ] || exit 22\ncp '{assets}'/\"${{1##*/}}\" \"$out\"\n",
            assets = fixture.assets.display(),
        ),
        0o755,
    );

    let missing = fixture.network_command().output().unwrap();
    assert_eq!(missing.status.code(), Some(3), "{missing:?}");
    let stderr = String::from_utf8(missing.stderr).unwrap();
    assert!(
        stderr.contains(&format!("Cannot download {BUNDLE}. Nothing was installed.")),
        "{stderr}"
    );
    assert!(!fixture.arguments.exists());

    fs::write(fixture.assets.join(BUNDLE), "bundle\n").unwrap();
    let complete = fixture.network_command().output().unwrap();
    assert!(complete.status.success(), "{complete:?}");
    let arguments = fs::read_to_string(&fixture.arguments).unwrap();
    assert!(arguments.contains("--checksum-bundle"), "{arguments}");
    assert!(!arguments.contains("--asset-dir"), "{arguments}");
}

#[test]
fn a_release_whose_rstack_does_not_check_is_refused_before_any_download() {
    let fixture = InstallerFixture::new();
    let downloads = fixture.tools.join("downloads");
    write_executable(
        fixture.tools.join("curl"),
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nexit 22\n",
            downloads.display()
        ),
        0o755,
    );

    for release in ["v0.62.0", "v0.62.99", "v0.9.0"] {
        for asset_dir in [None, Some(&fixture.assets)] {
            let mut command = fixture.release_command(release);
            if let Some(directory) = asset_dir {
                command.arg("--asset-dir").arg(directory);
            }
            let output = command.output().unwrap();

            assert_eq!(output.status.code(), Some(2), "{output:?}");
            let stderr = String::from_utf8(output.stderr).unwrap();
            assert!(
                stderr.contains("installs v0.63.0 and later. Nothing was downloaded."),
                "{stderr}"
            );
            assert!(
                stderr.contains(&format!(
                    "https://github.com/registrystack/registry-stack/releases/download/{release}/rstack-{release}-install.sh"
                )),
                "{stderr}"
            );
            assert!(!downloads.exists(), "{release} was downloaded");
        }
    }
    for release in ["v0.63.0", "v0.100.0", "v1.0.0"] {
        let output = fixture.release_command(release).output().unwrap();
        assert!(downloads.exists(), "{release}: {output:?}");
        fs::remove_file(&downloads).unwrap();
    }
}

#[test]
fn unsafe_macos_launcher_archives_are_refused_before_execution() {
    for variant in [
        ArchiveVariant::FipsLibrary,
        ArchiveVariant::ExtraEntry,
        ArchiveVariant::NestedLauncher,
        ArchiveVariant::DuplicateLauncher,
        ArchiveVariant::SymlinkNotices,
        ArchiveVariant::MissingNotices,
        ArchiveVariant::WrongLauncherMode,
        ArchiveVariant::WrongNoticesMode,
    ] {
        let fixture = InstallerFixture::with_archive(variant);

        let output = fixture.command().output().unwrap();

        assert!(
            !output.status.success(),
            "unsafe archive {variant:?} was accepted"
        );
        assert!(
            !fixture.arguments.exists(),
            "unsafe archive {variant:?} executed the launcher"
        );
    }
}

#[derive(Clone, Copy, Debug)]
enum ArchiveVariant {
    Valid,
    FipsLibrary,
    ExtraEntry,
    NestedLauncher,
    DuplicateLauncher,
    SymlinkNotices,
    MissingNotices,
    WrongLauncherMode,
    WrongNoticesMode,
}

struct InstallerFixture {
    _temp: TempDir,
    assets: PathBuf,
    tools: PathBuf,
    arguments: PathBuf,
    bin_dir: PathBuf,
    install_root: PathBuf,
}

impl InstallerFixture {
    fn new() -> Self {
        Self::with_archive(ArchiveVariant::Valid)
    }

    fn with_archive(variant: ArchiveVariant) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let assets = temp.path().join("assets");
        let tools = temp.path().join("tools");
        let archive_root = temp.path().join("archive");
        fs::create_dir_all(&assets).unwrap();
        fs::create_dir_all(&tools).unwrap();
        fs::create_dir_all(&archive_root).unwrap();

        write_executable(
            tools.join("uname"),
            "#!/bin/sh\ncase \"$1\" in -s) printf 'Darwin\\n' ;; -m) printf 'arm64\\n' ;; *) exit 1 ;; esac\n",
            0o755,
        );
        write_executable(
            tools.join("shasum"),
            format!(
                "#!/bin/sh\ncase \"$3\" in *release-manifest.json) printf '{}  %s\\n' \"$3\" ;; *rstack-{TEST_RELEASE}-macos-arm64.tar.gz) printf '{}  %s\\n' \"$3\" ;; *) exit 1 ;; esac\n",
                "a".repeat(64),
                "b".repeat(64),
            ),
            0o755,
        );

        let launcher_name = format!("rstack-{TEST_RELEASE}-macos-arm64");
        let launcher = archive_root.join(&launcher_name);
        write_executable(
            &launcher,
            "#!/bin/sh\nif [ \"${1:-}\" = --version ]; then printf 'rstack 9.8.7\\n'; exit 0; fi\nprintf '%s\\n' \"$@\" > \"${RSTACK_TEST_ARGUMENTS:?}\"\n",
            0o755,
        );
        let notices = archive_root.join("THIRD_PARTY_NOTICES");
        fs::write(&notices, "test notices\n").unwrap();
        fs::set_permissions(&notices, fs::Permissions::from_mode(0o644)).unwrap();

        let mut archive_entries = vec![launcher_name.clone(), "THIRD_PARTY_NOTICES".into()];
        match variant {
            ArchiveVariant::Valid => {}
            ArchiveVariant::FipsLibrary => {
                let entry = "libaws_lc_fips_test.dylib";
                fs::write(archive_root.join(entry), "test module\n").unwrap();
                archive_entries.push(entry.into());
            }
            ArchiveVariant::ExtraEntry => {
                let entry = "extra";
                fs::write(archive_root.join(entry), "unexpected\n").unwrap();
                archive_entries.push(entry.into());
            }
            ArchiveVariant::NestedLauncher => {
                let nested = archive_root.join("nested");
                fs::create_dir(&nested).unwrap();
                fs::rename(&launcher, nested.join(&launcher_name)).unwrap();
                archive_entries[0] = format!("nested/{launcher_name}");
            }
            ArchiveVariant::DuplicateLauncher => {
                archive_entries.insert(1, launcher_name.clone());
            }
            ArchiveVariant::SymlinkNotices => {
                let target = temp.path().join("notices-target");
                fs::rename(&notices, &target).unwrap();
                symlink(target, &notices).unwrap();
            }
            ArchiveVariant::MissingNotices => {
                fs::remove_file(notices).unwrap();
                archive_entries.pop();
            }
            ArchiveVariant::WrongLauncherMode => {
                fs::set_permissions(&launcher, fs::Permissions::from_mode(0o700)).unwrap();
            }
            ArchiveVariant::WrongNoticesMode => {
                fs::set_permissions(notices, fs::Permissions::from_mode(0o600)).unwrap();
            }
        }
        let archive = assets.join(format!("{launcher_name}.tar.gz"));
        let status = Command::new("tar")
            .args(["-czf"])
            .arg(&archive)
            .arg("-C")
            .arg(&archive_root)
            .args(&archive_entries)
            .status()
            .unwrap();
        assert!(status.success());

        let manifest_name = format!("registry-stack-{TEST_RELEASE}-release-manifest.json");
        fs::write(assets.join(&manifest_name), "{}\n").unwrap();
        fs::write(
            assets.join("SHA256SUMS"),
            format!(
                "{}  {manifest_name}\n{}  {launcher_name}.tar.gz\n",
                "a".repeat(64),
                "b".repeat(64),
            ),
        )
        .unwrap();

        let arguments = temp.path().join("arguments");
        let bin_dir = temp.path().join("public-bin");
        let install_root = temp.path().join("install-root");
        Self {
            _temp: temp,
            assets,
            tools,
            arguments,
            bin_dir,
            install_root,
        }
    }

    fn command(&self) -> Command {
        let mut command = self.network_command();
        command.arg("--asset-dir").arg(&self.assets);
        command
    }

    fn network_command(&self) -> Command {
        self.release_command(TEST_RELEASE)
    }

    fn release_command(&self, release: &str) -> Command {
        let mut paths = vec![self.tools.clone()];
        paths.extend(std::env::split_paths(
            &std::env::var_os("PATH").unwrap_or_default(),
        ));
        let mut command = Command::new("bash");
        command
            .arg(installer_path())
            .args(["--release", release, "--bin-dir"])
            .arg(&self.bin_dir)
            .arg("--install-root")
            .arg(&self.install_root)
            .env("PATH", std::env::join_paths(paths).unwrap())
            .env("RSTACK_TEST_ARGUMENTS", &self.arguments)
            .env_remove("HOME")
            .env_remove("RSTACK_RELEASE");
        command
    }
}

fn installer_path() -> PathBuf {
    if let Some(path) = std::env::var_os("RSTACK_TEST_INSTALLER") {
        return path.into();
    }
    Path::new(env!("CARGO_MANIFEST_DIR")).join("install.sh")
}
