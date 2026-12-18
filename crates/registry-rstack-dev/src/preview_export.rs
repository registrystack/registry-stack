// SPDX-License-Identifier: Apache-2.0

//! The bundle `rstack dev export-preview` writes from a built service preview:
//! the manifest, the function access report, each compiled function, every
//! declared connection migration file, and every file of the manifest's static
//! output, with one digest a deployment can pin.

use anyhow::{bail, ensure, Context, Result};
use registry_platform_config::service_compiler::{
    access_report::{AccessReport, BUNDLE_FILE},
    migration_version, valid_connection_name,
};
use registry_platform_yaml::LocalId;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

const MANIFEST: &str = "manifest.json";
const MIGRATIONS_DIR: &str = "migrations";
const MAXIMUM_MANIFEST_BYTES: u64 = 1024 * 1024;
/// The largest migration file a preview stages, matching the bound the preview
/// build applies when it reads the author's migration files.
const MAXIMUM_MIGRATION_FILE_BYTES: u64 = 1024 * 1024;

pub(super) fn write_access_report(built: &Path, report: AccessReport) -> Result<()> {
    let json = report.into_json(None)?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(built.join(BUNDLE_FILE))
        .context("cannot create the preview access report")?;
    writeln!(file, "{json}")?;
    Ok(())
}

/// What an export wrote.
pub(super) struct Exported {
    /// The bundle digest: the SHA-256, in lowercase hex, of the compact JSON
    /// list of `[relative path, SHA-256 of the file]` pairs for every
    /// exported file, sorted by path.
    pub digest: String,
    /// The manifest's `declarationDigest`, the SHA-256 of the checked
    /// service.yaml with the local-only `ui.dev` member omitted.
    pub declaration_digest: String,
    /// The exported files' relative paths, sorted.
    pub files: Vec<String>,
}

/// Copies the bundle out of `built` into `output`, a new directory. Refuses an
/// existing `output` and leaves it untouched.
pub(super) fn export_bundle(built: &Path, output: &Path) -> Result<Exported> {
    require_new_output(output)?;
    let manifest = read_file(built, MANIFEST, MAXIMUM_MANIFEST_BYTES)?;
    let (declaration_digest, mut paths) = bundle_paths(built, &manifest)?;
    paths.sort_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
    // Created at its final mode, so no umask leaves it writable by others
    // while the bundle is written.
    fs::DirBuilder::new()
        .mode(0o755)
        .create(output)
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::AlreadyExists => anyhow::anyhow!("{}", already_exists(output)),
            _ => anyhow::Error::new(error).context(format!("cannot create {}", output.display())),
        })?;
    let pairs = match write_bundle(built, output, &paths, &manifest) {
        Ok(pairs) => pairs,
        Err(error) => {
            // Leave no partial bundle a deployment could mistake for a complete one.
            fs::remove_dir_all(output).with_context(|| {
                format!("cannot remove the partial bundle {}", output.display())
            })?;
            return Err(error);
        }
    };
    Ok(Exported {
        digest: hex(&Sha256::digest(serde_json::to_vec(&pairs)?)),
        declaration_digest,
        files: paths,
    })
}

/// Digest the same files the export writes.
pub(super) fn bundle_digest(built: &Path) -> Result<String> {
    let manifest = read_file(built, MANIFEST, MAXIMUM_MANIFEST_BYTES)?;
    let (_, mut paths) = bundle_paths(built, &manifest)?;
    paths.sort();
    let pairs = paths
        .into_iter()
        .map(|path| {
            let mut digest = Sha256::new();
            if path == MANIFEST {
                digest.update(&manifest);
            } else {
                let mut file = open_bundle_file(built, &path)?;
                let mut buffer = [0; 64 * 1024];
                loop {
                    let count = file.read(&mut buffer)?;
                    if count == 0 {
                        break;
                    }
                    digest.update(&buffer[..count]);
                }
            }
            Ok((path, hex(&digest.finalize())))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(hex(&Sha256::digest(serde_json::to_vec(&pairs)?)))
}

/// Staged raw migration files keyed by declared PostgreSQL connection name,
/// with each connection's files in ascending version order.
pub(super) type StagedMigrations = BTreeMap<LocalId, Vec<(String, Vec<u8>)>>;

/// Reads the declared PostgreSQL connection migration files staged inside a
/// built preview or exported bundle, returning each file's exact raw bytes in
/// ascending version order without consulting source files or `service.yaml`.
pub(super) fn staged_migrations(built: &Path) -> Result<StagedMigrations> {
    let manifest = read_file(built, MANIFEST, MAXIMUM_MANIFEST_BYTES)?;
    let manifest: serde_json::Value =
        serde_json::from_slice(&manifest).context("the preview manifest is not JSON")?;
    ensure!(
        manifest.is_object(),
        "the preview manifest must be a JSON object"
    );
    let static_output = manifest_static_output(&manifest)?;
    let declared = connection_migrations(built, &manifest, static_output)?;
    let mut staged = BTreeMap::new();
    for (connection, files) in declared {
        let mut entries = Vec::with_capacity(files.len());
        for file in files {
            let relative = format!("{MIGRATIONS_DIR}/{}/{file}", connection.as_str());
            let mut bytes = Vec::new();
            // Read one byte past the limit so a file that grew after the
            // inventory check is still refused rather than read whole.
            open_bundle_file(built, &relative)
                .with_context(|| format!("cannot read {relative}"))?
                .take(MAXIMUM_MIGRATION_FILE_BYTES + 1)
                .read_to_end(&mut bytes)
                .with_context(|| format!("cannot read {relative}"))?;
            ensure!(
                bytes.len() as u64 <= MAXIMUM_MIGRATION_FILE_BYTES,
                "{}",
                migration_too_large(&relative)
            );
            entries.push((file.to_owned(), bytes));
        }
        staged.insert(connection, entries);
    }
    Ok(staged)
}

/// Refuses an output path that already exists, as a file, a directory or a
/// link, or whose parent directory does not exist, before anything is built.
pub(super) fn require_new_output(output: &Path) -> Result<()> {
    match fs::symlink_metadata(output) {
        Ok(_) => bail!("{}", already_exists(output)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("cannot inspect {}", output.display()))
        }
    }
    let parent = output
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    ensure!(
        fs::metadata(parent).is_ok_and(|metadata| metadata.is_dir()),
        "the parent directory of {} does not exist; create it first",
        output.display()
    );
    Ok(())
}

fn already_exists(output: &Path) -> String {
    format!(
        "{} already exists; choose a path for a new bundle directory",
        output.display()
    )
}

/// The manifest's declaration digest and the relative path of every file the
/// bundle holds: the manifest, access report when present, each compiled
/// function, every declared connection migration file, and every file below
/// the manifest's `staticOutput`.
/// Each function is an item whose `entry` is
/// its module, `functions/<id>.mjs`, and the manifest names the service.
fn bundle_paths(built: &Path, manifest: &[u8]) -> Result<(String, Vec<String>)> {
    let manifest: serde_json::Value =
        serde_json::from_slice(manifest).context("the preview manifest is not JSON")?;
    let declaration_digest = manifest["declarationDigest"]
        .as_str()
        .context("the preview manifest has no declarationDigest")?
        .to_owned();
    manifest["serviceId"]
        .as_str()
        .and_then(|id| LocalId::new(id).ok())
        .context(
            "the preview manifest has no valid serviceId; name the service in service.publicService and build again",
        )?;
    let functions = manifest["functions"]
        .as_array()
        .context("the preview manifest must declare functions as an array")?;
    let static_output = manifest_static_output(&manifest)?;
    let mut paths = vec![MANIFEST.to_owned()];
    match fs::symlink_metadata(built.join(BUNDLE_FILE)) {
        Ok(metadata) if metadata.is_file() => paths.push(BUNDLE_FILE.to_owned()),
        Ok(_) => bail!("the preview access report must be a regular file"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("cannot inspect the preview access report"),
    }
    for function in functions {
        let entry = function["id"]
            .as_str()
            .and_then(|id| LocalId::new(id).ok())
            .map(|id| format!("functions/{}.mjs", id.as_str()))
            .filter(|entry| function["entry"].as_str() == Some(entry.as_str()))
            .context(
                "the preview manifest lists an invalid compiled function: each item needs an id and its entry functions/<id>.mjs",
            )?;
        paths.push(entry);
    }
    for (connection, files) in connection_migrations(built, &manifest, static_output)? {
        for file in files {
            paths.push(format!("{MIGRATIONS_DIR}/{}/{file}", connection.as_str()));
        }
    }
    static_files(built, static_output, &mut paths)?;
    Ok((declaration_digest, paths))
}

fn manifest_static_output(manifest: &serde_json::Value) -> Result<&Path> {
    manifest["staticOutput"]
        .as_str()
        .map(Path::new)
        .filter(|path| inside(path))
        .context("the preview manifest's staticOutput must be a relative path inside the build")
}

fn connection_migrations<'a>(
    built: &Path,
    manifest: &'a serde_json::Value,
    static_output: &Path,
) -> Result<BTreeMap<LocalId, Vec<&'a str>>> {
    let mut staged = BTreeMap::new();
    let Some(connections) = manifest.get("connections") else {
        return Ok(staged);
    };
    let connections = connections
        .as_object()
        .context("the preview manifest connections must be an object")?;
    let mut migrations_root_checked: Option<bool> = None;
    for (name, entry) in connections {
        let connection_id = LocalId::new(name)
            .ok()
            .filter(valid_connection_name)
            .context("the preview manifest declares an invalid connection name")?;
        let entry = entry
            .as_object()
            .with_context(|| format!("the preview manifest connection {name} must be an object"))?;
        let kind = entry
            .get("kind")
            .and_then(serde_json::Value::as_str)
            .filter(|kind| matches!(*kind, "postgres" | "tcp"))
            .with_context(|| {
                format!("the preview manifest connection {name} must declare kind postgres or tcp")
            })?;
        let Some(migrations) = entry.get("migrations") else {
            ensure!(
                entry.len() == 1,
                "the preview manifest connection {name} carries an unexpected field"
            );
            continue;
        };
        ensure!(
            entry.len() == 2,
            "the preview manifest connection {name} carries an unexpected field"
        );
        ensure!(
            kind == "postgres",
            "only postgres connections support migrations (connection {name})"
        );
        ensure!(
            !static_output.starts_with(MIGRATIONS_DIR),
            "the preview manifest's staticOutput must stay separate from {MIGRATIONS_DIR}"
        );
        let migrations = migrations.as_object().with_context(|| {
            format!("the preview manifest migrations for connection {name} must be an object")
        })?;
        let (Some(directory), Some(files)) = (migrations.get("directory"), migrations.get("files"))
        else {
            bail!(
                "the preview manifest migrations for connection {name} must declare directory and files"
            );
        };
        ensure!(
            migrations.len() == 2,
            "the preview manifest migrations for connection {name} carries an unexpected field"
        );
        let expected_directory = format!("{MIGRATIONS_DIR}/{name}");
        ensure!(
            directory.as_str() == Some(expected_directory.as_str()),
            "the preview manifest migrations directory for connection {name} must be {expected_directory}"
        );
        let files = files.as_array().with_context(|| {
            format!("the preview manifest migrations files for connection {name} must be an array")
        })?;
        let mut seen_versions = BTreeSet::new();
        let mut previous_version: Option<u16> = None;
        let mut validated_files = Vec::with_capacity(files.len());
        for file in files {
            let file = file.as_str().with_context(|| {
                format!(
                    "the preview manifest lists a non-string migration file for connection {name}"
                )
            })?;
            let version = migration_version(file).with_context(|| {
                format!(
                    "the preview manifest lists an invalid migration file name for connection {name}"
                )
            })?;
            ensure!(
                seen_versions.insert(version),
                "the preview manifest lists duplicate migration version {version:04} for connection {name}"
            );
            ensure!(
                previous_version.is_none_or(|previous| version > previous),
                "the preview manifest migration files for connection {name} must be in ascending version order"
            );
            previous_version = Some(version);
            validated_files.push(file);
        }
        let root_present = match migrations_root_checked {
            Some(present) => present,
            None => {
                let present = optional_real_directory(built, Path::new(MIGRATIONS_DIR))?;
                migrations_root_checked = Some(present);
                present
            }
        };
        if validated_files.is_empty() {
            if root_present {
                optional_real_directory(built, Path::new(&expected_directory))?;
            }
            staged.insert(connection_id, validated_files);
            continue;
        }
        ensure!(
            root_present,
            "the preview has no migrations directory at {MIGRATIONS_DIR}"
        );
        ensure!(
            optional_real_directory(built, Path::new(&expected_directory))?,
            "the preview has no migrations directory at {expected_directory}"
        );
        for file in &validated_files {
            let relative = format!("{expected_directory}/{file}");
            let metadata = fs::symlink_metadata(built.join(&relative)).map_err(|error| {
                if error.kind() == std::io::ErrorKind::NotFound {
                    anyhow::anyhow!("missing migration file {relative}")
                } else {
                    anyhow::Error::new(error).context(format!("cannot inspect {relative}"))
                }
            })?;
            ensure!(
                metadata.is_file(),
                "a preview bundle holds only regular files; {relative} is not one"
            );
            ensure!(
                metadata.len() <= MAXIMUM_MIGRATION_FILE_BYTES,
                "{}",
                migration_too_large(&relative)
            );
        }
        staged.insert(connection_id, validated_files);
    }
    Ok(staged)
}

fn migration_too_large(relative: &str) -> String {
    format!(
        "migration file {relative} exceeds {MAXIMUM_MIGRATION_FILE_BYTES} bytes (1 MiB); split it into smaller numbered files"
    )
}

fn optional_real_directory(built: &Path, relative: &Path) -> Result<bool> {
    match fs::symlink_metadata(built.join(relative)) {
        Ok(metadata) if metadata.is_dir() => Ok(true),
        Ok(_) => bail!(
            "a preview bundle holds only regular files and directories; {} must be a directory",
            relative.display()
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).with_context(|| format!("cannot inspect {}", relative.display())),
    }
}

fn inside(path: &Path) -> bool {
    path.components().next().is_some()
        && path
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
}

fn static_files(built: &Path, directory: &Path, paths: &mut Vec<String>) -> Result<()> {
    let listed = built.join(directory);
    ensure!(
        fs::symlink_metadata(&listed)
            .with_context(|| format!(
                "the preview has no static output at {}",
                directory.display()
            ))?
            .is_dir(),
        "the preview's static output must be a directory"
    );
    for entry in fs::read_dir(&listed)? {
        let entry = entry?;
        let relative = directory.join(entry.file_name());
        let kind = entry.file_type()?;
        if kind.is_dir() {
            static_files(built, &relative, paths)?;
        } else {
            ensure!(
                kind.is_file(),
                "a preview bundle holds only regular files; {} is not one",
                relative.display()
            );
            paths.push(
                relative
                    .to_str()
                    .context("a static output path is not valid UTF-8")?
                    .to_owned(),
            );
        }
    }
    Ok(())
}

/// Opens a regular file inside `built` without following a symbolic link at
/// any component below `built`.
fn open_bundle_file(built: &Path, relative: &str) -> Result<fs::File> {
    let full = built.join(relative);
    let mut components = Path::new(relative).components().peekable();
    let mut directory = rustix::fs::open(
        built,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .with_context(|| format!("cannot open {}", built.display()))?;
    while let Some(component) = components.next() {
        let Component::Normal(segment) = component else {
            bail!("bundle path {relative} must be relative to the bundle root");
        };
        if components.peek().is_some() {
            directory = rustix::fs::openat(
                &directory,
                segment,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::DIRECTORY
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .with_context(|| format!("cannot open {}", full.display()))?;
        } else {
            let fd = rustix::fs::openat(
                &directory,
                segment,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::NONBLOCK
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .with_context(|| format!("cannot open {}", full.display()))?;
            let file = fs::File::from(fd);
            ensure!(
                file.metadata()?.is_file(),
                "a preview bundle holds only regular files"
            );
            return Ok(file);
        }
    }
    bail!("bundle path must not be empty");
}

fn read_file(built: &Path, relative: &str, limit: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    open_bundle_file(built, relative)?
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= limit,
        "{} exceeds {limit} bytes",
        built.join(relative).display()
    );
    Ok(bytes)
}

fn write_bundle<'a>(
    built: &Path,
    output: &Path,
    paths: &'a [String],
    manifest: &[u8],
) -> Result<Vec<(&'a str, String)>> {
    fs::set_permissions(output, fs::Permissions::from_mode(0o755))?;
    let mut pairs = Vec::with_capacity(paths.len());
    let mut buffer = [0; 64 * 1024];
    for path in paths {
        let target = output.join(path);
        let mut directory = PathBuf::from(output);
        for component in Path::new(path)
            .parent()
            .into_iter()
            .flat_map(Path::components)
        {
            directory.push(component);
            match fs::symlink_metadata(&directory) {
                Ok(metadata) if metadata.is_dir() => {}
                Ok(_) => bail!("{} is not a directory", directory.display()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    fs::DirBuilder::new().mode(0o755).create(&directory)?;
                    fs::set_permissions(&directory, fs::Permissions::from_mode(0o755))?;
                }
                Err(error) => return Err(error.into()),
            }
        }
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&target)
            .with_context(|| format!("cannot write {path}"))?;
        let mut source;
        let mut manifest_bytes = manifest;
        let reader: &mut dyn Read = if path == MANIFEST {
            &mut manifest_bytes
        } else {
            source =
                open_bundle_file(built, path).with_context(|| format!("cannot read {path}"))?;
            &mut source
        };
        let mut hash = Sha256::new();
        loop {
            let count = reader
                .read(&mut buffer)
                .with_context(|| format!("cannot read {path}"))?;
            if count == 0 {
                break;
            }
            let bytes = &buffer[..count];
            file.write_all(bytes)
                .with_context(|| format!("cannot write {path}"))?;
            hash.update(bytes);
        }
        pairs.push((path.as_str(), hex(&hash.finalize())));
        file.set_permissions(fs::Permissions::from_mode(0o644))?;
    }
    Ok(pairs)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    /// The reference host pins the same digest for the same fixture in
    /// deploy/examples/business-registration/tests/host.test.mjs.
    const FIXTURE_DIGEST: &str = "1a3c16d6fdb0a5e0a6be792168d651fd1fa2239785974e7ea7aea93fa7895f22";

    #[test]
    fn exports_the_access_report_and_includes_its_exact_bytes_in_the_bundle_digest() {
        let scratch = tempfile::tempdir().unwrap();
        let built = built_preview(scratch.path());
        let report = b"{\"reportVersion\":1}\n";
        fs::write(built.join("access-report.json"), report).unwrap();
        let output = scratch.path().join("exported");
        let exported = export_bundle(&built, &output).unwrap();
        assert!(exported
            .files
            .iter()
            .any(|path| path == "access-report.json"));
        assert_eq!(fs::read(output.join("access-report.json")).unwrap(), report);
        assert_eq!(bundle_digest(&output).unwrap(), exported.digest);
        fs::write(output.join("access-report.json"), b"{}\n").unwrap();
        assert_ne!(bundle_digest(&output).unwrap(), exported.digest);
    }

    fn fixture() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../deploy/examples/business-registration/tests/bundle")
            .canonicalize()
            .unwrap()
    }

    /// The manifest item of a function that declares no secret or limit.
    fn item(id: &str) -> serde_json::Value {
        serde_json::json!({
            "id": id,
            "entry": format!("functions/{id}.mjs"),
            "secrets": [],
            "timeoutSeconds": 10,
            "bodyBytes": 1_048_576,
            "concurrency": {"perCaller": 8, "total": 32},
        })
    }

    /// A built preview directory: the fixture bundle, whose manifest lists
    /// each function as an item, plus the run-only files and staged sources
    /// the build also leaves there.
    fn built_preview(root: &Path) -> PathBuf {
        let built = root.join("application-preview");
        copy_tree(&fixture(), &built);
        fs::write(built.join("run.mjs"), "run").unwrap();
        fs::write(built.join("configure.mjs"), "configure").unwrap();
        fs::write(built.join("service.yaml"), "kind: RStackService\n").unwrap();
        fs::create_dir_all(built.join("project/functions/register-business")).unwrap();
        fs::write(
            built.join("project/functions/register-business/index.ts"),
            "source",
        )
        .unwrap();
        built
    }

    fn built_page_only_preview(root: &Path) -> PathBuf {
        let built = root.join("application-preview");
        let static_output = built.join("project/web/dist");
        fs::create_dir_all(&static_output).unwrap();
        fs::write(static_output.join("index.html"), "<h1>Licences</h1>\n").unwrap();
        fs::write(
            built.join(MANIFEST),
            r#"{
  "version": "registry-preview test",
  "declarationDigest": "1111111111111111111111111111111111111111111111111111111111111111",
  "serviceId": "renew-licence",
  "product": {"id":"licenses","member":"licenses","audience":"urn:example:licenses","profile":"holder"},
  "routeProducts": [],
  "preview": {"page":"/","breg":{},"functions":[]},
  "functions": [],
  "staticOutput": "project/web/dist"
}
"#,
        )
        .unwrap();
        fs::write(built.join("run.mjs"), "run").unwrap();
        built
    }

    fn copy_tree(source: &Path, destination: &Path) {
        fs::create_dir_all(destination).unwrap();
        for entry in fs::read_dir(source).unwrap() {
            let entry = entry.unwrap();
            let target = destination.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_tree(&entry.path(), &target);
            } else {
                fs::copy(entry.path(), target).unwrap();
            }
        }
    }

    fn tree(root: &Path) -> Vec<(String, u32)> {
        let mut found = Vec::new();
        let mut pending = vec![root.to_path_buf()];
        while let Some(directory) = pending.pop() {
            for entry in fs::read_dir(&directory).unwrap() {
                let path = entry.unwrap().path();
                let metadata = fs::symlink_metadata(&path).unwrap();
                let relative = path
                    .strip_prefix(root)
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_owned();
                found.push((relative, metadata.permissions().mode() & 0o7777));
                if metadata.is_dir() {
                    pending.push(path);
                }
            }
        }
        found.sort();
        found
    }

    fn manifest(built: &Path, edit: impl FnOnce(&mut serde_json::Value)) {
        let path = built.join("manifest.json");
        let mut value: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        edit(&mut value);
        fs::write(path, serde_json::to_vec(&value).unwrap()).unwrap();
    }

    fn refusal(built: &Path, output: &Path) -> String {
        let Err(error) = export_bundle(built, output) else {
            panic!("the export was accepted");
        };
        format!("{error:#}")
    }

    #[test]
    fn exports_exactly_the_manifest_functions_and_static_output_with_the_pinned_digest() {
        let scratch = tempfile::tempdir().unwrap();
        let built = built_preview(scratch.path());
        let output = scratch.path().join("bundle");

        let exported = export_bundle(&built, &output).unwrap();

        assert_eq!(exported.digest, FIXTURE_DIGEST);
        assert_eq!(exported.declaration_digest, "0".repeat(64));
        // Sorted by the bytes of the whole path: `assets.json` precedes
        // `assets/note.txt`, which a walk sorted per directory would not give.
        let files = [
            "functions/register-business.mjs",
            "manifest.json",
            "project/web/dist/app.js",
            "project/web/dist/assets.json",
            "project/web/dist/assets/note.txt",
            "project/web/dist/caf\u{e9}.txt",
            "project/web/dist/index.html",
            "project/web/dist/service.css",
        ];
        assert_eq!(exported.files, files);
        let directories = [
            "functions",
            "project",
            "project/web",
            "project/web/dist",
            "project/web/dist/assets",
        ];
        let mut expected: Vec<(String, u32)> = files
            .iter()
            .map(|file| ((*file).to_owned(), 0o644))
            .chain(directories.iter().map(|path| ((*path).to_owned(), 0o755)))
            .collect();
        expected.sort();
        assert_eq!(tree(&output), expected);
        assert_eq!(
            fs::metadata(&output).unwrap().permissions().mode() & 0o7777,
            0o755
        );
        for file in files {
            assert_eq!(
                fs::read(output.join(file)).unwrap(),
                fs::read(fixture().join(file)).unwrap(),
                "{file}"
            );
        }
    }

    #[test]
    fn exports_a_page_only_preview_with_an_explicitly_empty_function_inventory() {
        let scratch = tempfile::tempdir().unwrap();
        let built = built_page_only_preview(scratch.path());
        let output = scratch.path().join("bundle");

        let exported = export_bundle(&built, &output).unwrap();

        assert_eq!(
            exported.digest,
            "b26f4ce46cab7c270ee5c029fbcd1b05e9867fd2a08e8c23c4fbd63627f2ef32"
        );
        assert_eq!(exported.declaration_digest, "1".repeat(64));
        let files = [MANIFEST, "project/web/dist/index.html"];
        assert_eq!(exported.files, files);
        for file in files {
            assert_eq!(
                fs::read(output.join(file)).unwrap(),
                fs::read(built.join(file)).unwrap(),
                "{file}"
            );
        }
        assert_eq!(
            tree(&output),
            [
                (MANIFEST.to_owned(), 0o644),
                ("project".to_owned(), 0o755),
                ("project/web".to_owned(), 0o755),
                ("project/web/dist".to_owned(), 0o755),
                ("project/web/dist/index.html".to_owned(), 0o644),
            ]
        );
    }

    #[test]
    fn refuses_missing_or_malformed_function_inventories_before_creating_output() {
        let scratch = tempfile::tempdir().unwrap();
        let built = built_page_only_preview(scratch.path());
        let output = scratch.path().join("bundle");
        let mut misnamed = item("register-business");
        misnamed["entry"] = serde_json::json!("functions/other.mjs");
        let mut without_entry = item("register-business");
        without_entry.as_object_mut().unwrap().remove("entry");
        for inventory in [
            None,
            Some(serde_json::Value::Null),
            Some(serde_json::json!({})),
            Some(serde_json::json!("register-business")),
            Some(serde_json::json!([7])),
            // A function is an item, never a bare name.
            Some(serde_json::json!(["register-business"])),
            Some(serde_json::json!([misnamed])),
            Some(serde_json::json!([without_entry])),
        ] {
            manifest(&built, |value| match &inventory {
                None => {
                    assert!(value.as_object_mut().unwrap().remove("functions").is_some());
                }
                Some(inventory) => value["functions"] = inventory.clone(),
            });
            let message = refusal(&built, &output);
            assert!(message.contains("function"), "{inventory:?}: {message}");
            assert!(!output.exists(), "{inventory:?}: {message}");
        }
    }

    #[test]
    fn refuses_a_page_only_manifest_over_the_byte_limit_before_creating_output() {
        let scratch = tempfile::tempdir().unwrap();
        let built = built_page_only_preview(scratch.path());
        let output = scratch.path().join("bundle");
        let path = built.join(MANIFEST);
        let mut bytes = fs::read(&path).unwrap();
        bytes.resize(MAXIMUM_MANIFEST_BYTES as usize + 1, b' ');
        fs::write(path, bytes).unwrap();

        let message = refusal(&built, &output);

        assert!(
            message.contains(&format!("exceeds {MAXIMUM_MANIFEST_BYTES} bytes")),
            "{message}"
        );
        assert!(!output.exists(), "{message}");
    }

    #[test]
    fn hashes_every_chunk_of_an_auxiliary_file_as_exported() {
        let scratch = tempfile::tempdir().unwrap();
        let built = built_preview(scratch.path());
        let output = scratch.path().join("bundle");
        let auxiliary = "project/web/dist/large.bin";
        let bytes = vec![0x61; 256 * 1024 + 1];
        fs::write(built.join(auxiliary), &bytes).unwrap();

        let exported = export_bundle(&built, &output).unwrap();
        let pairs: Vec<_> = exported
            .files
            .iter()
            .map(|path| {
                (
                    path,
                    hex(&Sha256::digest(fs::read(output.join(path)).unwrap())),
                )
            })
            .collect();
        assert_eq!(
            exported.digest,
            hex(&Sha256::digest(serde_json::to_vec(&pairs).unwrap()))
        );
        assert_eq!(fs::read(output.join(auxiliary)).unwrap(), bytes);
    }

    #[test]
    fn two_exports_of_one_build_are_identical() {
        let scratch = tempfile::tempdir().unwrap();
        let built = built_preview(scratch.path());
        let first = export_bundle(&built, &scratch.path().join("first")).unwrap();
        let second = export_bundle(&built, &scratch.path().join("second")).unwrap();
        assert_eq!(first.digest, second.digest);
        assert_eq!(
            tree(&scratch.path().join("first")),
            tree(&scratch.path().join("second"))
        );
    }

    #[test]
    fn refuses_an_existing_output_and_leaves_it_untouched() {
        let scratch = tempfile::tempdir().unwrap();
        let built = built_preview(scratch.path());
        let directory = scratch.path().join("existing-directory");
        fs::create_dir(&directory).unwrap();
        let file = scratch.path().join("existing-file");
        fs::write(&file, "kept").unwrap();
        let link = scratch.path().join("dangling-link");
        std::os::unix::fs::symlink(scratch.path().join("absent"), &link).unwrap();

        for output in [&directory, &file, &link] {
            for message in [
                format!("{:#}", require_new_output(output).unwrap_err()),
                refusal(&built, output),
            ] {
                assert!(message.contains("already exists"), "{message}");
            }
        }
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 0);
        assert_eq!(fs::read_to_string(&file).unwrap(), "kept");
        assert!(!scratch.path().join("absent").exists());
        require_new_output(&scratch.path().join("new")).unwrap();
    }

    #[test]
    fn refuses_a_manifest_that_names_files_outside_the_bundle() {
        for (edit, expected) in [
            (
                json_edit("staticOutput", serde_json::json!("/etc")),
                "staticOutput",
            ),
            (
                json_edit("staticOutput", serde_json::json!("project/../..")),
                "staticOutput",
            ),
            (
                json_edit("staticOutput", serde_json::json!("")),
                "staticOutput",
            ),
            (
                json_edit("staticOutput", serde_json::Value::Null),
                "staticOutput",
            ),
            (
                json_edit("functions", serde_json::json!(["../escape"])),
                "function",
            ),
            (
                json_edit(
                    "functions",
                    serde_json::json!([{"id": "../escape", "entry": "functions/../escape.mjs"}]),
                ),
                "function",
            ),
            (
                json_edit("declarationDigest", serde_json::json!(7)),
                "declarationDigest",
            ),
            (json_edit("serviceId", serde_json::Value::Null), "serviceId"),
            (
                json_edit("serviceId", serde_json::json!("Register Business")),
                "serviceId",
            ),
        ] {
            let scratch = tempfile::tempdir().unwrap();
            let built = built_preview(scratch.path());
            manifest(&built, edit);
            let output = scratch.path().join("bundle");
            let message = refusal(&built, &output);
            assert!(message.contains(expected), "{message}");
            assert!(!output.exists(), "{message}");
            if expected == "staticOutput" {
                let staged_error = format!("{:#}", staged_migrations(&built).unwrap_err());
                assert!(staged_error.contains(expected), "{staged_error}");
            }
        }
    }

    fn json_edit(
        member: &'static str,
        value: serde_json::Value,
    ) -> impl FnOnce(&mut serde_json::Value) {
        move |manifest| manifest[member] = value
    }

    #[test]
    fn removes_its_partial_output_when_a_write_fails_after_the_directory_exists() {
        // A function named twice writes its file twice; the second write
        // fails after the output directory and earlier files exist.
        let scratch = tempfile::tempdir().unwrap();
        let built = built_preview(scratch.path());
        manifest(&built, |manifest| {
            manifest["functions"] =
                serde_json::json!([item("register-business"), item("register-business")]);
        });
        let output = scratch.path().join("bundle");
        assert!(refusal(&built, &output).contains("functions/register-business.mjs"));
        assert!(!output.exists());
    }

    #[test]
    fn refuses_a_linked_manifest_or_function_without_following_it() {
        for linked in ["manifest.json", "functions/register-business.mjs"] {
            let scratch = tempfile::tempdir().unwrap();
            let built = built_preview(scratch.path());
            let target = scratch.path().join("elsewhere");
            fs::copy(built.join(linked), &target).unwrap();
            fs::remove_file(built.join(linked)).unwrap();
            std::os::unix::fs::symlink(&target, built.join(linked)).unwrap();
            let output = scratch.path().join("bundle");
            let message = refusal(&built, &output);
            assert!(message.contains(linked), "{linked}: {message}");
            assert!(!output.exists(), "{linked}");
            if linked == MANIFEST {
                let staged_error = format!("{:#}", staged_migrations(&built).unwrap_err());
                assert!(staged_error.contains(MANIFEST), "{staged_error}");
            }
        }
    }

    #[test]
    fn reports_a_missing_parent_as_such_before_anything_is_built() {
        let scratch = tempfile::tempdir().unwrap();
        let output = scratch.path().join("missing-parent/bundle");
        let early = format!("{:#}", require_new_output(&output).unwrap_err());
        assert!(early.contains("parent"), "{early}");
        assert!(!early.contains("already exists"), "{early}");
        let built = built_preview(scratch.path());
        let late = refusal(&built, &output);
        assert!(!late.contains("already exists"), "{late}");
    }

    #[test]
    fn refuses_a_link_or_a_missing_function_and_removes_its_partial_output() {
        let scratch = tempfile::tempdir().unwrap();
        let built = built_preview(scratch.path());
        let page = built.join("project/web/dist/app.js");
        fs::remove_file(&page).unwrap();
        std::os::unix::fs::symlink("/etc/hosts", &page).unwrap();
        let output = scratch.path().join("linked");
        assert!(refusal(&built, &output).contains("regular files"));
        assert!(!output.exists());

        let scratch = tempfile::tempdir().unwrap();
        let built = built_preview(scratch.path());
        fs::remove_file(built.join("functions/register-business.mjs")).unwrap();
        let output = scratch.path().join("missing");
        assert!(refusal(&built, &output).contains("register-business"));
        assert!(!output.exists());
    }

    #[test]
    fn exports_declared_connection_migrations_and_includes_their_bytes_in_digest() {
        let scratch = tempfile::tempdir().unwrap();
        let built = built_preview(scratch.path());
        // A manifest without a connections key yields an empty staged inventory.
        assert!(staged_migrations(&built).unwrap().is_empty());

        let sql_empty = b"";
        let sql_first =
            b"\xef\xbb\xbf-- caf\xc3\xa9\r\nCREATE TABLE ledger (id int primary key);\r\n";
        let sql_large = vec![b'a'; 128 * 1024 + 17];
        let sql_audit = b"CREATE TABLE audit (id int primary key);\n";
        let long_name = "a".repeat(30);
        let ledger_dir = built.join("migrations/ledger");
        let audit_dir = built.join("migrations/audit");
        fs::create_dir_all(&ledger_dir).unwrap();
        fs::create_dir_all(&audit_dir).unwrap();
        fs::write(ledger_dir.join("0000_bootstrap.sql"), sql_empty).unwrap();
        fs::write(ledger_dir.join("0002_init.sql"), sql_first).unwrap();
        fs::write(ledger_dir.join("0010_large-chunk_1.sql"), &sql_large).unwrap();
        fs::write(audit_dir.join("0001_audit.sql"), sql_audit).unwrap();
        manifest(&built, |value| {
            // Only ledger is referenced by the function; audit and empty are unused.
            value["functions"][0]["connections"] = serde_json::json!([
                {"name": "ledger", "kind": "postgres"},
            ]);
            value["connections"] = serde_json::json!({
                "ledger": {
                    "kind": "postgres",
                    "migrations": {
                        "directory": "migrations/ledger",
                        "files": [
                            "0000_bootstrap.sql",
                            "0002_init.sql",
                            "0010_large-chunk_1.sql",
                        ],
                    },
                },
                "audit": {
                    "kind": "postgres",
                    "migrations": {
                        "directory": "migrations/audit",
                        "files": ["0001_audit.sql"],
                    },
                },
                "empty": {
                    "kind": "postgres",
                    "migrations": {
                        "directory": "migrations/empty",
                        "files": [],
                    },
                },
                "a": {"kind": "postgres"},
                long_name.as_str(): {"kind": "tcp"},
            });
        });

        let output = scratch.path().join("bundle");
        let exported = export_bundle(&built, &output).unwrap();

        let expected_files = [
            "functions/register-business.mjs",
            "manifest.json",
            "migrations/audit/0001_audit.sql",
            "migrations/ledger/0000_bootstrap.sql",
            "migrations/ledger/0002_init.sql",
            "migrations/ledger/0010_large-chunk_1.sql",
            "project/web/dist/app.js",
            "project/web/dist/assets.json",
            "project/web/dist/assets/note.txt",
            "project/web/dist/caf\u{e9}.txt",
            "project/web/dist/index.html",
            "project/web/dist/service.css",
        ];
        assert_eq!(exported.files, expected_files);
        assert_eq!(
            fs::read(output.join("migrations/ledger/0000_bootstrap.sql")).unwrap(),
            sql_empty
        );
        assert_eq!(
            fs::read(output.join("migrations/ledger/0002_init.sql")).unwrap(),
            sql_first
        );
        assert_eq!(
            fs::read(output.join("migrations/ledger/0010_large-chunk_1.sql")).unwrap(),
            sql_large
        );
        assert_eq!(
            fs::read(output.join("migrations/audit/0001_audit.sql")).unwrap(),
            sql_audit
        );
        assert!(!output.join("migrations/empty").exists());
        assert!(!output.join("migrations/a").exists());
        assert!(!output.join(format!("migrations/{long_name}")).exists());
        assert!(!output.join("project/web/dist/migrations").exists());
        assert_eq!(
            fs::metadata(output.join("migrations"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o755
        );
        assert_eq!(
            fs::metadata(output.join("migrations/ledger"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o755
        );
        assert_eq!(
            fs::metadata(output.join("migrations/ledger/0002_init.sql"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o644
        );

        let pairs: Vec<_> = exported
            .files
            .iter()
            .map(|path| {
                (
                    path,
                    hex(&Sha256::digest(fs::read(output.join(path)).unwrap())),
                )
            })
            .collect();
        assert_eq!(
            exported.digest,
            hex(&Sha256::digest(serde_json::to_vec(&pairs).unwrap()))
        );
        assert_eq!(bundle_digest(&built).unwrap(), exported.digest);
        assert_eq!(bundle_digest(&output).unwrap(), exported.digest);
        let expected_staged = BTreeMap::from([
            (
                LocalId::new("audit").unwrap(),
                vec![("0001_audit.sql".to_owned(), sql_audit.to_vec())],
            ),
            (LocalId::new("empty").unwrap(), Vec::new()),
            (
                LocalId::new("ledger").unwrap(),
                vec![
                    ("0000_bootstrap.sql".to_owned(), sql_empty.to_vec()),
                    ("0002_init.sql".to_owned(), sql_first.to_vec()),
                    ("0010_large-chunk_1.sql".to_owned(), sql_large.clone()),
                ],
            ),
        ]);
        let initial_staged = staged_migrations(&built).unwrap();
        assert_eq!(initial_staged, expected_staged);
        assert!(!built.join("migrations/empty").exists());
        assert!(!output.join("service.yaml").exists());
        assert_eq!(staged_migrations(&output).unwrap(), expected_staged);

        fs::write(
            output.join("migrations/audit/0001_audit.sql"),
            b"CREATE TABLE audit (id bigint primary key);\n",
        )
        .unwrap();
        let mutated_output_digest = bundle_digest(&output).unwrap();
        assert_ne!(mutated_output_digest, exported.digest);

        fs::write(
            built.join("migrations/audit/0001_audit.sql"),
            b"CREATE TABLE audit (id bigint primary key);\n",
        )
        .unwrap();
        let reexported = export_bundle(&built, &scratch.path().join("bundle-updated")).unwrap();
        assert_eq!(reexported.digest, mutated_output_digest);
        assert_eq!(bundle_digest(&built).unwrap(), reexported.digest);

        // Read only the staged manifest and migration files, not service.yaml,
        // and observe exact raw byte edits (including BOM/CRLF changes) on re-read.
        fs::remove_file(built.join("service.yaml")).unwrap();
        let rewritten_first = b"-- caf\xc3\xa9\nCREATE TABLE ledger (id int primary key);\n";
        fs::write(ledger_dir.join("0002_init.sql"), rewritten_first).unwrap();
        let reloaded = staged_migrations(&built).unwrap();
        assert_ne!(reloaded, initial_staged);
        let mut updated_staged = expected_staged;
        updated_staged.insert(
            LocalId::new("audit").unwrap(),
            vec![(
                "0001_audit.sql".to_owned(),
                b"CREATE TABLE audit (id bigint primary key);\n".to_vec(),
            )],
        );
        updated_staged.insert(
            LocalId::new("ledger").unwrap(),
            vec![
                ("0000_bootstrap.sql".to_owned(), sql_empty.to_vec()),
                ("0002_init.sql".to_owned(), rewritten_first.to_vec()),
                ("0010_large-chunk_1.sql".to_owned(), sql_large),
            ],
        );
        assert_eq!(reloaded, updated_staged);
    }

    #[test]
    fn migration_export_and_digest_are_workspace_independent() {
        let scratch = tempfile::tempdir().unwrap();
        let root_a = scratch.path().join("workspace-alpha");
        let root_b = scratch
            .path()
            .join("deep/nested/workspace-beta-longer-name");
        fs::create_dir_all(&root_a).unwrap();
        fs::create_dir_all(&root_b).unwrap();

        let sql_first = b"CREATE TABLE ledger (id int primary key);\n";
        let sql_second = b"-- caf\xc3\xa9\r\nCREATE INDEX ledger_idx ON ledger (id);\r\n";
        let setup = |root: &Path| {
            let built = built_preview(root);
            let dir = built.join("migrations/ledger");
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("0001_init.sql"), sql_first).unwrap();
            fs::write(dir.join("0002_index.sql"), sql_second).unwrap();
            manifest(&built, |value| {
                value["connections"] = serde_json::json!({
                    "ledger": {
                        "kind": "postgres",
                        "migrations": {
                            "directory": "migrations/ledger",
                            "files": ["0001_init.sql", "0002_index.sql"],
                        },
                    },
                });
            });
            built
        };

        let built_a = setup(&root_a);
        let built_b = setup(&root_b);
        let out_a = scratch.path().join("out-a");
        let out_b = scratch.path().join("out-b");
        let exported_a = export_bundle(&built_a, &out_a).unwrap();
        let exported_b = export_bundle(&built_b, &out_b).unwrap();

        assert_eq!(exported_a.digest, exported_b.digest);
        assert_eq!(exported_a.files, exported_b.files);
        assert_eq!(bundle_digest(&built_a).unwrap(), exported_a.digest);
        assert_eq!(bundle_digest(&built_b).unwrap(), exported_b.digest);
        assert_eq!(tree(&out_a), tree(&out_b));
        let manifest_text = fs::read_to_string(out_a.join(MANIFEST)).unwrap();
        assert!(!manifest_text.contains(root_a.to_str().unwrap()));
        assert!(!manifest_text.contains(root_b.to_str().unwrap()));
    }

    #[test]
    fn accepts_no_migration_and_empty_migration_connection_inventories_without_migrations_dir() {
        let empty_inventory = BTreeMap::from([(LocalId::new("empty").unwrap(), Vec::new())]);
        for (label, connections, create_empty_dir, expected_staged) in [
            (
                "empty connections map",
                serde_json::json!({}),
                false,
                BTreeMap::new(),
            ),
            (
                "plain postgres and tcp",
                serde_json::json!({
                    "plain": {"kind": "postgres"},
                    "mainframe": {"kind": "tcp"},
                }),
                false,
                BTreeMap::new(),
            ),
            (
                "empty migration files without dir on disk",
                serde_json::json!({
                    "empty": {
                        "kind": "postgres",
                        "migrations": {
                            "directory": "migrations/empty",
                            "files": [],
                        },
                    },
                }),
                false,
                empty_inventory.clone(),
            ),
            (
                "empty migration files with empty dir on disk",
                serde_json::json!({
                    "empty": {
                        "kind": "postgres",
                        "migrations": {
                            "directory": "migrations/empty",
                            "files": [],
                        },
                    },
                }),
                true,
                empty_inventory,
            ),
        ] {
            let scratch = tempfile::tempdir().unwrap();
            let built = built_preview(scratch.path());
            if create_empty_dir {
                fs::create_dir_all(built.join("migrations/empty")).unwrap();
            }
            manifest(&built, |value| {
                value["connections"] = connections.clone();
            });
            let output = scratch.path().join("bundle");
            let exported = export_bundle(&built, &output).unwrap();
            assert!(!output.join("migrations").exists(), "{label}");
            assert!(
                exported
                    .files
                    .iter()
                    .all(|path| !path.starts_with("migrations/")),
                "{label}: {:?}",
                exported.files
            );
            assert_eq!(bundle_digest(&built).unwrap(), exported.digest, "{label}");
            assert_eq!(bundle_digest(&output).unwrap(), exported.digest, "{label}");
            assert_eq!(
                staged_migrations(&built).unwrap(),
                expected_staged,
                "{label}"
            );
            assert_eq!(
                staged_migrations(&output).unwrap(),
                expected_staged,
                "{label}"
            );
        }
    }

    #[test]
    fn refuses_invalid_connection_and_migration_manifest_descriptors() {
        let too_long = "a".repeat(31);
        for (label, connections, expected) in [
            ("null connections", serde_json::Value::Null, "connections"),
            ("array connections", serde_json::json!([]), "connections"),
            (
                "string connections",
                serde_json::json!("ledger"),
                "connections",
            ),
            (
                "empty connection name",
                serde_json::json!({"": {"kind": "postgres"}}),
                "connection name",
            ),
            (
                "digit-leading connection name",
                serde_json::json!({"1ledger": {"kind": "postgres"}}),
                "connection name",
            ),
            (
                "underscore connection name",
                serde_json::json!({"_store": {"kind": "postgres"}}),
                "connection name",
            ),
            (
                "internal underscore connection name",
                serde_json::json!({"a_b": {"kind": "postgres"}}),
                "connection name",
            ),
            (
                "trailing hyphen connection name",
                serde_json::json!({"ledger-": {"kind": "postgres"}}),
                "connection name",
            ),
            (
                "uppercase connection name",
                serde_json::json!({"Ledger": {"kind": "postgres"}}),
                "connection name",
            ),
            (
                "too long connection name",
                serde_json::json!({too_long.as_str(): {"kind": "postgres"}}),
                "connection name",
            ),
            (
                "traversal connection name",
                serde_json::json!({"../escape": {"kind": "postgres"}}),
                "connection name",
            ),
            (
                "non-object connection entry",
                serde_json::json!({"ledger": "postgres"}),
                "connection ledger",
            ),
            (
                "unknown connection kind",
                serde_json::json!({"ledger": {"kind": "udp"}}),
                "postgres or tcp",
            ),
            (
                "extra field on postgres connection",
                serde_json::json!({"ledger": {"kind": "postgres", "extra": true}}),
                "unexpected field",
            ),
            (
                "extra field on tcp connection",
                serde_json::json!({"mainframe": {"kind": "tcp", "extra": true}}),
                "unexpected field",
            ),
            (
                "extra field beside migrations",
                serde_json::json!({
                    "ledger": {
                        "kind": "postgres",
                        "migrations": {"directory": "migrations/ledger", "files": []},
                        "extra": true,
                    }
                }),
                "unexpected field",
            ),
            (
                "migrations on tcp connection",
                serde_json::json!({
                    "mainframe": {
                        "kind": "tcp",
                        "migrations": {"directory": "migrations/mainframe", "files": []},
                    }
                }),
                "only postgres",
            ),
            (
                "null migrations",
                serde_json::json!({"ledger": {"kind": "postgres", "migrations": null}}),
                "migrations for connection ledger",
            ),
            (
                "array migrations",
                serde_json::json!({"ledger": {"kind": "postgres", "migrations": []}}),
                "migrations for connection ledger",
            ),
            (
                "missing directory in migrations",
                serde_json::json!({"ledger": {"kind": "postgres", "migrations": {"files": []}}}),
                "directory and files",
            ),
            (
                "missing files in migrations",
                serde_json::json!({
                    "ledger": {"kind": "postgres", "migrations": {"directory": "migrations/ledger"}}
                }),
                "directory and files",
            ),
            (
                "extra field in migrations",
                serde_json::json!({
                    "ledger": {
                        "kind": "postgres",
                        "migrations": {
                            "directory": "migrations/ledger",
                            "files": [],
                            "extra": 1,
                        },
                    }
                }),
                "unexpected field",
            ),
            (
                "non-array files",
                serde_json::json!({
                    "ledger": {
                        "kind": "postgres",
                        "migrations": {
                            "directory": "migrations/ledger",
                            "files": "0001_init.sql",
                        },
                    }
                }),
                "array",
            ),
            (
                "wrong connection directory",
                serde_json::json!({
                    "ledger": {
                        "kind": "postgres",
                        "migrations": {"directory": "migrations/other", "files": ["0001_init.sql"]},
                    }
                }),
                "migrations/ledger",
            ),
            (
                "absolute directory",
                serde_json::json!({
                    "ledger": {
                        "kind": "postgres",
                        "migrations": {"directory": "/workspace/migrations/ledger", "files": []},
                    }
                }),
                "migrations/ledger",
            ),
            (
                "traversal directory",
                serde_json::json!({
                    "ledger": {
                        "kind": "postgres",
                        "migrations": {"directory": "../migrations/ledger", "files": []},
                    }
                }),
                "migrations/ledger",
            ),
            (
                "dotdot inside directory",
                serde_json::json!({
                    "ledger": {
                        "kind": "postgres",
                        "migrations": {"directory": "migrations/../ledger", "files": []},
                    }
                }),
                "migrations/ledger",
            ),
            (
                "dot prefix directory",
                serde_json::json!({
                    "ledger": {
                        "kind": "postgres",
                        "migrations": {"directory": "./migrations/ledger", "files": []},
                    }
                }),
                "migrations/ledger",
            ),
            (
                "trailing slash directory",
                serde_json::json!({
                    "ledger": {
                        "kind": "postgres",
                        "migrations": {"directory": "migrations/ledger/", "files": []},
                    }
                }),
                "migrations/ledger",
            ),
            (
                "static path as migrations directory",
                serde_json::json!({
                    "ledger": {
                        "kind": "postgres",
                        "migrations": {"directory": "project/web/dist", "files": []},
                    }
                }),
                "migrations/ledger",
            ),
            (
                "non-string migration entry",
                serde_json::json!({
                    "ledger": {
                        "kind": "postgres",
                        "migrations": {"directory": "migrations/ledger", "files": [7]},
                    }
                }),
                "non-string migration file",
            ),
            (
                "invalid filename README",
                serde_json::json!({
                    "ledger": {
                        "kind": "postgres",
                        "migrations": {"directory": "migrations/ledger", "files": ["README.md"]},
                    }
                }),
                "invalid migration file name",
            ),
            (
                "invalid filename uppercase",
                serde_json::json!({
                    "ledger": {
                        "kind": "postgres",
                        "migrations": {"directory": "migrations/ledger", "files": ["0001_Upper.sql"]},
                    }
                }),
                "invalid migration file name",
            ),
            (
                "invalid filename 3 digits",
                serde_json::json!({
                    "ledger": {
                        "kind": "postgres",
                        "migrations": {"directory": "migrations/ledger", "files": ["001_short.sql"]},
                    }
                }),
                "invalid migration file name",
            ),
            (
                "invalid filename 5 digits",
                serde_json::json!({
                    "ledger": {
                        "kind": "postgres",
                        "migrations": {"directory": "migrations/ledger", "files": ["00001_long.sql"]},
                    }
                }),
                "invalid migration file name",
            ),
            (
                "invalid filename empty slug",
                serde_json::json!({
                    "ledger": {
                        "kind": "postgres",
                        "migrations": {"directory": "migrations/ledger", "files": ["0001_.sql"]},
                    }
                }),
                "invalid migration file name",
            ),
            (
                "invalid filename traversal",
                serde_json::json!({
                    "ledger": {
                        "kind": "postgres",
                        "migrations": {"directory": "migrations/ledger", "files": ["../0001_init.sql"]},
                    }
                }),
                "invalid migration file name",
            ),
            (
                "invalid filename nested subpath",
                serde_json::json!({
                    "ledger": {
                        "kind": "postgres",
                        "migrations": {"directory": "migrations/ledger", "files": ["sub/0001_init.sql"]},
                    }
                }),
                "invalid migration file name",
            ),
            (
                "duplicate exact filename",
                serde_json::json!({
                    "ledger": {
                        "kind": "postgres",
                        "migrations": {
                            "directory": "migrations/ledger",
                            "files": ["0001_init.sql", "0001_init.sql"],
                        },
                    }
                }),
                "duplicate migration version 0001",
            ),
            (
                "duplicate adjacent version",
                serde_json::json!({
                    "ledger": {
                        "kind": "postgres",
                        "migrations": {
                            "directory": "migrations/ledger",
                            "files": ["0001_alpha.sql", "0001_beta.sql"],
                        },
                    }
                }),
                "duplicate migration version 0001",
            ),
            (
                "duplicate non-adjacent version",
                serde_json::json!({
                    "ledger": {
                        "kind": "postgres",
                        "migrations": {
                            "directory": "migrations/ledger",
                            "files": ["0001_alpha.sql", "0002_mid.sql", "0001_beta.sql"],
                        },
                    }
                }),
                "duplicate migration version 0001",
            ),
            (
                "unordered versions",
                serde_json::json!({
                    "ledger": {
                        "kind": "postgres",
                        "migrations": {
                            "directory": "migrations/ledger",
                            "files": ["0002_next.sql", "0001_init.sql"],
                        },
                    }
                }),
                "ascending version order",
            ),
            (
                "unordered versions after valid prefix",
                serde_json::json!({
                    "ledger": {
                        "kind": "postgres",
                        "migrations": {
                            "directory": "migrations/ledger",
                            "files": ["0001_a.sql", "0010_c.sql", "0002_b.sql"],
                        },
                    }
                }),
                "ascending version order",
            ),
        ] {
            let scratch = tempfile::tempdir().unwrap();
            let built = built_preview(scratch.path());
            let dir = built.join("migrations/ledger");
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("0001_init.sql"), b"SELECT 1;\n").unwrap();
            manifest(&built, |value| {
                value["connections"] = connections.clone();
            });
            let output = scratch.path().join("bundle");
            let message = refusal(&built, &output);
            assert!(message.contains(expected), "{label}: {message}");
            assert!(!output.exists(), "{label}: output created");
            let digest_error = format!("{:#}", bundle_digest(&built).unwrap_err());
            assert!(digest_error.contains(expected), "{label}: {digest_error}");
            let staged_error = format!("{:#}", staged_migrations(&built).unwrap_err());
            assert!(staged_error.contains(expected), "{label}: {staged_error}");
        }

        // Keep migration files separate from the public static tree.
        for static_path in ["migrations", "migrations/ledger", "migrations/ledger/sub"] {
            for files in [serde_json::json!(["0001_init.sql"]), serde_json::json!([])] {
                let scratch = tempfile::tempdir().unwrap();
                let built = built_preview(scratch.path());
                fs::create_dir_all(built.join("migrations/ledger/sub")).unwrap();
                fs::write(
                    built.join("migrations/ledger/0001_init.sql"),
                    b"SELECT 1;\n",
                )
                .unwrap();
                manifest(&built, |value| {
                    value["staticOutput"] = serde_json::json!(static_path);
                    value["connections"] = serde_json::json!({
                        "ledger": {
                            "kind": "postgres",
                            "migrations": {
                                "directory": "migrations/ledger",
                                "files": files,
                            },
                        },
                    });
                });
                let output = scratch.path().join("bundle");
                let message = refusal(&built, &output);
                assert!(message.contains("staticOutput"), "{static_path}: {message}");
                assert!(!output.exists(), "{static_path}");
                let digest_error = format!("{:#}", bundle_digest(&built).unwrap_err());
                assert!(
                    digest_error.contains("staticOutput"),
                    "{static_path}: {digest_error}"
                );
                let staged_error = format!("{:#}", staged_migrations(&built).unwrap_err());
                assert!(
                    staged_error.contains("staticOutput"),
                    "{static_path}: {staged_error}"
                );
            }
        }
    }

    #[test]
    fn refuses_missing_symlinked_or_nonregular_migration_entries_and_intermediate_dirs() {
        let with_ledger_manifest = |built: &Path, files: serde_json::Value| {
            manifest(built, |value| {
                value["connections"] = serde_json::json!({
                    "ledger": {
                        "kind": "postgres",
                        "migrations": {
                            "directory": "migrations/ledger",
                            "files": files,
                        },
                    },
                });
            });
        };

        let assert_staged_refusal = |built: &Path, expected: &str| {
            let message = format!("{:#}", staged_migrations(built).unwrap_err());
            assert!(message.contains(expected), "{message}");
        };

        // 1. Missing migrations root when files is non-empty.
        {
            let scratch = tempfile::tempdir().unwrap();
            let built = built_preview(scratch.path());
            with_ledger_manifest(&built, serde_json::json!(["0001_init.sql"]));
            let output = scratch.path().join("bundle");
            let message = refusal(&built, &output);
            assert!(message.contains("migrations"), "{message}");
            assert!(!output.exists());
            assert!(bundle_digest(&built).is_err());
            assert_staged_refusal(&built, "migrations");
        }

        // 2. Missing connection directory when migrations root exists.
        {
            let scratch = tempfile::tempdir().unwrap();
            let built = built_preview(scratch.path());
            fs::create_dir_all(built.join("migrations")).unwrap();
            with_ledger_manifest(&built, serde_json::json!(["0001_init.sql"]));
            let output = scratch.path().join("bundle");
            let message = refusal(&built, &output);
            assert!(message.contains("migrations/ledger"), "{message}");
            assert!(!output.exists());
            assert!(bundle_digest(&built).is_err());
            assert_staged_refusal(&built, "migrations/ledger");
        }

        // 3. Missing declared SQL file.
        {
            let scratch = tempfile::tempdir().unwrap();
            let built = built_preview(scratch.path());
            fs::create_dir_all(built.join("migrations/ledger")).unwrap();
            fs::write(
                built.join("migrations/ledger/0001_init.sql"),
                b"SELECT 1;\n",
            )
            .unwrap();
            with_ledger_manifest(
                &built,
                serde_json::json!(["0001_init.sql", "0002_missing.sql"]),
            );
            let output = scratch.path().join("bundle");
            let message = refusal(&built, &output);
            assert!(
                message.contains("migrations/ledger/0002_missing.sql"),
                "{message}"
            );
            assert!(!output.exists());
            assert!(bundle_digest(&built).is_err());
            assert_staged_refusal(&built, "migrations/ledger/0002_missing.sql");
        }

        // 4. Symlinked intermediate `migrations` directory (both non-empty and empty files).
        for files in [serde_json::json!(["0001_init.sql"]), serde_json::json!([])] {
            let scratch = tempfile::tempdir().unwrap();
            let built = built_preview(scratch.path());
            let outside = scratch.path().join("outside-migrations");
            fs::create_dir_all(outside.join("ledger")).unwrap();
            fs::write(outside.join("ledger/0001_init.sql"), b"SELECT 1;\n").unwrap();
            std::os::unix::fs::symlink(&outside, built.join("migrations")).unwrap();
            with_ledger_manifest(&built, files);
            let output = scratch.path().join("bundle");
            let message = refusal(&built, &output);
            assert!(message.contains("migrations"), "{message}");
            assert!(!output.exists());
            assert!(bundle_digest(&built).is_err());
            assert_staged_refusal(&built, "migrations");
            assert!(open_bundle_file(&built, "migrations/ledger/0001_init.sql").is_err());
        }

        // 5. Symlinked intermediate `migrations/<name>` directory (both non-empty and empty files).
        for files in [serde_json::json!(["0001_init.sql"]), serde_json::json!([])] {
            let scratch = tempfile::tempdir().unwrap();
            let built = built_preview(scratch.path());
            let outside = scratch.path().join("outside-ledger");
            fs::create_dir_all(&outside).unwrap();
            fs::write(outside.join("0001_init.sql"), b"SELECT 1;\n").unwrap();
            fs::create_dir_all(built.join("migrations")).unwrap();
            std::os::unix::fs::symlink(&outside, built.join("migrations/ledger")).unwrap();
            with_ledger_manifest(&built, files);
            let output = scratch.path().join("bundle");
            let message = refusal(&built, &output);
            assert!(message.contains("migrations/ledger"), "{message}");
            assert!(!output.exists());
            assert!(bundle_digest(&built).is_err());
            assert_staged_refusal(&built, "migrations/ledger");
            assert!(open_bundle_file(&built, "migrations/ledger/0001_init.sql").is_err());
        }

        // 6. Symlinked SQL file inside migrations/<name>.
        {
            let scratch = tempfile::tempdir().unwrap();
            let built = built_preview(scratch.path());
            let outside = scratch.path().join("outside.sql");
            fs::write(&outside, b"SELECT 1;\n").unwrap();
            fs::create_dir_all(built.join("migrations/ledger")).unwrap();
            std::os::unix::fs::symlink(&outside, built.join("migrations/ledger/0001_init.sql"))
                .unwrap();
            with_ledger_manifest(&built, serde_json::json!(["0001_init.sql"]));
            let output = scratch.path().join("bundle");
            let message = refusal(&built, &output);
            assert!(message.contains("regular files"), "{message}");
            assert!(!output.exists());
            assert!(bundle_digest(&built).is_err());
            assert_staged_refusal(&built, "migrations/ledger/0001_init.sql");
            assert!(open_bundle_file(&built, "migrations/ledger/0001_init.sql").is_err());
        }

        // 7. Regular file at intermediate directory paths (`migrations` or `migrations/ledger`).
        {
            let scratch = tempfile::tempdir().unwrap();
            let built = built_preview(scratch.path());
            fs::write(built.join("migrations"), b"not a directory").unwrap();
            with_ledger_manifest(&built, serde_json::json!(["0001_init.sql"]));
            let output = scratch.path().join("bundle");
            let message = refusal(&built, &output);
            assert!(message.contains("migrations"), "{message}");
            assert!(!output.exists());
            assert!(bundle_digest(&built).is_err());
            assert_staged_refusal(&built, "migrations");
        }
        {
            let scratch = tempfile::tempdir().unwrap();
            let built = built_preview(scratch.path());
            fs::create_dir_all(built.join("migrations")).unwrap();
            fs::write(built.join("migrations/ledger"), b"not a directory").unwrap();
            with_ledger_manifest(&built, serde_json::json!(["0001_init.sql"]));
            let output = scratch.path().join("bundle");
            let message = refusal(&built, &output);
            assert!(message.contains("migrations/ledger"), "{message}");
            assert!(!output.exists());
            assert!(bundle_digest(&built).is_err());
            assert_staged_refusal(&built, "migrations/ledger");
        }

        // 8. Directory at a migration SQL file path.
        {
            let scratch = tempfile::tempdir().unwrap();
            let built = built_preview(scratch.path());
            fs::create_dir_all(built.join("migrations/ledger/0001_init.sql")).unwrap();
            with_ledger_manifest(&built, serde_json::json!(["0001_init.sql"]));
            let output = scratch.path().join("bundle");
            let message = refusal(&built, &output);
            assert!(message.contains("regular files"), "{message}");
            assert!(!output.exists());
            assert!(bundle_digest(&built).is_err());
            assert_staged_refusal(&built, "regular files");
        }

        // 9. Named pipe (FIFO) at a migration SQL file path (refused without blocking).
        {
            let scratch = tempfile::tempdir().unwrap();
            let built = built_preview(scratch.path());
            fs::create_dir_all(built.join("migrations/ledger")).unwrap();
            let fifo = built.join("migrations/ledger/0001_init.sql");
            rustix::fs::mknodat(
                rustix::fs::CWD,
                &fifo,
                rustix::fs::FileType::Fifo,
                rustix::fs::Mode::from_raw_mode(0o600),
                0,
            )
            .unwrap();
            with_ledger_manifest(&built, serde_json::json!(["0001_init.sql"]));
            let output = scratch.path().join("bundle");
            let message = refusal(&built, &output);
            assert!(message.contains("regular files"), "{message}");
            assert!(!output.exists());
            assert!(bundle_digest(&built).is_err());
            assert_staged_refusal(&built, "regular files");
            let open_error = format!(
                "{:#}",
                open_bundle_file(&built, "migrations/ledger/0001_init.sql").unwrap_err()
            );
            assert!(open_error.contains("regular files"), "{open_error}");
        }
    }

    #[test]
    fn staged_migration_reads_accept_one_mebibyte_and_refuse_one_byte_more() {
        assert_eq!(MAXIMUM_MIGRATION_FILE_BYTES, 1024 * 1024);
        let scratch = tempfile::tempdir().unwrap();
        let built = built_preview(scratch.path());
        let ledger_dir = built.join("migrations/ledger");
        fs::create_dir_all(&ledger_dir).unwrap();
        let largest = vec![b' '; MAXIMUM_MIGRATION_FILE_BYTES as usize];
        fs::write(ledger_dir.join("0001_largest.sql"), &largest).unwrap();
        manifest(&built, |value| {
            value["connections"] = serde_json::json!({
                "ledger": {
                    "kind": "postgres",
                    "migrations": {"directory": "migrations/ledger", "files": ["0001_largest.sql"]},
                },
            });
        });
        let staged = staged_migrations(&built).unwrap();
        assert_eq!(
            staged[&LocalId::new("ledger").unwrap()],
            vec![("0001_largest.sql".to_owned(), largest.clone())]
        );
        let output = scratch.path().join("accepted");
        export_bundle(&built, &output).unwrap();
        assert_eq!(
            fs::read(output.join("migrations/ledger/0001_largest.sql")).unwrap(),
            largest
        );

        fs::write(
            ledger_dir.join("0001_largest.sql"),
            vec![b' '; MAXIMUM_MIGRATION_FILE_BYTES as usize + 1],
        )
        .unwrap();
        let expected = "migration file migrations/ledger/0001_largest.sql exceeds 1048576 bytes (1 MiB); split it into smaller numbered files";
        let staged_error = format!("{:#}", staged_migrations(&built).unwrap_err());
        assert!(staged_error.contains(expected), "{staged_error}");
        let refused = scratch.path().join("refused");
        assert!(refusal(&built, &refused).contains(expected));
        assert!(!refused.exists());
    }
}
