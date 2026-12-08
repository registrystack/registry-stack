// SPDX-License-Identifier: Apache-2.0

//! The bundle `rstack dev export-preview` writes from a built service preview:
//! the manifest, the function access report, each compiled function and every
//! file of the manifest's static output, with one digest a deployment can pin.

use anyhow::{bail, ensure, Context, Result};
use registry_platform_config::service_compiler::access_report::{AccessReport, BUNDLE_FILE};
use registry_platform_yaml::LocalId;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

const MANIFEST: &str = "manifest.json";
const MAXIMUM_MANIFEST_BYTES: u64 = 1024 * 1024;

pub(super) fn write_access_report(built: &Path, report: &AccessReport) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(built.join(BUNDLE_FILE))
        .context("cannot create the preview access report")?;
    serde_json::to_writer(&mut file, report)?;
    file.write_all(b"\n")?;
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
    let manifest = read_file(&built.join(MANIFEST), MAXIMUM_MANIFEST_BYTES)?;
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
    let manifest = read_file(&built.join(MANIFEST), MAXIMUM_MANIFEST_BYTES)?;
    let (_, mut paths) = bundle_paths(built, &manifest)?;
    paths.sort();
    let pairs = paths
        .into_iter()
        .map(|path| {
            let mut digest = Sha256::new();
            if path == MANIFEST {
                digest.update(&manifest);
            } else {
                let mut file = open_file(&built.join(&path))?;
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
/// function and every file below the manifest's `staticOutput`.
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
    let static_output = manifest["staticOutput"]
        .as_str()
        .filter(|path| inside(Path::new(path)))
        .context("the preview manifest's staticOutput must be a relative path inside the build")?;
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
    static_files(built, Path::new(static_output), &mut paths)?;
    Ok((declaration_digest, paths))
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

/// Opens a regular file without following a link.
fn open_file(path: &Path) -> Result<fs::File> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(path)
        .with_context(|| format!("cannot open {}", path.display()))?;
    ensure!(
        file.metadata()?.is_file(),
        "a preview bundle holds only regular files"
    );
    Ok(file)
}

fn read_file(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    open_file(path)?
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= limit,
        "{} exceeds {limit} bytes",
        path.display()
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
            source = open_file(&built.join(path)).with_context(|| format!("cannot read {path}"))?;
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
}
