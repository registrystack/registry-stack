// SPDX-License-Identifier: Apache-2.0
//! Bundle and local file operations for the hosted service provision command.

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::Path;
use std::process::ExitCode;

use registry_platform_provision::cli::{run_function_provision, FunctionProvisionArgs};

pub(super) fn run(
    args: FunctionProvisionArgs,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    run_function_provision(
        args,
        registry_platform_buildinfo::DISPLAY_VERSION,
        |path| {
            if !path.is_file() {
                return None;
            }
            let bytes =
                super::plan::read(path, registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES as u64)
                    .ok()?;
            registry_platform_canonical_json::parse_json_strict(&bytes).ok()
        },
        create_credential,
        stdout,
        stderr,
    )
}

/// Publish only a complete owner-only file. An existing credential is never
/// opened, even if another run creates it while this one is writing.
fn create_credential(path: &Path, role: &str) -> io::Result<bool> {
    #[derive(serde::Serialize)]
    struct Credential<'a> {
        user: &'a str,
        password: &'a str,
    }

    let existing = |metadata: fs::Metadata| {
        if metadata.is_file() && metadata.permissions().mode() & 0o077 == 0 {
            Ok(false)
        } else {
            Err(io::Error::other("expected an owner-only regular file"))
        }
    };
    match path.symlink_metadata() {
        Ok(metadata) => return existing(metadata),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let directory = path
        .parent()
        .ok_or_else(|| io::Error::other("missing credential directory"))?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)?;
    let file = tempfile::NamedTempFile::new_in(directory)?;
    let password = super::database::random_password().map_err(io::Error::other)?;
    serde_json::to_writer(
        &file,
        &Credential {
            user: role,
            password: &password,
        },
    )?;
    match file.persist_noclobber(path) {
        Ok(_) => Ok(true),
        Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
            existing(path.symlink_metadata()?)
        }
        Err(error) => Err(error.error),
    }
}
