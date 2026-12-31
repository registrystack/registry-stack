// SPDX-License-Identifier: Apache-2.0
//! Hosted function operations for the plain Registry Stack launcher.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use registry_platform_config::service_authoring::{breg_access_explanation_at, run_review_tool};
use registry_platform_httputil::{select::select_credential_destination, OutboundClientBuilder};
use registry_platform_yaml::LocalId;
use registry_thunderid_tooling::function_caller::{invoke, Answer, Call, CallError};
use registry_thunderid_tooling::identity_generate::{
    generate_on_host_with_breg_access, FunctionKeyChange, FunctionKeyOptions, RuntimeFiles,
};
use registry_thunderid_tooling::ToolingError;
use reqwest::{header, Method, Request, Url};

#[derive(clap::Args, Debug)]
pub(super) struct FunctionCall {
    #[arg(long)]
    caller: Option<PathBuf>,
    #[arg(long = "as", conflicts_with = "caller")]
    role: Option<LocalId>,
    #[arg(long)]
    path: Option<String>,
    #[arg(long, default_value = "POST")]
    method: String,
    #[arg(long)]
    body: Option<PathBuf>,
    #[arg(long)]
    key: Option<String>,
    function: String,
}

#[derive(clap::Args, Debug)]
pub(super) struct FunctionIdentity {
    #[arg(long)]
    deployment: PathBuf,
    #[arg(long)]
    output: PathBuf,
    #[arg(long)]
    expected_issuer: Option<String>,
    #[arg(long)]
    session_runtime_config: Option<PathBuf>,
    #[arg(long)]
    flow_runtime_config: Option<PathBuf>,
    #[arg(long)]
    reuse_keys_from: Option<PathBuf>,
    #[arg(long, requires = "reuse_keys_from")]
    rotate_function_key: Option<String>,
    #[arg(
        long,
        num_args = 2,
        action = clap::ArgAction::Set,
        requires = "reuse_keys_from",
        conflicts_with = "rotate_function_key"
    )]
    retire_function_key: Vec<String>,
    #[arg(long, required = true)]
    facts: Vec<PathBuf>,
    #[arg(long, requires_all = ["breg_project", "breg_revision"])]
    bregctl: Option<PathBuf>,
    #[arg(long, requires = "bregctl")]
    breg_project: Option<PathBuf>,
    #[arg(long, requires = "bregctl")]
    breg_revision: Option<String>,
    #[arg(long, requires = "bregctl")]
    breg_production: bool,
}

pub(super) fn call(args: FunctionCall, stdout: &mut dyn Write, stderr: &mut dyn Write) -> ExitCode {
    let outcome = (|| -> anyhow::Result<u8> {
        let function = LocalId::new(args.function)
            .map_err(|_| CallError::Usage("function must be a local identifier"))?;
        let generated = args.key.is_none();
        let key = match args.key {
            Some(key) => key,
            None => {
                let minute = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| CallError::Operational("cannot read the current UTC minute"))?
                    .as_secs()
                    / 60;
                format!("{function}-{minute}")
            }
        };
        let request = Call {
            function: &function,
            subpath: args.path.as_deref(),
            method: &args.method,
            body_file: args.body.as_deref(),
            key: &key,
        };
        let preview = if args.caller.is_none() {
            let project = std::env::current_dir()
                .and_then(|path| path.canonicalize())
                .map_err(|_| CallError::Operational("cannot read the current project directory"))?;
            Some(find_preview(&project)?)
        } else {
            None
        };
        if generated {
            writeln!(stderr, "Idempotency-Key: {key}").map_err(|_| {
                CallError::Operational("cannot write the generated idempotency key")
            })?;
        }
        let answer = if let Some(caller) = &args.caller {
            invoke(caller, &request)
        } else {
            std::thread::scope(|scope| {
                std::thread::Builder::new()
                    .spawn_scoped(scope, || {
                        invoke_preview(
                            preview.expect("callerless call selects a preview"),
                            args.role.as_ref(),
                            &request,
                        )
                    })
                    .map_err(|_| CallError::Operational("cannot start the function call thread"))?
                    .join()
                    .map_err(|_| CallError::Operational("the function call thread failed"))?
            })
        };
        let answer = match answer {
            Ok(answer) => answer,
            Err(CallError::OutcomeUnknown) => {
                report_unknown_outcome(stderr, &key, generated)?;
                return Ok(3);
            }
            Err(error) => return Err(error.into()),
        };
        let code = if answer.outcome_unknown {
            report_unknown_outcome(stderr, &key, generated)?;
            3
        } else {
            if answer.confirmed_not_written {
                writeln!(stderr, "rstack: nothing was written.")
                    .map_err(|_| CallError::Operational("cannot write the function outcome"))?;
            }
            match answer.status {
                200..=299 => 0,
                300..=399 => {
                    writeln!(stderr, "HTTP {}", answer.status)
                        .map_err(|_| CallError::Operational("cannot write the function status"))?;
                    if let Some(location) = &answer.location {
                        writeln!(stderr, "Location: {location}").map_err(|_| {
                            CallError::Operational("cannot write the function location")
                        })?;
                    }
                    0
                }
                400..=499 => 1,
                _ => 3,
            }
        };
        let body = match answer.body {
            Ok(body) => body,
            Err(error) if code == 0 && (300..=399).contains(&answer.status) => {
                writeln!(
                    stderr,
                    "rstack: redirect response body unavailable. {error}"
                )
                .map_err(|_| CallError::Operational("cannot write the redirect diagnostic"))?;
                return Ok(code);
            }
            Err(error) => return Err(error.into()),
        };
        stdout
            .write_all(&body)
            .and_then(|()| stdout.flush())
            .map_err(|_| CallError::Operational("cannot write the function answer"))?;
        Ok(code)
    })();
    match outcome {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            let code = if matches!(error.downcast_ref::<CallError>(), Some(CallError::Usage(_))) {
                2
            } else {
                3
            };
            diagnostic(stderr, &format_args!("{error:#}"), code)
        }
    }
}

fn report_unknown_outcome(
    stderr: &mut dyn Write,
    key: &str,
    generated: bool,
) -> Result<(), CallError> {
    if !generated {
        writeln!(stderr, "Idempotency-Key: {key}")
            .map_err(|_| CallError::Operational("cannot write the idempotency key"))?;
    }
    writeln!(
        stderr,
        "rstack: function outcome unknown. Check whether the write already happened. \
         Keep the Idempotency-Key shown above. Retry only if you confirm no write occurred \
         or the downstream service deduplicates writes by that key. \
         On retry, pass the same key with --key."
    )
    .map_err(|_| CallError::Operational("cannot write the function outcome"))
}

const NO_CALLER: CallError =
    CallError::Usage("give a caller file with --caller or RSTACK_FUNCTION_CALLER");

fn find_preview(project: &Path) -> anyhow::Result<(PathBuf, super::RunInput, serde_json::Value)> {
    let base = super::state_dir().map_err(|_| {
        CallError::Usage("development state requires an absolute path. Set RSTACK_DEV_STATE_DIR to an absolute directory")
    })?;
    find_preview_under(project, &base)
}

fn find_preview_under(
    project: &Path,
    base: &Path,
) -> anyhow::Result<(PathBuf, super::RunInput, serde_json::Value)> {
    let runs = super::live_run_ids(base)?;
    let mut found = None;
    let mut lookup_error = runs.error;
    for id in runs.ids {
        let root = base.join(&id);
        let Ok(input) = super::captured_input(&root) else {
            lookup_error = Some(
                CallError::Operational("cannot read the captured development plan of a live run")
                    .into(),
            );
            continue;
        };
        if input.preview.is_none() || !project.starts_with(&input.project) {
            continue;
        }
        let Ok(report) = super::status_at(&root, &id) else {
            lookup_error =
                Some(CallError::Operational("cannot read the running preview's status").into());
            continue;
        };
        if matches!(report["status"].as_str(), Some("stopping" | "stopped")) {
            continue;
        }
        if report["status"] != "ready" || report["application"].as_str().is_none() {
            lookup_error = Some(
                CallError::Operational("the development preview for this directory is not ready")
                    .into(),
            );
            continue;
        }
        if found.is_some() {
            return Err(CallError::Usage(
                "more than one preview is running for this directory; stop the other run",
            )
            .into());
        }
        found = Some((root, input, report));
    }
    found.ok_or_else(|| lookup_error.unwrap_or_else(|| NO_CALLER.into()))
}

fn preview_call_origin(report: &serde_json::Value) -> Result<Url, CallError> {
    let address = report
        .get("previewUpstream")
        .unwrap_or(&report["application"])
        .as_str()
        .ok_or(CallError::Operational(
            "the preview did not report a valid origin",
        ))?;
    let origin = Url::parse(address)
        .map_err(|_| CallError::Operational("the preview did not report a valid origin"))?;
    if origin.scheme() != "http"
        || origin.host_str() != Some("127.0.0.1")
        || origin.port().is_none()
        || !origin.username().is_empty()
        || origin.password().is_some()
        || origin.query().is_some()
        || origin.fragment().is_some()
    {
        return Err(CallError::Operational(
            "the preview did not report a numeric loopback origin",
        ));
    }
    Ok(origin)
}

fn invoke_preview(
    (root, input, report): (PathBuf, super::RunInput, serde_json::Value),
    role: Option<&LocalId>,
    call: &Call<'_>,
) -> Result<Answer, CallError> {
    let preview = &input
        .preview
        .as_ref()
        .expect("find_preview returns a preview")
        .plan;
    let service_id = preview
        .service_id()
        .ok_or(CallError::Usage("the preview has no service identity"))?;
    let client = role.map_or_else(
        || format!("{service_id}-functions-caller"),
        |role| format!("{service_id}-functions-caller-{role}"),
    );
    let scopes = preview.functions_scopes(&client);
    if scopes.is_empty() {
        return Err(CallError::Usage(
            "this preview has no function admitting that machine caller",
        ));
    }
    let issuer = super::Issuer::load(&root)
        .map_err(|_| CallError::Operational("cannot load the preview issuer"))?;
    let token = issuer
        .functions_token(
            &input.plan.issuer,
            &preview
                .functions_audience()
                .expect("service ID was checked"),
            &client,
            &scopes,
            report["expires_at"].as_u64().unwrap_or(0),
        )
        .map_err(|_| {
            CallError::Operational("the preview issuer could not issue a function token")
        })?;
    let mut origin = preview_call_origin(&report)?;
    {
        let mut segments = origin
            .path_segments_mut()
            .map_err(|_| CallError::Operational("invalid preview origin"))?;
        segments
            .clear()
            .extend(["api", "machine", "functions", call.function.as_str()]);
        if let Some(path) = call.subpath {
            for segment in path.strip_prefix('/').unwrap_or(path).split('/') {
                if segment.is_empty()
                    || matches!(segment, "." | "..")
                    || segment.contains(['\\', '?', '#', '%'])
                    || segment.chars().any(char::is_control)
                {
                    return Err(CallError::Usage(
                        "--path must contain non-empty, unescaped path segments",
                    ));
                }
                segments.push(segment);
            }
        }
    }
    let method = Method::from_bytes(call.method.as_bytes())
        .map_err(|_| CallError::Usage("--method must name an HTTP method"))?;
    let key = header::HeaderValue::from_str(call.key)
        .ok()
        .filter(|_| !call.key.trim().is_empty() && call.key.len() <= 256)
        .ok_or(CallError::Usage(
            "--key must be a non-empty HTTP header value of at most 256 bytes",
        ))?;
    let mut request = Request::new(method, origin.clone());
    request.headers_mut().insert("idempotency-key", key);
    request.headers_mut().insert(
        header::ACCEPT_ENCODING,
        header::HeaderValue::from_static("identity"),
    );
    let mut authorization = header::HeaderValue::from_str(&format!("Bearer {}", &*token))
        .map_err(|_| CallError::Operational("the preview issuer returned an invalid credential"))?;
    authorization.set_sensitive(true);
    request
        .headers_mut()
        .insert(header::AUTHORIZATION, authorization);
    if let Some(path) = call.body_file {
        let mut bytes = Vec::new();
        const BOUND: u64 = 8 * 1024 * 1024;
        std::fs::File::open(path)
            .and_then(|file| file.take(BOUND + 1).read_to_end(&mut bytes))
            .map_err(|_| {
                CallError::Operational("cannot read --body within the 8 MiB request bound")
            })?;
        if bytes.len() as u64 > BOUND {
            return Err(CallError::Operational(
                "cannot read --body within the 8 MiB request bound",
            ));
        }
        request.headers_mut().insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static("application/json"),
        );
        *request.body_mut() = Some(bytes.into());
    }
    let destination = select_credential_destination(&origin, None, &[])
        .map_err(|_| CallError::Operational("cannot select the machine door"))?;
    let client = OutboundClientBuilder::new()
        .timeout(Duration::from_secs(902))
        .destination(&destination)
        .try_build()
        .map_err(|_| CallError::Operational("cannot configure the machine door HTTP client"))?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| CallError::Operational("cannot start the HTTP client"))?;
    runtime.block_on(async {
        let response = client
            .execute(request)
            .await
            .map_err(CallError::from_send)?;
        Answer::read(response, token.as_bytes()).await
    })
}

pub(super) fn identity(
    args: FunctionIdentity,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> ExitCode {
    let change = match (
        &args.rotate_function_key,
        args.retire_function_key.as_slice(),
    ) {
        (Some(client), []) => Some(FunctionKeyChange::Rotate { client }),
        (None, [client, kid]) => Some(FunctionKeyChange::Retire { client, kid }),
        (None, []) => None,
        _ => return diagnostic(stderr, &"choose one function key rotation step", 2),
    };
    match generate_on_host_with_breg_access(
        &args.deployment,
        &args.facts,
        &args.output,
        args.expected_issuer.as_deref(),
        FunctionKeyOptions {
            previous: args.reuse_keys_from.as_deref(),
            change,
        },
        RuntimeFiles {
            session: args.session_runtime_config.as_deref(),
            flow: args.flow_runtime_config.as_deref(),
        },
        |project| inspect_breg_access(&args, project),
    ) {
        Ok(summary) => {
            if serde_json::to_writer(&mut *stdout, &summary).is_ok() && stdout.flush().is_ok() {
                ExitCode::SUCCESS
            } else {
                diagnostic(stderr, &"could not write the generated identity summary", 3)
            }
        }
        Err(error) => {
            let code = match error {
                ToolingError::FileRefused { .. }
                | ToolingError::IdentityRefused { .. }
                | ToolingError::FlowConflict { .. }
                | ToolingError::InvalidDescription { .. }
                | ToolingError::OutputExists => 1,
                _ => 3,
            };
            diagnostic(stderr, &error, code)
        }
    }
}

fn inspect_breg_access(args: &FunctionIdentity, declared: &Path) -> Option<serde_json::Value> {
    let bregctl = args.bregctl.as_deref().filter(|path| path.is_absolute())?;
    let selected = args.breg_project.as_ref()?.canonicalize().ok()?;
    let declared = declared.canonicalize().ok()?;
    if declared != selected || !declared.is_dir() {
        return None;
    }
    let revision = args.breg_revision.as_deref()?;
    let terminate = AtomicBool::new(false);
    breg_access_explanation_at(
        &declared,
        args.breg_production,
        Some(revision),
        &|_, args| run_review_tool(bregctl, args, &terminate),
    )
    .ok()
}

fn diagnostic(stderr: &mut dyn Write, message: &dyn std::fmt::Display, code: u8) -> ExitCode {
    ExitCode::from(if writeln!(stderr, "rstack: {message}").is_ok() {
        code
    } else {
        3
    })
}

#[cfg(test)]
mod preview_lookup_tests {
    use super::*;
    use std::fs;

    #[test]
    fn preview_calls_choose_the_local_upstream_and_keep_legacy_reports() {
        let mut report = serde_json::json!({"application": "http://127.0.0.1:4200/page"});
        assert_eq!(
            preview_call_origin(&report).unwrap().as_str(),
            "http://127.0.0.1:4200/page"
        );

        report["application"] = serde_json::json!("https://preview.example.test/page");
        report["previewUpstream"] = serde_json::json!("http://127.0.0.1:4300");
        assert_eq!(
            preview_call_origin(&report).unwrap().as_str(),
            "http://127.0.0.1:4300/"
        );

        report["application"] = serde_json::json!("http://127.0.0.1:4200/page");
        report["previewUpstream"] = serde_json::json!("http://preview.example.test:4300");
        assert!(matches!(
            preview_call_origin(&report),
            Err(CallError::Operational(_))
        ));
    }

    #[test]
    fn reports_invalid_run_privacy_and_supervisor_locks_as_operational() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().join("a".repeat(32));
        super::super::private_directory(&root).unwrap();
        let lock = root.join("worker.lock");
        symlink("worker.lock", &lock).unwrap();
        let error = find_preview_under(scratch.path(), scratch.path())
            .err()
            .unwrap();
        assert!(error
            .to_string()
            .contains("run supervisor lock is not a regular file"));
        fs::remove_file(&lock).unwrap();
        fs::write(&lock, b"fixture").unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        let error = find_preview_under(scratch.path(), scratch.path())
            .err()
            .unwrap();
        assert!(error.to_string().contains("allows group or other access"));
    }

    #[test]
    fn finds_a_healthy_matching_preview_beside_a_broken_run() {
        use std::os::unix::fs::symlink;

        let scratch = tempfile::tempdir().unwrap();
        let base = scratch.path();
        let project = base.join("project");
        let broken = base.join("a".repeat(32));
        let id = "b".repeat(32);
        let healthy = base.join(&id);
        crate::private_directory(&broken).unwrap();
        symlink("worker.lock", broken.join("worker.lock")).unwrap();
        crate::private_directory(&healthy).unwrap();
        let lock = fs::File::create(healthy.join("worker.lock")).unwrap();
        let _lock = crate::locks::FileLock::try_exclusive(lock)
            .unwrap()
            .unwrap();

        let snapshot = serde_json::json!({
            "run_id": id, "project": project, "ttl_seconds": 60,
            "plan": {
                "issuer": "https://issuer.example.test",
                "products": [{"product": "breg", "project": ".", "audience": "registry"}],
                "people": {},
                "journeyFile": "dev-journeys.yaml"
            },
            "preview": {
                "helper": "preview.mjs",
                "plan": {
                    "file": "service.yaml", "workspaceRoot": ".", "ui": {"project": "web", "output": "dist"},
                    "functions": {}, "functionProducts": {}, "preview": {}, "machineFunctions": [],
                    "product": {"id": "registry", "member": "records", "project": ".", "audience": "registry", "profile": "reader"},
                    "declarationDigest": "fixture-digest"
                }
            },
            "schema_people": [], "breg_authority": null, "casework_principals": {}, "binaries": {}
        });
        crate::write_private(&healthy.join("input.json"), snapshot.to_string().as_bytes()).unwrap();
        crate::write_private(
            &healthy.join("report.json"),
            br#"{"status":"ready","application":"http://127.0.0.1:4200"}"#,
        )
        .unwrap();

        let (root, _, _) = find_preview_under(&project, base).unwrap();
        assert_eq!(root, healthy);
        let error = find_preview_under(&base.join("missing-project"), base)
            .err()
            .unwrap();
        assert!(error
            .to_string()
            .contains("run supervisor lock is not a regular file"));
    }

    #[test]
    fn reports_invalid_state_path_separately_from_an_absent_preview() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("regular-file");
        fs::write(&file, b"fixture").unwrap();
        let invalid = find_preview_under(dir.path(), &file).err().unwrap();
        assert_eq!(invalid.to_string(), "cannot inspect development state");
        let absent = find_preview_under(dir.path(), &dir.path().join("absent"))
            .err()
            .unwrap();
        assert!(matches!(
            absent.downcast_ref::<CallError>(),
            Some(CallError::Usage(_))
        ));
    }
}
